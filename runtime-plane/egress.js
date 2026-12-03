'use strict';

// 容器内出网白名单执行（配合 CNI；容器内再做一层 DNS 校验）。
//
// 依据架构 §5.1 L3 / §5.3：
//   - 默认 deny-all：白名单为空 → 一切出网被拒；
//   - 白名单格式：**精确域名** 或 **前缀 `*.example.com`**，**不支持正则**（D13）；
//   - 每次连接前 DNS 重解析，对**每一个** A/AAAA 记录做私网判定（防 rebinding）；
//   - 私网/回环/链路本地拒绝；
//   - 端口仅 80 / 443。
//
// 零依赖，仅用 Node 内置模块。

const net = require('node:net');
const dns = require('node:dns').promises;

const ALLOWED_PORTS = new Set([80, 443]);

// 判断 IP 是否为内网/特殊地址（与控制面 lib/cli/policy.js 同源副本）。
function isPrivateAddress(ip) {
  if (typeof ip !== 'string' || !ip) return true;
  if (net.isIPv4(ip)) {
    const o = ip.split('.').map(Number);
    if (o.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return true;
    if (o[0] === 0 || o[0] === 10 || o[0] === 127) return true;
    if (o[0] === 169 && o[1] === 254) return true;
    if (o[0] === 172 && o[1] >= 16 && o[1] <= 31) return true;
    if (o[0] === 192 && o[1] === 168) return true;
    if (o[0] === 100 && o[1] >= 64 && o[1] <= 127) return true;
    if (o[0] >= 224) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const v = ip.toLowerCase();
    if (v === '::' || v === '::1') return true;
    if (v.startsWith('fe80') || v.startsWith('fc') || v.startsWith('fd')) return true;
    if (v.startsWith('::ffff:')) {
      const m = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(v);
      if (m) return isPrivateAddress(m[1]);
      return true;
    }
    if (v.startsWith('ff')) return true;
    return false;
  }
  return true;
}

// 规范化域名。
function normalizeHost(host) {
  if (typeof host !== 'string') return null;
  let h = host.trim().toLowerCase();
  if (h.startsWith('[') && h.endsWith(']')) h = h.slice(1, -1);
  h = h.replace(/\.$/, '');
  if (!h || h.length > 253) return null;
  if (!/^[a-z0-9._-]+$/.test(h) || h.includes('..')) return null;
  return h;
}

// 解析白名单条目。返回 { ok, pattern, suffix, host, port } 或 { ok: false, reason }。
function parseEntry(entry) {
  if (typeof entry !== 'string') return { ok: false, reason: '白名单条目必须是字符串' };
  const raw = entry.trim();
  if (!raw) return { ok: false, reason: '白名单条目为空' };
  // 明确拒绝正则形态（D13）。
  if (/[\\^$+?()[\]{}|]/.test(raw)) return { ok: false, reason: '白名单不支持正则或通配字符' };

  let hostPart = raw;
  let port = null;
  const idx = raw.lastIndexOf(':');
  if (idx > 0 && raw.indexOf(':') === idx && /^\d{1,5}$/.test(raw.slice(idx + 1))) {
    port = parseInt(raw.slice(idx + 1), 10);
    hostPart = raw.slice(0, idx);
    if (!ALLOWED_PORTS.has(port)) return { ok: false, reason: `端口 ${port} 不在允许列表（仅 80 / 443）` };
  }

  let suffix = false;
  let host = hostPart;
  if (host.startsWith('*.')) { suffix = true; host = host.slice(2); }
  else if (host.includes('*')) return { ok: false, reason: '白名单只支持前缀通配 *.example.com' };

  const norm = normalizeHost(host);
  if (!norm) return { ok: false, reason: '域名格式不合法' };
  if (net.isIP(norm)) return { ok: false, reason: '白名单不接受 IP 字面量' };
  if (!norm.includes('.')) return { ok: false, reason: '白名单域名必须包含点号' };
  if (norm === 'localhost' || /\.(local|internal|intranet|localdomain)$/.test(norm)) {
    return { ok: false, reason: '白名单不接受内网域名后缀' };
  }
  return { ok: true, pattern: (suffix ? '*.' : '') + norm, suffix, host: norm, port };
}

// 创建出网策略。
function createEgressPolicy(allowlist, options) {
  const opts = options || {};
  const entries = [];
  const errors = [];
  for (const raw of (Array.isArray(allowlist) ? allowlist : [])) {
    const r = parseEntry(raw);
    if (r.ok) entries.push(r);
    else errors.push({ entry: String(raw).slice(0, 80), reason: r.reason });
  }

  function hostMatches(host, entry) {
    const h = normalizeHost(host);
    if (!h) return false;
    if (entry.suffix) return h.endsWith('.' + entry.host) && h !== entry.host;
    return h === entry.host;
  }

  function assertAllowed(host, port) {
    if (!entries.length) return { ok: false, reason: '出网白名单为空：默认拒绝一切出网' };
    const h = normalizeHost(host);
    if (!h) return { ok: false, reason: '域名格式不合法' };
    const p = typeof port === 'number' && port ? port : 443;
    if (!ALLOWED_PORTS.has(p)) return { ok: false, reason: `端口 ${p} 不在允许列表（仅 80 / 443）` };
    const hit = entries.find(e => hostMatches(h, e) && (e.port === null || e.port === p));
    if (!hit) return { ok: false, reason: `目标域名不在出网白名单内：${h}` };
    return { ok: true, host: h, port: p, entry: hit };
  }

  // DNS 重解析 + 逐个地址私网判定（防 rebinding）。
  async function resolveAndCheck(host, port, lookup) {
    const a = assertAllowed(host, port);
    if (!a.ok) return a;
    const h = normalizeHost(host);
    if (net.isIP(h)) {
      if (isPrivateAddress(h)) return { ok: false, reason: '目标解析为内网地址' };
      return { ok: true, addresses: [{ address: h, family: net.isIPv4(h) ? 4 : 6 }] };
    }
    const lookupFn = lookup || ((name, o) => dns.lookup(name, o));
    let addrs;
    try { addrs = await lookupFn(h, { all: true }); }
    catch { return { ok: false, reason: '域名解析失败' }; }
    if (!addrs || !addrs.length) return { ok: false, reason: '域名解析失败' };
    for (const addr of addrs) {
      if (isPrivateAddress(addr.address)) {
        return { ok: false, reason: `目标域名解析为内网地址（${addr.address}）` };
      }
    }
    return { ok: true, addresses: addrs };
  }

  return {
    allowlist: (Array.isArray(allowlist) ? allowlist : []).map(String),
    entries,
    errors,
    defaultDeny: entries.length === 0,
    assertAllowed,
    resolveAndCheck,
    validateList: (list) => {
      const out = [];
      const errs = [];
      for (const raw of (Array.isArray(list) ? list : [])) {
        const r = parseEntry(raw);
        if (r.ok) out.push(r); else errs.push({ entry: String(raw).slice(0, 80), reason: r.reason });
      }
      return { ok: errs.length === 0, entries: out, errors: errs };
    }
  };
}

module.exports = {
  ALLOWED_PORTS,
  isPrivateAddress,
  normalizeHost,
  parseEntry,
  createEgressPolicy
};
