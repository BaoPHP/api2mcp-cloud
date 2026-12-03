'use strict';

// 出网白名单与 SSRF / DNS rebinding 防护。
// 依据《架构设计》§5.3 与 D13：
//   - 白名单**只支持精确域名 + 前缀 *.example.com**，**不支持正则**（正则易写错导致放行过宽）；
//   - 默认 deny-all：白名单为空 → 一切出网被拒；
//   - 每次连接前 DNS 重解析，对**每一个** A/AAAA 记录做私网判定（不是只看第一个）；
//   - 端口只允许 80 / 443（可按白名单条目单独指定端口）；
//   - CLI 模式的出网白名单**独立**于 spec 模式的 A2M_ALLOW_PRIVATE 开关，永远默认 deny 私网。
//
// 私网判定（isPrivateAddress）从 server.js 复制并扩展，server.js 保持原样不动（零回归）。
// 零依赖，仅用 Node 内置模块。

const net = require('node:net');
const dns = require('node:dns').promises;

// 允许的端口（§5.3「端口限制」）。
const ALLOWED_PORTS = new Set([80, 443]);

// 默认端口：未显式指定端口时按协议推断。
const DEFAULT_PORTS = { 'http:': 80, 'https:': 443 };

// 单条白名单条目的上限（防超长域名）。
const MAX_ENTRY_LENGTH = 253;

// 判断 IP 是否为内网/特殊地址。无法识别的一律按内网处理（保守策略）。
// 与 server.js 的同名函数同源，此处为副本 + 少量扩展。
function isPrivateAddress(ip) {
  if (typeof ip !== 'string' || !ip) return true;
  if (net.isIPv4(ip)) {
    const o = ip.split('.').map(Number);
    if (o.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return true;
    if (o[0] === 0 || o[0] === 10 || o[0] === 127) return true;          // 保留 / 私有 / 回环
    if (o[0] === 169 && o[1] === 254) return true;                        // 链路本地（含 169.254.169.254 元数据）
    if (o[0] === 172 && o[1] >= 16 && o[1] <= 31) return true;            // 私有
    if (o[0] === 192 && o[1] === 168) return true;                        // 私有
    if (o[0] === 100 && o[1] >= 64 && o[1] <= 127) return true;           // CGNAT
    if (o[0] >= 224) return true;                                        // 组播 / 保留
    if (o[0] === 192 && o[1] === 0) return true;                          // 192.0.0.0/24（IETF 协议保留）
    if (o[0] === 198 && (o[1] === 18 || o[1] === 19)) return true;        // 198.18.0.0/15（基准测试网）
    return false;
  }
  if (net.isIPv6(ip)) {
    // P1-1：先把 IPv6 归一为**展开形式**再判定，
    // 否则 '0:0:0:0:0:0:0:1'（::1 的全展开）会被漏判为公网。
    const v = expandIPv6(ip);
    if (!v) return true;
    const w = v.words;
    // 全零（::）与回环（::1）
    if (w.every(x => x === 0)) return true;
    if (w.slice(0, 7).every(x => x === 0) && w[7] === 1) return true;
    // IPv4-mapped（::ffff:a.b.c.d）与 IPv4-compatible（::a.b.c.d）
    if (w.slice(0, 5).every(x => x === 0) && (w[5] === 0xffff || w[5] === 0)) {
      // ::a.b.c.d（w[5]===0 且非 ::1）本身就是 IPv4-compatible，保守按私网处理。
      if (w[5] === 0) return true;
      const mapped = `${(w[6] >> 8) & 0xff}.${w[6] & 0xff}.${(w[7] >> 8) & 0xff}.${w[7] & 0xff}`;
      return isPrivateAddress(mapped);
    }
    // 链路本地 fe80::/10
    if ((w[0] & 0xffc0) === 0xfe80) return true;
    // ULA fc00::/7
    if ((w[0] & 0xfe00) === 0xfc00) return true;
    // 组播 ff00::/8
    if ((w[0] & 0xff00) === 0xff00) return true;
    return false;
  }
  return true;
}

// 把 IPv6 字符串解析为 8 个 16 位字（展开形式）。
// 支持 '::' 压缩、全展开、带 IPv4 尾段（如 ::ffff:127.0.0.1）。
// 解析失败返回 null（调用方按私网处理）。
function expandIPv6(ip) {
  if (typeof ip !== 'string') return null;
  let s = ip.toLowerCase().trim();
  // 去掉 zone id（fe80::1%eth0）
  const pct = s.indexOf('%');
  if (pct >= 0) s = s.slice(0, pct);
  if (!s.includes(':')) return null;

  // 末尾 IPv4 段 → 两个十六进制字
  const lastColon = s.lastIndexOf(':');
  const tail = s.slice(lastColon + 1);
  let v4words = null;
  if (tail.includes('.')) {
    if (!net.isIPv4(tail)) return null;
    const o = tail.split('.').map(Number);
    v4words = [((o[0] << 8) | o[1]), ((o[2] << 8) | o[3])];
    // 用两个 0 占位，之后再把 v4words 换回去
    s = s.slice(0, lastColon + 1) + '0:0';
  }

  const doubleIdx = s.indexOf('::');
  let words = [];
  const parseHex = (arr) => {
    const out = [];
    for (const p of arr) {
      if (!/^[0-9a-f]{1,4}$/.test(p)) return null;
      out.push(parseInt(p, 16));
    }
    return out;
  };
  if (doubleIdx >= 0) {
    const left = s.slice(0, doubleIdx);
    const right = s.slice(doubleIdx + 2);
    const l = parseHex(left ? left.split(':') : []);
    const r = parseHex(right ? right.split(':') : []);
    if (l === null || r === null) return null;
    const fill = 8 - l.length - r.length;
    if (fill < 0) return null;
    words = l.concat(new Array(fill).fill(0), r);
  } else {
    const parts = s.split(':');
    if (parts.length !== 8) return null;
    const w = parseHex(parts);
    if (w === null) return null;
    words = w;
  }

  // 把占位的 '0:0' 换成真实 IPv4 两字
  if (v4words) {
    if (words.length < 8) return null;
    words = words.slice(0, 6).concat(v4words);
  }
  if (words.length !== 8) return null;
  return { words };
}

// 规范化域名：小写、去尾点、拒绝非法字符。
function normalizeHost(host) {
  if (typeof host !== 'string') return null;
  let h = host.trim().toLowerCase();
  if (!h) return null;
  if (h.startsWith('[') && h.endsWith(']')) h = h.slice(1, -1);
  h = h.replace(/\.$/, '');
  if (!h || h.length > MAX_ENTRY_LENGTH) return null;
  if (!/^[a-z0-9._-]+$/.test(h)) return null;
  if (h.includes('..')) return null;
  return h;
}

// 解析一条白名单条目。支持形态：
//   "api.example.com"          精确域名
//   "*.example.com"            前缀匹配（含 example.com 本身？不含——仅子域）
//   "api.example.com:8443"     精确域名 + 指定端口
//   "*.example.com:8443"       前缀 + 端口
// 返回 { ok: true, pattern, suffix, port } 或 { ok: false, reason }。
function parseAllowEntry(entry) {
  if (typeof entry !== 'string') return { ok: false, reason: '白名单条目必须是字符串' };
  const raw = entry.trim();
  if (!raw) return { ok: false, reason: '白名单条目为空' };
  if (raw.length > MAX_ENTRY_LENGTH + 8) return { ok: false, reason: '白名单条目过长' };
  // 明确拒绝正则形态（避免误放行）。
  if (/[\\^$+?()[\]{}|]/.test(raw)) return { ok: false, reason: '白名单不支持正则或通配字符' };

  let hostPart = raw;
  let port = null;
  const idx = raw.lastIndexOf(':');
  if (idx > 0 && raw.indexOf(':') === idx) {
    const portStr = raw.slice(idx + 1);
    if (/^\d{1,5}$/.test(portStr)) {
      port = parseInt(portStr, 10);
      hostPart = raw.slice(0, idx);
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        return { ok: false, reason: '端口号无效' };
      }
      if (!ALLOWED_PORTS.has(port)) {
        return { ok: false, reason: `端口 ${port} 不在允许列表（仅 80 / 443）` };
      }
    }
  }

  let suffix = false;
  let host = hostPart;
  if (host.startsWith('*.')) {
    suffix = true;
    host = host.slice(2);
  } else if (host.includes('*')) {
    return { ok: false, reason: '白名单只支持前缀通配 *.example.com' };
  }

  const norm = normalizeHost(host);
  if (!norm) return { ok: false, reason: '域名格式不合法' };
  if (net.isIP(norm)) return { ok: false, reason: '白名单不接受 IP 字面量' };
  if (!norm.includes('.')) return { ok: false, reason: '白名单域名必须包含点号' };
  if (norm === 'localhost' || /\.(local|internal|intranet|localdomain)$/.test(norm)) {
    return { ok: false, reason: '白名单不接受内网域名后缀' };
  }

  return { ok: true, pattern: (suffix ? '*.' : '') + norm, suffix, host: norm, port };
}

// 解析整个白名单。返回 { ok, entries, errors }。
// entries：合法条目；errors：非法条目（逐条报告，不整体失败）。
function parseAllowlist(list) {
  const entries = [];
  const errors = [];
  const src = Array.isArray(list) ? list : [];
  const seen = new Set();
  for (const raw of src) {
    const r = parseAllowEntry(raw);
    if (!r.ok) { errors.push({ entry: String(raw).slice(0, 80), reason: r.reason }); continue; }
    const key = r.pattern + '|' + (r.port || '');
    if (seen.has(key)) continue;
    seen.add(key);
    entries.push(r);
  }
  return { ok: errors.length === 0, entries, errors };
}

// 判断 host 是否命中某条白名单条目。
// 精确条目：host === entry.host
// 前缀条目：host.endsWith('.' + entry.host)（只匹配子域，不匹配裸域）
function hostMatchesEntry(host, entry) {
  const h = normalizeHost(host);
  if (!h) return false;
  if (entry.suffix) return h.endsWith('.' + entry.host) && h !== entry.host;
  return h === entry.host;
}

// 找出 host 命中的白名单条目（考虑端口）。返回 entry 或 null。
function findMatchingEntry(host, port, entries) {
  const p = typeof port === 'number' ? port : null;
  let wildcard = null;
  for (const e of entries || []) {
    if (!hostMatchesEntry(host, e)) continue;
    if (e.port === null || e.port === p) return e;
    if (e.port !== null && p === null) wildcard = wildcard || e;
  }
  return wildcard;
}

// 出网策略对象（对应 §2.7 的 EgressPolicy）。
// createEgressPolicy({ allowlist }) -> {
//   allowlist: string[], entries, errors,
//   defaultDeny: true,
//   isHostAllowed(host, port) -> bool,
//   assertAllowed(host, port) -> { ok, reason } | { ok: true, entry },
//   resolveAndCheck(host, port) -> Promise<{ ok, addresses } | { ok:false, reason }>,
//   validateList(list) -> { ok, entries, errors }
// }
function createEgressPolicy(options) {
  const opts = options || {};
  const parsed = parseAllowlist(opts.allowlist || []);
  const entries = parsed.entries;

  // 只看域名命中，不做 DNS（纯同步判定）。
  function isHostAllowed(host, port) {
    if (!entries.length) return false;             // 默认 deny-all
    return !!findMatchingEntry(host, port, entries);
  }

  // 域名 + 私网判定（不含 DNS 解析）。
  function assertAllowed(host, port) {
    if (!entries.length) {
      return { ok: false, reason: '出网白名单为空：默认拒绝一切出网' };
    }
    const entry = findMatchingEntry(host, port, entries);
    if (!entry) {
      return { ok: false, reason: `目标域名不在出网白名单内：${host}` };
    }
    const effectivePort = (typeof port === 'number' && port) ? port : 443;
    if (!ALLOWED_PORTS.has(effectivePort)) {
      return { ok: false, reason: `端口 ${effectivePort} 不在允许列表（仅 80 / 443）` };
    }
    return { ok: true, entry };
  }

  // DNS 重解析 + 逐个地址私网判定（§5.3「每次请求重解析」）。
  // lookup 可注入，便于测试（不依赖真实网络）。
  async function resolveAndCheck(host, port, lookup) {
    const a = assertAllowed(host, port);
    if (!a.ok) return a;
    const norm = normalizeHost(host);
    if (!norm) return { ok: false, reason: '域名格式不合法' };
    if (net.isIP(norm)) {
      if (isPrivateAddress(norm)) return { ok: false, reason: '目标解析为内网地址' };
      return { ok: true, addresses: [{ address: norm, family: net.isIPv4(norm) ? 4 : 6 }] };
    }
    const lookupFn = lookup || ((h, opts) => dns.lookup(h, opts));
    let addrs;
    try {
      addrs = await lookupFn(norm, { all: true });
    } catch (e) {
      return { ok: false, reason: '域名解析失败' };
    }
    if (!addrs || !addrs.length) return { ok: false, reason: '域名解析失败' };
    // 关键：**每一个** A/AAAA 记录都要判定，命中任一私网地址即拒绝。
    for (const addr of addrs) {
      if (isPrivateAddress(addr.address)) {
        return { ok: false, reason: `目标域名解析为内网地址（${addr.address}）` };
      }
    }
    return { ok: true, addresses: addrs };
  }

  return {
    allowlist: (opts.allowlist || []).map(String),
    entries,
    errors: parsed.errors,
    defaultDeny: entries.length === 0,
    isHostAllowed,
    assertAllowed,
    resolveAndCheck,
    validateList: parseAllowlist
  };
}

// 校验一个出网 URL（供提交预检用）：协议 + 域名白名单 + 端口。
// 不做 DNS（DNS 判定在 resolveAndCheck 里）。
function assertUrlAllowed(rawUrl, policy) {
  let u;
  try { u = new URL(String(rawUrl)); } catch { return { ok: false, reason: 'URL 无效' }; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    return { ok: false, reason: '仅允许 http/https 协议' };
  }
  if (u.username || u.password) return { ok: false, reason: 'URL 不允许携带凭证信息' };
  const host = normalizeHost(u.hostname);
  if (!host) return { ok: false, reason: 'URL 缺少合法主机名' };
  const port = u.port ? parseInt(u.port, 10) : DEFAULT_PORTS[u.protocol];
  if (!ALLOWED_PORTS.has(port)) {
    return { ok: false, reason: `端口 ${port} 不在允许列表（仅 80 / 443）` };
  }
  const r = policy.assertAllowed(host, port);
  if (!r.ok) return r;
  return { ok: true, host, port, url: u };
}

module.exports = {
  ALLOWED_PORTS,
  DEFAULT_PORTS,
  MAX_ENTRY_LENGTH,
  isPrivateAddress,
  normalizeHost,
  parseAllowEntry,
  parseAllowlist,
  hostMatchesEntry,
  findMatchingEntry,
  createEgressPolicy,
  assertUrlAllowed
};
