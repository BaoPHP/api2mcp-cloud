#!/usr/bin/env node
'use strict';

// api2mcp Cloud — 把 OpenAPI 转成可远程调用的托管 MCP Server。
// 单进程 HTTP 服务：
//   /                    管理界面（浏览器）
//   /api/*               管理 API（按 owner key 隔离）
//   /mcp/:slug           生成的 MCP Streamable HTTP 端点（API Key 保护）
// 零依赖，仅用 Node 内置模块。监听 PORT 环境变量，绑定 0.0.0.0。

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const net = require('net');
const dns = require('dns').promises;
const generator = require('./lib/generator');
const store = require('./lib/store');
const auth = require('./lib/auth');
const admin = require('./lib/admin');
const { createLimiter } = require('./lib/rate-limit');

const PORT = parseInt(process.env.PORT || '3000', 10);
const PUBLIC_DIR = path.join(__dirname, 'public');
const FREE_QUOTA = parseInt(process.env.FREE_SERVER_QUOTA, 10) > 0
  ? parseInt(process.env.FREE_SERVER_QUOTA, 10) : 3;
// 每 owner（工作区）每月真实调用额度。0 表示不限制。测试/在线调用均计入统计，
// 但只有 MCP 外部调用会被阻断——管理面测试是 owner 自己的排障行为。
const FREE_CALLS_PER_MONTH = (() => {
  const v = parseInt(process.env.FREE_CALLS_PER_MONTH, 10);
  return Number.isFinite(v) && v >= 0 ? v : 500;
})();

// 按 owner 解析生效配额：运维覆盖优先，否则回落到全局默认。
// 返回 { servers, callsPerMonth }（callsPerMonth=0 表示不限）。
function effectiveQuota(oh) {
  const ov = oh ? store.getQuotaOverride(oh) : null;
  const servers = (ov && Number.isFinite(Number(ov.servers)) && Number(ov.servers) >= 1)
    ? Number(ov.servers) : FREE_QUOTA;
  let callsPerMonth = FREE_CALLS_PER_MONTH;
  if (ov && ov.callsPerMonth !== undefined && ov.callsPerMonth !== null) {
    const n = Number(ov.callsPerMonth);
    if (Number.isFinite(n) && n >= 0) callsPerMonth = n;
  }
  return { servers, callsPerMonth };
}
// URL 拉取 spec 的 SSRF 防护。默认禁止内网地址；自托管可显式放开。
const ALLOW_PRIVATE_SPEC = process.env.A2M_ALLOW_PRIVATE === '1';

// ---------------------------------------------------------------------------
// HTTP 工具
// ---------------------------------------------------------------------------

function json(res, status, obj, extraHeaders) {
  const body = JSON.stringify(obj);
  res.writeHead(status, Object.assign({
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store'
  }, extraHeaders || {}));
  res.end(body);
}

function cors(res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,DELETE,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Owner-Key, X-Admin-Token, Accept, Mcp-Session-Id');
  res.setHeader('Access-Control-Expose-Headers', 'Mcp-Session-Id');
}

function readBody(req, limitBytes) {
  const limit = limitBytes || 2 * 1024 * 1024; // 默认 2MB
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', chunk => {
      size += chunk.length;
      if (size > limit) {
        reject(new Error('请求体过大（上限 2MB）'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

async function readJson(req) {
  const text = await readBody(req);
  if (!text) return {};
  try { return JSON.parse(text); }
  catch { throw new Error('请求体不是合法 JSON'); }
}

function ownerHashFromReq(req) {
  // 登录态：身份由账号固定 ownerHash 决定，换浏览器/清 localStorage 都不丢。
  const session = auth.resolveSession(req);
  if (session) return session.ownerHash;
  // 匿名态：维持原有 X-Owner-Key 机制，向后兼容。
  const key = req.headers['x-owner-key'];
  if (!key) return null;
  return crypto.createHash('sha256').update(String(key)).digest('hex');
}

// ---------------------------------------------------------------------------
// KPI 埋点辅助（副作用，不改变任何现有 API 响应）
// ---------------------------------------------------------------------------

// 渠道来源：优先请求体 src，其次 URL query ?src=zhihu|github|mcpso。
// 未知来源退化为安全 token，绝不落盘邮箱 / IP / API Key。
const KPI_SOURCES = new Set(['zhihu', 'github', 'mcpso', 'direct']);
function srcFromReq(req, body) {
  let v = body && body.src;
  if (v === undefined || v === null || v === '') {
    try { v = new URL(req.url, 'http://localhost').searchParams.get('src'); }
    catch { v = null; }
  }
  if (typeof v !== 'string') return undefined;
  const s = v.trim().toLowerCase();
  if (KPI_SOURCES.has(s)) return s;
  const safe = s.replace(/[^a-z0-9_-]/g, '').slice(0, 32);
  return safe || undefined;
}

// 前端通用上报只允许约定事件类型，避免任意写入污染事件流。
const ALLOWED_CLIENT_EVENT_TYPES = new Set(['upgrade_intent', 'landing_visit']);
// 基础频率限制：同一 owner 每分钟最多 10 条客户端事件，防止刷量。
// 使用带过期清理 + 硬上限的限流器，避免随机 key 撑爆内存（DoS / 内存泄漏）。
const EVENT_RATE_LIMIT = 10;
const EVENT_RATE_WINDOW_MS = 60 * 1000;
const eventLimiter = createLimiter({ limit: EVENT_RATE_LIMIT, windowMs: EVENT_RATE_WINDOW_MS });

// ---------------------------------------------------------------------------
// 账号系统：注册 / 登录 / 登出 / 当前账号
// 密码 scrypt 加盐哈希；会话 token 只存哈希；cookie 为主、X-Session-Token 兜底。
// ---------------------------------------------------------------------------

// 登录失败限流：按规范化邮箱分桶，防暴力破解。注册按 owner 维度限流。
const loginLimiter = createLimiter({ limit: 8, windowMs: 5 * 60 * 1000 });
const registerLimiter = createLimiter({ limit: 5, windowMs: 60 * 60 * 1000 });

function setSessionCookie(res, token, maxAge) {
  const prev = res.getHeader('Set-Cookie');
  const cookie = `${auth.SESSION_COOKIE}=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}`;
  res.setHeader('Set-Cookie', prev ? [].concat(prev, cookie) : cookie);
}

function clearSessionCookie(res) {
  const cookie = `${auth.SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`;
  const prev = res.getHeader('Set-Cookie');
  res.setHeader('Set-Cookie', prev ? [].concat(prev, cookie) : cookie);
}

async function apiRegister(req, res) {
  const anonHash = ownerHashFromReq(req); // 注册前可能已有匿名工作区，用于认领
  const keyForLimit = anonHash || (req.socket && req.socket.remoteAddress) || 'anon';
  if (!registerLimiter.allow(keyForLimit)) {
    return json(res, 429, { error: '注册过于频繁，请稍后再试' });
  }
  const body = await readJson(req).catch(() => ({}));
  // 注册时用匿名 ownerHash 认领已有工作区；无匿名身份则新建随机身份。
  const result = auth.registerAccount(body.email, body.password, anonHash);
  if (result.error) return json(res, 400, { error: result.error });
  const session = auth.createSession(result.account.ownerHash, result.account.id);
  setSessionCookie(res, session.token, session.maxAge);
  store.appendEvent({
    type: 'account_register',
    ownerHash: result.account.ownerHash,
    meta: { claimed: !!anonHash }
  });
  return json(res, 201, {
    account: auth.accountPublic(result.account),
    sessionToken: session.token, // 兜底通道：cookie 被网关剥离时可用 X-Session-Token
    maxAge: session.maxAge
  });
}

async function apiLogin(req, res) {
  const body = await readJson(req).catch(() => ({}));
  const email = auth.normalizeEmail(body.email);
  if (!loginLimiter.allow(email || 'unknown')) {
    return json(res, 429, { error: '登录尝试过于频繁，请稍后再试' });
  }
  const result = auth.loginAccount(body.email, body.password);
  if (result.error) return json(res, 401, { error: result.error });
  const session = auth.createSession(result.account.ownerHash, result.account.id);
  setSessionCookie(res, session.token, session.maxAge);
  return json(res, 200, {
    account: auth.accountPublic(result.account),
    sessionToken: session.token,
    maxAge: session.maxAge
  });
}

async function apiLogout(req, res) {
  const session = auth.resolveSession(req);
  if (session) auth.deleteSession(session.token);
  clearSessionCookie(res);
  return json(res, 200, { ok: true });
}

async function apiMe(req, res) {
  const session = auth.resolveSession(req);
  if (!session) return json(res, 200, { authenticated: false });
  const acct = auth.getAccountById(session.accountId);
  return json(res, 200, {
    authenticated: true,
    account: acct ? auth.accountPublic(acct) : null
  });
}

// ---------------------------------------------------------------------------
// 运维端（/admin）：口令保护的数据查看。sharecode 门禁是第一层防护。
// ---------------------------------------------------------------------------

const adminLoginLimiter = createLimiter({ limit: 8, windowMs: 5 * 60 * 1000 });

async function apiAdminSetup(req, res) {
  const body = await readJson(req).catch(() => ({}));
  const result = admin.setupPassword(body && body.password);
  if (result.error) return json(res, 400, { error: result.error });
  return json(res, 200, { ok: true });
}

async function apiAdminLogin(req, res) {
  const body = await readJson(req).catch(() => ({}));
  if (!adminLoginLimiter.allow('admin-login')) return json(res, 429, { error: '尝试过于频繁，请稍后再试' });
  const result = admin.login(body && body.password);
  if (result.error) return json(res, 401, { error: result.error });
  return json(res, 200, { token: result.token, maxAge: result.maxAge });
}

async function apiAdminLogout(req, res) {
  admin.logout((req.headers['x-admin-token'] || ''));
  return json(res, 200, { ok: true });
}

async function apiAdminOverview(req, res) {
  const token = req.headers['x-admin-token'];
  if (!admin.verifyToken(token)) return json(res, 401, { error: '未登录或会话已过期' });
  return json(res, 200, admin.buildOverview());
}

// 所有新增 admin 管理路由的统一鉴权：失败即写 401 并返回 false。
function requireAdmin(req, res) {
  if (!admin.verifyToken(req.headers['x-admin-token'])) {
    json(res, 401, { error: '未登录或会话已过期' });
    return false;
  }
  return true;
}

// 事件 meta 的运维侧二次脱敏：绝不外泄 64 位完整 hash / ac_ 开头的 Key。
// 正常 meta 不含这些，此处为防御性兜底（历史脏数据 / 未来字段扩展）。
function sanitizeAdminMeta(meta) {
  const out = {};
  if (!meta || typeof meta !== 'object' || Array.isArray(meta)) return out;
  for (const [k, v] of Object.entries(meta)) {
    if (typeof v === 'string') {
      if (/ac_[0-9a-f]{16,}/i.test(v)) continue;                 // API Key
      if (/^[0-9a-f]{64}$/.test(v)) { out[k] = v.slice(0, 8); continue; } // 完整 hash → 前缀
      out[k] = v.slice(0, 200);
    } else if (typeof v === 'number' || typeof v === 'boolean') {
      out[k] = v;
    }
  }
  return out;
}

// PUT /api/admin/quotas — 设置某 owner 的配额覆盖。
async function apiAdminSetQuota(req, res) {
  if (!requireAdmin(req, res)) return;
  const body = await readJson(req).catch(() => ({}));
  const oh = body && body.ownerHash;
  if (typeof oh !== 'string' || !/^[0-9a-f]{64}$/.test(oh)) {
    return json(res, 400, { error: 'ownerHash 无效（需 64 位十六进制）' });
  }
  const patch = {};
  if (body.servers !== undefined && body.servers !== null && body.servers !== '') {
    const n = Number(body.servers);
    if (!Number.isInteger(n) || n < 1) return json(res, 400, { error: 'servers 需为 >=1 的整数' });
    patch.servers = n;
  }
  if (body.callsPerMonth !== undefined && body.callsPerMonth !== null && body.callsPerMonth !== '') {
    const n = Number(body.callsPerMonth);
    if (!Number.isInteger(n) || n < 0) return json(res, 400, { error: 'callsPerMonth 需为 >=0 的整数（0=不限）' });
    patch.callsPerMonth = n;
  }
  if (body.note !== undefined && body.note !== null) {
    patch.note = String(body.note).slice(0, 200);
  }
  const quota = store.setQuotaOverride(oh, patch);
  return json(res, 200, { ok: true, quota });
}

// GET /api/admin/users — 用户统一视图：注册账号（users）+ 匿名工作区（anonymous）。
// 只读聚合，绝不返回 passwordHash / apiKeyHash / 任何 ac_ 值。
async function apiAdminUsers(req, res) {
  if (!requireAdmin(req, res)) return;
  return json(res, 200, admin.buildUsers());
}

// POST /api/admin/users/delete — 级联删除某 owner 全部数据（危险操作）：
// services（级联 stats/specs）+ accounts + 配额覆盖 + 扩容登记。官方示例不可删。
async function apiAdminUsersDelete(req, res) {
  if (!requireAdmin(req, res)) return;
  const body = await readJson(req).catch(() => ({}));
  const result = admin.deleteWorkspace(body && body.ownerHash);
  if (result.error) return json(res, 400, { error: result.error });
  return json(res, 200, result);
}

// POST /api/admin/intents — 流转扩容登记状态（new|granted|denied）。
async function apiAdminIntent(req, res) {
  if (!requireAdmin(req, res)) return;
  const body = await readJson(req).catch(() => ({}));
  const oh = body && body.ownerHash;
  if (typeof oh !== 'string' || !/^[0-9a-f]{64}$/.test(oh)) {
    return json(res, 400, { error: 'ownerHash 无效（需 64 位十六进制）' });
  }
  const status = body && body.status;
  if (!['new', 'granted', 'denied'].includes(status)) {
    return json(res, 400, { error: 'status 需为 new|granted|denied' });
  }
  if (body.note !== undefined && body.note !== null && String(body.note).length > 200) {
    return json(res, 400, { error: 'note 过长（上限 200 字符）' });
  }
  if (!store.getIntent(oh)) return json(res, 404, { error: '该 owner 暂无扩容登记' });
  const updated = store.setIntentStatus(oh, status, body.note);
  return json(res, 200, { ok: true, intent: Object.assign({ owner: oh.slice(0, 8) }, updated) });
}

// POST /api/admin/services/:id/unpublish — 强制取消发布（跨 owner）。
async function apiAdminUnpublish(req, res, id) {
  if (!requireAdmin(req, res)) return;
  const record = store.getService(id);
  if (!record) return json(res, 404, { error: '服务不存在' });
  store.setPublished(id, record.ownerHash, false);
  return json(res, 200, { ok: true });
}

// POST /api/admin/services/:id/delete — 强制删除（已级联清理 stats/specs）。
async function apiAdminDeleteService(req, res, id) {
  if (!requireAdmin(req, res)) return;
  const record = store.getService(id);
  if (!record) return json(res, 404, { error: '服务不存在' });
  store.deleteService(id);
  return json(res, 200, { ok: true });
}

// GET /api/admin/events?type=&limit= — 事件流查看（脱敏，时间倒序）。
async function apiAdminEvents(req, res) {
  if (!requireAdmin(req, res)) return;
  let type = null; let limitRaw = null;
  try {
    const u = new URL(req.url, 'http://localhost');
    type = u.searchParams.get('type');
    limitRaw = u.searchParams.get('limit');
  } catch { /* ignore */ }
  let limit = parseInt(limitRaw, 10);
  if (!Number.isFinite(limit) || limit <= 0) limit = 100;
  if (limit > 500) limit = 500;
  const all = store.readEvents();
  const filtered = type ? all.filter((e) => e.type === type) : all;
  const events = filtered.slice(-limit).reverse().map((ev) => ({
    ts: ev.ts || null,
    type: ev.type || null,
    owner: ev.ownerHash ? String(ev.ownerHash).slice(0, 8) : null,
    src: ev.src || null,
    meta: sanitizeAdminMeta(ev.meta)
  }));
  return json(res, 200, { events });
}

// POST /api/admin/password — 修改运维口令（需已登录 + 旧口令）。成功后当前 token 失效。
async function apiAdminPassword(req, res) {
  if (!requireAdmin(req, res)) return;
  const body = await readJson(req).catch(() => ({}));
  const r = admin.changePassword(body && body.oldPassword, body && body.newPassword);
  if (r.badOld) return json(res, 401, { error: '旧口令不正确' });
  if (r.error) return json(res, 400, { error: r.error });
  return json(res, 200, { ok: true });
}

async function apiAdminStatus(req, res) {
  return json(res, 200, { configured: admin.isConfigured() });
}

async function apiRecordEvent(req, res) {
  const oh = ownerHashFromReq(req);
  if (!oh) return json(res, 400, { error: '缺少 X-Owner-Key' });
  const body = await readJson(req).catch(() => ({}));
  const type = body && typeof body.type === 'string' ? body.type.trim() : '';
  if (!ALLOWED_CLIENT_EVENT_TYPES.has(type)) {
    return json(res, 400, { error: '不支持的事件类型' });
  }
  if (!eventLimiter.allow(oh)) {
    return json(res, 429, { error: '事件上报过于频繁，请稍后再试' });
  }
  const evSrc = srcFromReq(req, body);
  store.appendEvent({
    type,
    ownerHash: oh,
    src: evSrc,
    meta: body && body.meta && typeof body.meta === 'object' ? body.meta : undefined
  });
  // 扩容意愿登记：同步写入 intents.json 工作流表（不存在则 new，存在则计数+1）。
  if (type === 'upgrade_intent') store.upsertIntent(oh, { src: evSrc });
  return json(res, 200, { ok: true });
}

// 密钥不落盘：存储时保留 $ENV 占位符，仅在真正发起调用时才从服务端环境变量解析。
// 这样 services.json 里不会出现任何环境变量明文。
function resolveHeaderEnv(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) {
    if (typeof v === 'string' && v.includes('$')) {
      out[k] = v.replace(/\$([A-Za-z_][A-Za-z0-9_]*)/g, (_, name) => {
        const envVal = process.env[name];
        if (envVal === undefined) throw new Error(`服务端环境变量 ${name} 未设置`);
        return envVal;
      });
    } else {
      out[k] = v;
    }
  }
  return out;
}

function runtimeConfig(record) {
  return Object.assign({}, record.config, {
    headers: resolveHeaderEnv(record.config && record.config.headers)
  });
}

// ---------------------------------------------------------------------------
// 管理 API
// ---------------------------------------------------------------------------

async function apiListServices(req, res) {
  const oh = ownerHashFromReq(req);
  if (!oh) return json(res, 400, { error: '缺少 X-Owner-Key' });
  const owned = store.readServices().filter(s => s.ownerHash === oh);
  const callsUsed = store.ownerMonthCalls(oh);
  const q = effectiveQuota(oh);
  return json(res, 200, {
    services: owned.map(store.publicView),
    quota: {
      servers: q.servers,
      serversUsed: owned.length,
      callsPerMonth: q.callsPerMonth,
      callsUsed,
      callsRemaining: q.callsPerMonth === 0 ? null : Math.max(0, q.callsPerMonth - callsUsed),
      month: store.currentMonth(),
      perOwner: !!store.getQuotaOverride(oh)
    }
  });
}

async function apiGenerate(req, res) {
  const oh = ownerHashFromReq(req);
  if (!oh) return json(res, 400, { error: '缺少 X-Owner-Key' });

  const body = await readJson(req);
  const evSrc = srcFromReq(req, body);
  let spec = body.spec;
  if (typeof spec === 'string') {
    try { spec = JSON.parse(spec); }
    catch {
      store.appendEvent({ type: 'generate_failed', ownerHash: oh, src: evSrc, meta: { reason: 'invalid_json' } });
      return json(res, 400, { error: 'spec 字符串不是合法 JSON' });
    }
  }
  let meta;
  try { meta = generator.validateSpec(spec); }
  catch (e) {
    store.appendEvent({ type: 'generate_failed', ownerHash: oh, src: evSrc, meta: { reason: 'validate_spec' } });
    return json(res, 400, { error: e.message });
  }

  const owned = store.readServices().filter(s => s.ownerHash === oh);
  const q = effectiveQuota(oh);
  if (owned.length >= q.servers) {
    return json(res, 403, { error: `免费额度为 ${q.servers} 个 MCP Server，已达上限。`, code: 'QUOTA_EXCEEDED' });
  }

  const baseUrl = body.baseUrl || meta.serverUrl;
  if (!/^https?:\/\//i.test(baseUrl || '')) {
    // 官方 spec（如 Petstore）常用相对 servers[].url（"/api/v3"）。
    // 直接报"需要有效 baseUrl"会让用户困惑，给出可操作提示。
    const hint = (!body.baseUrl && meta.serverUrl)
      ? ` spec.servers[0].url 是相对路径「${meta.serverUrl}」，请在「API 根地址」填写完整 http(s) 地址。`
      : '';
    return json(res, 400, { error: '需要有效的 baseUrl（http/https）。' + hint });
  }

  // 校验 headers：数组 [{name,value}] 或对象，value 支持 $ENV 模板（服务端环境变量）。
  let headers = {};
  if (body.headers) {
    if (Array.isArray(body.headers)) {
      for (const h of body.headers) {
        if (!h || !h.name) continue;
        headers[String(h.name)] = String(h.value || '');
      }
    } else if (typeof body.headers === 'object') {
      headers = Object.assign({}, body.headers);
    }
  }
  // 校验环境变量模板引用的变量在服务端已设置，但只保留 $ENV 占位符落盘。
  // 明文在运行时由 runtimeConfig() 解析，绝不写入 services.json。
  try { resolveHeaderEnv(headers); }
  catch (e) { return json(res, 400, { error: e.message }); }

  const config = {
    baseUrl: String(baseUrl).replace(/\/+$/, ''),
    name: body.name || meta.title,
    allowWrite: !!body.allowWrite,
    headers,
    retry: Math.max(0, parseInt(body.retry, 10) || 0),
    retryDelayMs: Math.max(0, parseInt(body.retryDelayMs, 10) || 500),
    timeoutMs: Math.min(60000, Math.max(1000, parseInt(body.timeoutMs, 10) || 15000))
  };

  const slugRaw = String(body.slug || config.name || 'api')
    .toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'api';
  let slug = slugRaw;
  let n = 2;
  while (store.getServiceBySlug(slug)) slug = `${slugRaw}-${n++}`;

  const result = store.createService({
    name: config.name,
    slug,
    config,
    spec,
    ownerHash: oh
  });

  const tools = generator.buildTools(spec, config);
  generator.log(`generated ${result.record.id} (${tools.length} tools, slug=${slug})`);
  store.appendEvent({
    type: 'generate_success',
    ownerHash: oh,
    serviceId: result.record.id,
    src: evSrc,
    meta: { toolCount: tools.length }
  });

  return json(res, 201, {
    service: store.publicView(result.record),
    apiKey: result.apiKeyPlain, // 仅此一次展示
    toolCount: tools.length,
    tools: tools.map(t => ({ name: t.name, description: t.description, method: t._meta.method.toUpperCase(), path: t._meta.path })),
    authRequirements: generator.detectAuthRequirements(spec)
  });
}

async function apiGetService(req, res, id) {
  const oh = ownerHashFromReq(req);
  if (!oh) return json(res, 400, { error: '缺少 X-Owner-Key' });
  const record = store.getService(id);
  if (!record || record.ownerHash !== oh) return json(res, 404, { error: '服务不存在' });
  const spec = store.readSpec(id);
  const tools = spec ? generator.buildTools(spec, record.config) : [];
  return json(res, 200, {
    service: store.publicView(record),
    tools: tools.map(t => ({ name: t.name, description: t.description, method: t._meta.method.toUpperCase(), path: t._meta.path })),
    authRequirements: spec ? generator.detectAuthRequirements(spec) : [],
    stats: store.getStats(id)
  });
}

async function apiUpdateService(req, res, id) {
  const oh = ownerHashFromReq(req);
  if (!oh) return json(res, 400, { error: '缺少 X-Owner-Key' });
  const record = store.getService(id);
  if (!record || record.ownerHash !== oh) return json(res, 404, { error: '服务不存在' });
  const body = await readJson(req);
  // config 类字段必须合并进 record.config（运行时 buildTools/runtimeConfig 只读 config），
  // 顶层合并会让"更新 baseUrl/headers 不生效"——此前的存量 bug，此处修复。
  const CONFIG_KEYS = ['allowWrite', 'baseUrl', 'retry', 'retryDelayMs', 'timeoutMs', 'headers', 'category'];
  const patch = {};
  const configPatch = {};
  for (const key of ['name'].concat(CONFIG_KEYS)) {
    if (body[key] === undefined) continue;
    if (CONFIG_KEYS.includes(key)) configPatch[key] = body[key];
    else patch[key] = body[key];
  }
  if (configPatch.baseUrl && !/^https?:\/\//i.test(configPatch.baseUrl)) return json(res, 400, { error: 'baseUrl 无效' });
  if (configPatch.category !== undefined && !store.MARKET_CATEGORIES.includes(configPatch.category)) {
    return json(res, 400, { error: 'category 无效' });
  }
  if (Object.keys(configPatch).length) {
    patch.config = Object.assign({}, record.config, configPatch);
  }
  const updated = store.updateService(id, patch);
  return json(res, 200, { service: store.publicView(updated) });
}

async function apiDeleteService(req, res, id) {
  const oh = ownerHashFromReq(req);
  if (!oh) return json(res, 400, { error: '缺少 X-Owner-Key' });
  const record = store.getService(id);
  if (!record || record.ownerHash !== oh) return json(res, 404, { error: '服务不存在' });
  store.deleteService(id);
  return json(res, 200, { ok: true });
}

async function apiRotateKey(req, res, id) {
  const oh = ownerHashFromReq(req);
  if (!oh) return json(res, 400, { error: '缺少 X-Owner-Key' });
  const record = store.getService(id);
  if (!record || record.ownerHash !== oh) return json(res, 404, { error: '服务不存在' });
  const newKey = store.generateApiKey();
  store.updateService(id, { apiKeyHash: store.hashKey(newKey) });
  return json(res, 200, { apiKey: newKey });
}

// ---------------------------------------------------------------------------
// 市场（Market）：发布 / 目录 / 一键安装
// ---------------------------------------------------------------------------

// 发布或取消发布自己的服务到市场（需 owner key）。
async function apiPublishService(req, res, id) {
  const oh = ownerHashFromReq(req);
  if (!oh) return json(res, 400, { error: '缺少 X-Owner-Key' });
  const body = await readJson(req).catch(() => ({}));
  const published = !!(body && body.published);
  const category = body && typeof body.category === 'string' ? body.category : undefined;
  const view = store.setPublished(id, oh, published, category);
  if (!view) return json(res, 404, { error: '服务不存在' });
  generator.log(`${published ? 'published' : 'unpublished'} ${id} (slug=${view.slug})`);
  store.appendEvent({
    type: published ? 'market_publish' : 'market_unpublish',
    ownerHash: oh,
    serviceId: id
  });
  return json(res, 200, { service: view });
}

// 市场目录：公开可读，无需鉴权。只返回脱敏的公开字段。
async function apiMarketList(req, res) {
  return json(res, 200, { services: store.marketList() });
}

// 一键安装：把已发布服务复制到当前工作区，生成全新服务与新 API Key。
async function apiInstallService(req, res, slug) {
  const oh = ownerHashFromReq(req);
  if (!oh) return json(res, 400, { error: '缺少 X-Owner-Key' });
  const owned = store.readServices().filter(s => s.ownerHash === oh);
  const q = effectiveQuota(oh);
  if (owned.length >= q.servers) {
    return json(res, 403, { error: `免费额度为 ${q.servers} 个 MCP Server，已达上限。请先删除闲置服务。`, code: 'QUOTA_EXCEEDED' });
  }
  const result = store.installPublished(slug, oh);
  if (!result) return json(res, 404, { error: '市场中没有该 Server' });
  const tools = generator.buildTools(store.readSpec(result.record.id), result.record.config);
  generator.log(`installed ${slug} -> ${result.record.id} (${tools.length} tools)`);
  store.appendEvent({
    type: 'market_install',
    ownerHash: oh,
    serviceId: result.record.id,
    meta: { fromSlug: slug, toolCount: tools.length }
  });
  return json(res, 201, {
    service: store.publicView(result.record),
    apiKey: result.apiKeyPlain,
    toolCount: tools.length
  });
}

// 调用统计：owner key 鉴权，返回该服务的累计调用数据（支撑按量付费 / 额度升级）。
async function apiGetStats(req, res, id) {
  const oh = ownerHashFromReq(req);
  if (!oh) return json(res, 400, { error: '缺少 X-Owner-Key' });
  const record = store.getService(id);
  if (!record || record.ownerHash !== oh) return json(res, 404, { error: '服务不存在' });
  return json(res, 200, { id, stats: store.getStats(id) });
}

// 在线测试：在管理面按 owner key 鉴权，进程内直接调用工具，走与 MCP 端点相同的
// 生成器逻辑与运行时配置。这样用户无需 API Key 即可在界面上验证工具是否可用。
async function apiTestTool(req, res, id) {
  const oh = ownerHashFromReq(req);
  if (!oh) return json(res, 400, { error: '缺少 X-Owner-Key' });
  const record = store.getService(id);
  if (!record || record.ownerHash !== oh) return json(res, 404, { error: '服务不存在' });

  const body = await readJson(req);
  const name = body && body.name;
  const args = (body && body.arguments && typeof body.arguments === 'object') ? body.arguments : {};
  if (!name || typeof name !== 'string') return json(res, 400, { error: '缺少工具名 name' });

  const spec = store.readSpec(id);
  if (!spec) return json(res, 500, { error: 'spec 丢失' });
  const tools = generator.buildTools(spec, record.config);
  const tool = tools.find(t => t.name === name);
  if (!tool) return json(res, 404, { error: `未知工具：${name}` });

  let config;
  try { config = runtimeConfig(record); }
  catch (e) { return json(res, 400, { error: e.message }); }

  const started = Date.now();
  let result;
  try { result = await generator.invoke(tool, args, config); }
  catch (e) { result = { content: [{ type: 'text', text: JSON.stringify({ error: e.message }) }], isError: true }; }
  const elapsedMs = Date.now() - started;
  store.recordCall(id, { name, isError: !!result.isError, elapsedMs, source: 'test' });

  return json(res, 200, {
    name,
    arguments: args,
    isError: !!result.isError,
    content: result.content || [],
    elapsedMs,
    endpoint: (result.content && result.content[0] && result.content[0].text)
  });
}

// ---------------------------------------------------------------------------
// URL 拉取 spec（带 SSRF 防护）
// ---------------------------------------------------------------------------

// 判断 IP 是否为内网/特殊地址。无法识别的一律按内网处理（保守策略）。
function isPrivateAddress(ip) {
  if (net.isIPv4(ip)) {
    const o = ip.split('.').map(Number);
    if (o[0] === 0 || o[0] === 10 || o[0] === 127) return true;          // 保留 / 私有 / 回环
    if (o[0] === 169 && o[1] === 254) return true;                        // 链路本地（含 169.254.169.254 元数据）
    if (o[0] === 172 && o[1] >= 16 && o[1] <= 31) return true;            // 私有
    if (o[0] === 192 && o[1] === 168) return true;                        // 私有
    if (o[0] === 100 && o[1] >= 64 && o[1] <= 127) return true;           // CGNAT
    if (o[0] >= 224) return true;                                         // 组播 / 保留
    return false;
  }
  if (net.isIPv6(ip)) {
    const v = ip.toLowerCase();
    if (v === '::' || v === '::1') return true;
    if (v.startsWith('fe80') || v.startsWith('fc') || v.startsWith('fd')) return true; // 链路本地 / ULA
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(v);               // IPv4 映射
    if (mapped) return isPrivateAddress(mapped[1]);
    if (v.includes('::ffff:')) {
      const hexPart = v.split('::ffff:')[1];
      if (hexPart && /^[0-9a-f:]+$/.test(hexPart)) return true;           // 十六进制形式的映射，保守拦截
    }
    return false;
  }
  return true;
}

// 校验 URL 协议 + 目标地址。返回归一化后的 WHATWG URL。
async function assertSpecUrlAllowed(rawUrl) {
  let u;
  try { u = new URL(String(rawUrl)); } catch { throw new Error('URL 无效'); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('仅允许 http/https 协议');
  if (u.username || u.password) throw new Error('URL 不允许携带凭证信息');
  const host = u.hostname.replace(/^\[|\]$/g, '');
  if (!host) throw new Error('URL 缺少主机名');
  if (ALLOW_PRIVATE_SPEC) return u;
  if (host === 'localhost' || /\.(local|internal|intranet|localdomain)$/i.test(host) || !host.includes('.')) {
    throw new Error('目标主机名解析为内网地址');
  }
  if (net.isIP(host)) {
    if (isPrivateAddress(host)) throw new Error('目标主机名解析为内网地址');
    return u;
  }
  let addrs;
  try { addrs = await dns.lookup(host, { all: true }); }
  catch { throw new Error('域名解析失败'); }
  if (!addrs.length) throw new Error('域名解析失败');
  for (const a of addrs) {
    if (isPrivateAddress(a.address)) throw new Error('目标主机名解析为内网地址');
  }
  return u;
}

async function apiFetchSpec(req, res) {
  const body = await readJson(req);
  if (!body || !body.url) return json(res, 400, { error: '缺少 url' });

  let target;
  try { target = new URL(String(body.url)); } catch { return json(res, 400, { error: 'URL 无效' }); }
  const MAX_SPEC_BYTES = 5 * 1024 * 1024;
  let hops = 0;

  for (;;) {
    try { target = await assertSpecUrlAllowed(target); }
    catch (e) { return json(res, 400, { error: `URL 被安全策略拒绝：${e.message}` }); }

    let upstream;
    try {
      upstream = await fetch(target, {
        redirect: 'manual',
        signal: AbortSignal.timeout(15000),
        headers: { 'User-Agent': 'api2mcp-cloud/fetch-spec', 'Accept': 'application/json;q=0.9,*/*;q=0.5' }
      });
    } catch (e) {
      return json(res, 400, { error: `拉取上游失败：${e.message}` });
    }

    if ([301, 302, 303, 307, 308].includes(upstream.status)) {
      if (upstream.body) upstream.body.cancel().catch(() => {});
      const loc = upstream.headers.get('location');
      if (!loc) return json(res, 400, { error: '重定向缺少 Location' });
      if (hops >= 3) return json(res, 400, { error: '重定向次数过多（上限 3 次）' });
      hops += 1;
      try { target = new URL(loc, target); } catch { return json(res, 400, { error: '重定向地址无效' }); }
      continue; // 每一跳重新过 SSRF 校验
    }

    if (!upstream.ok) return json(res, 400, { error: `上游返回 HTTP ${upstream.status}` });
    const text = await upstream.text();
    if (Buffer.byteLength(text) > MAX_SPEC_BYTES) return json(res, 400, { error: 'spec 过大（上限 5MB）' });

    let spec;
    try { spec = JSON.parse(text); }
    catch { return json(res, 400, { error: 'URL 内容不是合法 JSON（当前仅支持 JSON 格式的 OpenAPI）' }); }
    let meta;
    try { meta = generator.validateSpec(spec); }
    catch (e) { return json(res, 400, { error: `spec 校验失败：${e.message}` }); }

    generator.log(`fetch-spec ok: ${target.href} (${meta.title})`);
    // 很多官方 spec（如 Petstore）的 servers[0].url 是相对路径 "/api/v3"。
    // 若原样回传给前端填入 baseUrl，会在 apiGenerate 的 http(s) 校验处被拒。
    // 这里基于 spec 的实际拉取地址（已含重定向后的最终 URL）解析为绝对地址。
    let resolvedServerUrl = meta.serverUrl || '';
    if (resolvedServerUrl) {
      try { resolvedServerUrl = new URL(resolvedServerUrl, target.href).href; }
      catch { resolvedServerUrl = meta.serverUrl; }
    }
    return json(res, 200, {
      title: meta.title, version: meta.version,
      openapi: spec.openapi || spec.swagger,
      pathCount: meta.pathCount, serverUrl: resolvedServerUrl,
      specUrl: target.href, specText: text
    });
  }
}

// ---------------------------------------------------------------------------
// 调用记录与独立 server 导出
// ---------------------------------------------------------------------------

async function apiGetCalls(req, res, id) {
  const oh = ownerHashFromReq(req);
  if (!oh) return json(res, 400, { error: '缺少 X-Owner-Key' });
  const record = store.getService(id);
  if (!record || record.ownerHash !== oh) return json(res, 404, { error: '服务不存在' });
  const stats = store.getStats(id);
  return json(res, 200, { id, month: stats.month, monthCalls: stats.monthCalls, calls: stats.log || [] });
}

// 把 Cloud 服务导出为自包含的 stdio MCP server（单文件，内联 generator 源码 +
// spec + config）。$ENV 模板原样保留，运行时才解析——与本地版行为一致。
function buildExportFile(record, spec, generatorSrc) {
  const cfgJson = JSON.stringify(record.config, null, 2);
  const specJson = JSON.stringify(spec);
  return [
    '#!/usr/bin/env node',
    "'use strict';",
    '// ---------------------------------------------------------------------------',
    `// ${record.name} — 独立 MCP stdio server（由 api2mcp Cloud v${generator.SERVER_VERSION} 导出）`,
    `// slug: ${record.slug}   导出时间: ${new Date().toISOString()}`,
    '// 零依赖，Node >= 18。每条 JSON-RPC 消息一行，以 \\n 分隔；stdout 仅协议消息。',
    '// headers 中的 $ENV 占位符在调用瞬间从环境变量解析，明文不落盘。',
    '// 客户端配置：{ "mcpServers": { "' + record.slug + '": { "command": "node", "args": ["<本文件路径>"] } } }',
    '// ---------------------------------------------------------------------------',
    '',
    `const EMBEDDED_SPEC = ${specJson};`,
    `const EMBEDDED_CONFIG = ${cfgJson};`,
    '',
    '// 内联生成器（api2mcp Cloud lib/generator.js）',
    'const generator = (function () {',
    'const module = { exports: {} };',
    generatorSrc.replace(/^'use strict';?/m, ''),
    'return module.exports;',
    '})();',
    '',
    '// $ENV 模板运行时解析',
    'function resolveHeaders(headers) {',
    '  const out = {};',
    '  for (const [k, v] of Object.entries(headers || {})) {',
    '    if (typeof v === \'string\' && v.includes(\'$\')) {',
    '      out[k] = v.replace(/\\$([A-Za-z_][A-Za-z0-9_]*)/g, (_, name) => {',
    '        const val = process.env[name];',
    '        if (val === undefined) throw new Error(`环境变量 ${name} 未设置`);',
    '        return val;',
    '      });',
    '    } else out[k] = v;',
    '  }',
    '  return out;',
    '}',
    'function runtimeConfig() {',
    '  return Object.assign({}, EMBEDDED_CONFIG, { headers: resolveHeaders(EMBEDDED_CONFIG.headers) });',
    '}',
    '',
    'const tools = generator.buildTools(EMBEDDED_SPEC, EMBEDDED_CONFIG);',
    'const byName = new Map(tools.map(t => [t.name, t]));',
    '',
    'function emit(obj) { process.stdout.write(JSON.stringify(obj) + \'\\n\'); }',
    'function mcpError(id, code, message) { return { jsonrpc: \'2.0\', id: id === undefined ? null : id, error: { code, message } }; }',
    'function mcpOk(id, result) { return { jsonrpc: \'2.0\', id, result }; }',
    '',
    'async function handleMessage(msg) {',
    '  if (!msg || typeof msg !== \'object\') return mcpError(null, -32600, \'Invalid Request\');',
    '  const id = msg.id;',
    '  if (msg.method && msg.method.startsWith(\'notifications/\')) return null;',
    '  switch (msg.method) {',
    '    case \'initialize\':',
    '      return mcpOk(id, {',
    '        protocolVersion: (msg.params && msg.params.protocolVersion) || generator.PROTOCOL_VERSION,',
    '        capabilities: { tools: {} },',
    '        serverInfo: { name: EMBEDDED_CONFIG.name || \'api2mcp-export\', version: generator.SERVER_VERSION }',
    '      });',
    '    case \'ping\': return mcpOk(id, {});',
    '    case \'tools/list\':',
    '      return mcpOk(id, { tools: tools.map(t => ({ name: t.name, description: t.description, inputSchema: t.inputSchema })) });',
    '    case \'tools/call\': {',
    '      const name = msg.params && msg.params.name;',
    '      const args = (msg.params && msg.params.arguments) || {};',
    '      const tool = byName.get(name);',
    '      if (!tool) return mcpOk(id, { content: [{ type: \'text\', text: `未知工具：${name}` }], isError: true });',
    '      let config;',
    '      try { config = runtimeConfig(); }',
    '      catch (e) { return mcpOk(id, { content: [{ type: \'text\', text: JSON.stringify({ error: e.message }) }], isError: true }); }',
    '      let result;',
    '      try { result = await generator.invoke(tool, args, config); }',
    '      catch (e) { result = { content: [{ type: \'text\', text: JSON.stringify({ error: e.message }) }], isError: true }; }',
    '      return mcpOk(id, result);',
    '    }',
    '    default:',
    '      return mcpError(id, -32601, `Method not found: ${msg.method}`);',
    '  }',
    '}',
    '',
    'let buffer = \'\';',
    'process.stdin.setEncoding(\'utf8\');',
    'process.stdin.on(\'data\', chunk => {',
    '  buffer += chunk;',
    '  let idx;',
    '  while ((idx = buffer.indexOf(\'\\n\')) >= 0) {',
    '    const line = buffer.slice(0, idx).trim();',
    '    buffer = buffer.slice(idx + 1);',
    '    if (!line) continue;',
    '    let msg;',
    '    try { msg = JSON.parse(line); }',
    '    catch (e) { emit(mcpError(null, -32700, `Parse error: ${e.message}`)); continue; }',
    '    handleMessage(msg).then(out => { if (out) emit(out); })',
    '      .catch(e => emit(mcpError(msg && msg.id, -32603, `Internal error: ${e.message}`)));',
    '  }',
    '});',
    'process.stdin.on(\'end\', () => process.exit(0));',
    'generator.log(`standalone server ready: ${tools.length} tools, baseUrl=${EMBEDDED_CONFIG.baseUrl}`);',
    ''
  ].join('\n');
}

async function apiExportService(req, res, id) {
  const oh = ownerHashFromReq(req);
  if (!oh) return json(res, 400, { error: '缺少 X-Owner-Key' });
  const record = store.getService(id);
  if (!record || record.ownerHash !== oh) return json(res, 404, { error: '服务不存在' });
  const spec = store.readSpec(id);
  if (!spec) return json(res, 500, { error: 'spec 丢失' });
  const genSrc = fs.readFileSync(path.join(__dirname, 'lib', 'generator.js'), 'utf8');
  const file = buildExportFile(record, spec, genSrc);
  res.writeHead(200, {
    'Content-Type': 'application/javascript; charset=utf-8',
    'Content-Disposition': `attachment; filename="${record.slug}.mcp.js"`,
    'Cache-Control': 'no-store'
  });
  return res.end(file);
}

// ---------------------------------------------------------------------------
// MCP Streamable HTTP 端点
// ---------------------------------------------------------------------------

function mcpError(id, code, message) {
  return { jsonrpc: '2.0', id: id === undefined ? null : id, error: { code, message } };
}

function mcpOk(id, result) {
  return { jsonrpc: '2.0', id, result };
}

// 为某个服务构建运行时工具表与调用配置（每次请求读盘，保证配置更新即时生效）。
function runtimeFor(record) {
  const spec = store.readSpec(record.id);
  if (!spec) return null;
  const tools = generator.buildTools(spec, record.config);
  const byName = new Map(tools.map(t => [t.name, t]));
  return { tools, byName };
}

async function handleMcpMessage(msg, ctx) {
  if (!msg || typeof msg !== 'object') return mcpError(null, -32600, 'Invalid Request');
  const id = msg.id;
  if (msg.method && msg.method.startsWith('notifications/')) return null; // 无需响应
  switch (msg.method) {
    case 'initialize':
      return mcpOk(id, {
        protocolVersion: (msg.params && msg.params.protocolVersion) || generator.PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: { name: ctx.record.config.name || generator.SERVER_NAME, version: generator.SERVER_VERSION }
      });
    case 'ping':
      return mcpOk(id, {});
    case 'tools/list':
      return mcpOk(id, {
        tools: ctx.tools.map(t => ({ name: t.name, description: t.description, inputSchema: t.inputSchema }))
      });
    case 'tools/call': {
      const name = msg.params && msg.params.name;
      const args = (msg.params && msg.params.arguments) || {};
      const tool = ctx.byName.get(name);
      if (!tool) return mcpOk(id, { content: [{ type: 'text', text: `未知工具：${name}` }], isError: true });
      // 月度调用配额闸门（按 owner 生效配额，运维覆盖优先）：
      // 超限直接拒绝，不打上游、不计入用量。
      const q = effectiveQuota(ctx.record.ownerHash);
      const used = store.ownerMonthCalls(ctx.record.ownerHash);
      if (q.callsPerMonth > 0 && used >= q.callsPerMonth) {
        // 最强付费意愿信号：记录配额触顶（含 ownerHash，不含任何密钥明文）。
        store.appendEvent({
          type: 'quota_exceeded',
          ownerHash: ctx.record.ownerHash,
          serviceId: ctx.record.id,
          meta: { used, limit: q.callsPerMonth }
        });
        return mcpOk(id, {
          content: [{ type: 'text', text: JSON.stringify({
            error: 'QUOTA_EXCEEDED',
            message: `本月调用额度（${q.callsPerMonth} 次）已用完。升级计划以解锁更多调用，或删除闲置服务。`,
            used, limit: q.callsPerMonth, resetPolicy: '每月 1 日重置'
          }, null, 2) }],
          isError: true
        });
      }
      const started = Date.now();
      let result;
      try {
        result = await generator.invoke(tool, args, ctx.config);
      } catch (e) {
        result = { content: [{ type: 'text', text: JSON.stringify({ error: e.message }) }], isError: true };
      }
      const elapsedMs = Date.now() - started;
      store.recordCall(ctx.record.id, { name, isError: !!result.isError, elapsedMs, source: 'mcp' });
      return mcpOk(id, result);
    }
    default:
      return mcpError(id, -32601, `Method not found: ${msg.method}`);
  }
}

async function handleMcpEndpoint(req, res, slug) {
  if (req.method === 'OPTIONS') { cors(res); res.writeHead(204); return res.end(); }

  const record = store.getServiceBySlug(slug);
  if (!record) return json(res, 404, { error: 'MCP Server 不存在' });

  // API Key 鉴权：支持三个头，任一通过即可——
  //   Authorization: Bearer <key>（标准，自托管首选）
  //   X-Api-Key: <key> / X-Mcp-Key: <key>（托管网关可能按名单剥离
  //   Authorization / X-Api-Key，实测 WorkBuddy Sites 网关会注入自己的
  //   Authorization 并剥离 X-Api-Key，此时用 X-Mcp-Key）
  const candidates = [];
  const bearer = /^Bearer\s+(.+)$/i.exec((req.headers.authorization || '').trim());
  if (bearer) candidates.push(bearer[1]);
  if (req.headers['x-api-key']) candidates.push(String(req.headers['x-api-key']));
  if (req.headers['x-mcp-key']) candidates.push(String(req.headers['x-mcp-key']));
  if (!candidates.length || !candidates.some(k => store.verifyApiKey(record, k))) {
    return json(res, 401, { error: '无效的 API Key。请在请求头携带 Authorization: Bearer <apiKey>、X-Api-Key 或 X-Mcp-Key 之一' });
  }

  if (req.method === 'GET') {
    // 无服务端推送需求；返回 405，符合 Streamable HTTP 规范。
    cors(res);
    res.writeHead(405, { 'Allow': 'POST', 'Content-Type': 'application/json; charset=utf-8' });
    return res.end(JSON.stringify({ error: '该端点仅接受 POST（Streamable HTTP, stateless）' }));
  }

  if (req.method !== 'POST') {
    cors(res);
    res.writeHead(405, { 'Allow': 'POST, OPTIONS' });
    return res.end();
  }

  let bodyText;
  try { bodyText = await readBody(req, 1024 * 1024); }
  catch (e) { return json(res, 413, mcpError(null, -32600, e.message)); }

  let incoming;
  try { incoming = JSON.parse(bodyText); }
  catch (e) { return json(res, 400, mcpError(null, -32700, `Parse error: ${e.message}`)); }

  const rt = runtimeFor(record);
  if (!rt) return json(res, 500, mcpError(null, -32603, 'spec 丢失'));
  let config;
  try { config = runtimeConfig(record); }
  catch (e) { return json(res, 500, mcpError(null, -32603, e.message)); }
  const ctx = { record, config, tools: rt.tools, byName: rt.byName };

  const isBatch = Array.isArray(incoming);
  const messages = isBatch ? incoming : [incoming];
  const responses = [];
  for (const msg of messages) {
    try {
      const out = await handleMcpMessage(msg, ctx);
      if (out) responses.push(out);
    } catch (e) {
      responses.push(mcpError(msg && msg.id, -32603, `Internal error: ${e.message}`));
    }
  }

  cors(res);
  if (!responses.length) {
    // 全部是通知：202 Accepted，无响应体。
    res.writeHead(202);
    return res.end();
  }
  const payload = isBatch ? responses : responses[0];
  const body = JSON.stringify(payload);
  const sessionId = crypto.randomBytes(8).toString('hex');
  res.writeHead(200, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Mcp-Session-Id': sessionId,
    'Cache-Control': 'no-store'
  });
  return res.end(body);
}

// ---------------------------------------------------------------------------
// 静态文件
// ---------------------------------------------------------------------------

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon'
};

function serveStatic(res, pathname) {
  let rel = pathname === '/' ? '/index.html' : pathname;
  rel = rel.replace(/^\/+/, '');
  const filePath = path.join(PUBLIC_DIR, rel);
  // 防目录穿越
  if (!filePath.startsWith(PUBLIC_DIR)) {
    res.writeHead(403); return res.end('Forbidden');
  }
  fs.readFile(filePath, (err, data) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Not Found');
    }
    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
    res.end(data);
  });
}

// ---------------------------------------------------------------------------
// 路由
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// CLI 域路由（/cli/* 与 /api/cli/* 两组路径）
//
// 铁律：
//   - **只新增路由，不改既有分支**（零回归）；
//   - `/api/cli/mcp/:slug` 别名必须挂（WorkBuddy Sites 网关会剥离
//     Authorization / X-Api-Key，只透传自定义头 → 走 /api 常规通道可靠透传）；
//   - 控制面**不执行任何用户代码**：本段只做 HTTP → JSON-RPC 转发，
//     用户进程只存在于运行面进程内。
// ---------------------------------------------------------------------------

const cliRegistry = require('./lib/cli/registry');
const cliQuota = require('./lib/cli/quota');
const cliSecrets = require('./lib/cli/secrets');
const cliPreflight = require('./lib/cli/preflight');
const cliBridge = require('./lib/cli/bridge');
const cliRuntimeClient = require('./lib/cli/runtime-client');

// 运行面客户端（懒加载，避免未配置时影响启动）。
let cliRuntime = null;
function getCliRuntime() {
  if (cliRuntime) return cliRuntime;
  cliRuntime = new cliRuntimeClient.RuntimeClient({
    baseUrl: process.env.A2M_RUNTIME_BASE_URL || '',
    sharedSecret: process.env.A2M_RUNTIME_SHARED_SECRET || ''
  });
  return cliRuntime;
}

// MCP 桥接（懒加载）。
let cliBridgeInstance = null;
function getCliBridge() {
  if (cliBridgeInstance) return cliBridgeInstance;
  const allowedOrigins = String(process.env.A2M_CLI_ALLOWED_ORIGINS || '')
    .split(',').map(s => s.trim()).filter(Boolean);
  cliBridgeInstance = new cliBridge.Bridge({
    runtimeClient: getCliRuntime(),
    allowedOrigins
  });
  return cliBridgeInstance;
}

// CLI 域的 ownerHash（登录态优先，其次 X-Owner-Key）。
function cliOwnerHash(req) {
  const session = auth.resolveSession(req);
  if (session) return session.ownerHash;
  const key = req.headers['x-owner-key'];
  if (!key) return null;
  return crypto.createHash('sha256').update(String(key)).digest('hex');
}

// CLI MCP 端点：POST / GET / DELETE。
async function apiCliMcpEndpoint(req, res, slug) {
  const oh = cliOwnerHash(req);
  if (!oh) return json(res, 401, { error: '缺少身份凭证（X-Owner-Key 或登录态）' });

  const bridge = getCliBridge();
  const accept = req.headers.accept || '';
  const origin = req.headers.origin || '';
  const protocolVersion = req.headers['mcp-protocol-version'] || '';
  const sessionId = req.headers['mcp-session-id'] || '';

  if (req.method === 'POST') {
    let body;
    try { body = await readJson(req); }
    catch (e) { return json(res, 400, { error: e.message }); }
    const result = await bridge.handlePost(req, res, slug, {
      ownerHash: oh, body, accept, origin, protocolVersion, sessionId
    });
    if (result.status === 202) {
      res.writeHead(202, Object.assign({ 'Cache-Control': 'no-store' }, result.headers || {}));
      return res.end();
    }
    return json(res, result.status, result.body, result.headers);
  }
  if (req.method === 'GET') {
    const result = bridge.handleGet(req, res, slug, { ownerHash: oh, accept, origin, sessionId });
    return json(res, result.status, result.body);
  }
  if (req.method === 'DELETE') {
    const result = bridge.handleDelete(req, res, slug, { ownerHash: oh, sessionId });
    return json(res, result.status, result.body);
  }
  return json(res, 405, { error: 'Method Not Allowed' });
}

// CLI 管理 API。
async function apiCliList(req, res) {
  const oh = cliOwnerHash(req);
  if (!oh) return json(res, 401, { error: '缺少身份凭证（X-Owner-Key 或登录态）' });
  const list = cliRegistry.listServers(oh).map(s => cliRegistry.publicView(s));
  return json(res, 200, { ok: true, servers: list });
}

async function apiCliCreate(req, res) {
  const oh = cliOwnerHash(req);
  if (!oh) return json(res, 401, { error: '缺少身份凭证（X-Owner-Key 或登录态）' });
  let body;
  try { body = await readJson(req); }
  catch (e) { return json(res, 400, { error: e.message }); }
  const consent = body.consent || {};
  if (!consent.accepted) {
    return json(res, 400, { error: '必须先接受托管条款（consent.accepted = true）', code: 'CONSENT_REQUIRED' });
  }
  // 预检（不改变状态）。
  const pre = cliPreflight.preflight({ ownerHash: oh, config: body.config || body, planId: body.planId });
  if (!pre.ok) {
    return json(res, 400, { error: '预检未通过', code: 'PREFLIGHT_FAILED', preflight: pre });
  }
  const created = cliRegistry.createServer(oh, body.config || body, consent);
  if (created.error) return json(res, 400, { error: created.error });
  return json(res, 201, {
    ok: true,
    server: cliRegistry.publicView(created.record),
    apiKey: created.apiKeyPlain,      // 明文仅此一次可见
    preflight: pre
  });
}

async function apiCliPreflight(req, res) {
  const oh = cliOwnerHash(req);
  if (!oh) return json(res, 401, { error: '缺少身份凭证（X-Owner-Key 或登录态）' });
  let body;
  try { body = await readJson(req); }
  catch (e) { return json(res, 400, { error: e.message }); }
  const pre = cliPreflight.preflight({ ownerHash: oh, config: body.config || body, planId: body.planId });
  return json(res, 200, { ok: true, preflight: pre });
}

async function apiCliGet(req, res, id) {
  const oh = cliOwnerHash(req);
  if (!oh) return json(res, 401, { error: '缺少身份凭证（X-Owner-Key 或登录态）' });
  const server = cliRegistry.getServer(oh, id);
  if (!server) return json(res, 404, { error: '服务不存在' });
  const versions = cliRegistry.listVersions(oh, id).map(v => ({
    id: v.id, state: v.state, createdAt: v.createdAt, runtime: v.runtime,
    imageRef: v.imageRef, toolCount: v.toolCount
  }));
  const instances = cliRegistry.listInstances(oh, id).map(i => cliRegistry.instancePublicView(i));
  return json(res, 200, { ok: true, server: cliRegistry.publicView(server), versions, instances });
}

async function apiCliDelete(req, res, id) {
  const oh = cliOwnerHash(req);
  if (!oh) return json(res, 401, { error: '缺少身份凭证（X-Owner-Key 或登录态）' });
  const ok = cliRegistry.deleteServer(oh, id);
  if (!ok) return json(res, 404, { error: '服务不存在' });
  return json(res, 200, { ok: true });
}

async function apiCliUsage(req, res) {
  const oh = cliOwnerHash(req);
  if (!oh) return json(res, 401, { error: '缺少身份凭证（X-Owner-Key 或登录态）' });
  const usageMod = require('./lib/cli/usage');
  const month = require('./lib/cli/usage').currentMonth();
  const current = usageMod.ownerMonthUsage(oh, month);
  const plan = cliQuota.getPlan(req.query && req.query.get('plan'));
  return json(res, 200, {
    ok: true,
    month,
    plan: plan.id,
    usage: current,
    limits: {
      calls: plan.callsPerMonth,
      containerSeconds: plan.containerSecondsPerMonth,
      egressBytes: plan.egressBytesPerMonth,
      instances: plan.instances
    },
    estimated: true,
    priceCard: cliQuota.PRICE_CARD
  });
}

async function apiCliSecretsCreate(req, res) {
  const oh = cliOwnerHash(req);
  if (!oh) return json(res, 401, { error: '缺少身份凭证（X-Owner-Key 或登录态）' });
  let body;
  try { body = await readJson(req); }
  catch (e) { return json(res, 400, { error: e.message }); }
  const created = cliSecrets.create(oh, body.serverId || null, body.name, body.value, body.scope || 'service');
  if (created.error) return json(res, 400, { error: created.error });
  return json(res, 201, { ok: true, secret: created.record, value: created.plain });   // 明文仅此一次
}

async function apiCliSecretsList(req, res) {
  const oh = cliOwnerHash(req);
  if (!oh) return json(res, 401, { error: '缺少身份凭证（X-Owner-Key 或登录态）' });
  return json(res, 200, { ok: true, secrets: cliSecrets.list(oh, req.query && req.query.get('serverId')) });
}

const server = http.createServer(async (req, res) => {
  cors(res);
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }

  let url;
  try { url = new URL(req.url, `http://${req.headers.host || 'localhost'}`); }
  catch { return json(res, 400, { error: '无效 URL' }); }
  const p = url.pathname;

  try {
    // MCP 端点优先匹配。/api/mcp/:slug 为等价别名：某些托管平台网关会对
    // /mcp 前缀做特殊处理（剥离鉴权头），别名走 /api 常规通道可靠透传。
    const mcpMatch = /^\/(?:api\/)?mcp\/([a-z0-9-]+)\/?$/.exec(p);
    if (mcpMatch) return await handleMcpEndpoint(req, res, mcpMatch[1]);

    // CLI 域路由（/cli/* 与 /api/cli/* 别名）。
    // MCP 端点单独挂别名：/api/cli/mcp/:slug —— 托管网关会剥离
    // Authorization / X-Api-Key，/api 前缀走常规通道可靠透传自定义头。
    const cliMcpMatch = /^\/(?:api\/)?cli\/mcp\/([a-z0-9-]+)\/?$/.exec(p);
    if (cliMcpMatch) return await apiCliMcpEndpoint(req, res, cliMcpMatch[1]);

    if (p === '/api/cli/servers' && req.method === 'GET') return await apiCliList(req, res);
    if (p === '/api/cli/servers' && req.method === 'POST') return await apiCliCreate(req, res);
    if (p === '/api/cli/preflight' && req.method === 'POST') return await apiCliPreflight(req, res);
    if (p === '/api/cli/usage' && req.method === 'GET') return await apiCliUsage(req, res);
    if (p === '/api/cli/secrets' && req.method === 'GET') return await apiCliSecretsList(req, res);
    if (p === '/api/cli/secrets' && req.method === 'POST') return await apiCliSecretsCreate(req, res);

    const cliSvcMatch = /^\/api\/cli\/servers\/([a-zA-Z0-9_-]+)$/.exec(p);
    if (cliSvcMatch && req.method === 'GET') return await apiCliGet(req, res, cliSvcMatch[1]);
    if (cliSvcMatch && req.method === 'DELETE') return await apiCliDelete(req, res, cliSvcMatch[1]);

    // 账号系统路由
    if (p === '/api/auth/register' && req.method === 'POST') return await apiRegister(req, res);
    if (p === '/api/auth/login' && req.method === 'POST') return await apiLogin(req, res);
    if (p === '/api/auth/logout' && req.method === 'POST') return await apiLogout(req, res);
    if (p === '/api/auth/me' && req.method === 'GET') return await apiMe(req, res);

    // 运维端路由
    if (p === '/admin' && req.method === 'GET') return serveStatic(res, '/admin.html');
    if (p === '/api/admin/status' && req.method === 'GET') return await apiAdminStatus(req, res);
    if (p === '/api/admin/setup' && req.method === 'POST') return await apiAdminSetup(req, res);
    if (p === '/api/admin/login' && req.method === 'POST') return await apiAdminLogin(req, res);
    if (p === '/api/admin/logout' && req.method === 'POST') return await apiAdminLogout(req, res);
    if (p === '/api/admin/overview' && req.method === 'GET') return await apiAdminOverview(req, res);
    if (p === '/api/admin/users' && req.method === 'GET') return await apiAdminUsers(req, res);
    if (p === '/api/admin/users/delete' && req.method === 'POST') return await apiAdminUsersDelete(req, res);
    if (p === '/api/admin/quotas' && req.method === 'PUT') return await apiAdminSetQuota(req, res);
    if (p === '/api/admin/intents' && req.method === 'POST') return await apiAdminIntent(req, res);
    if (p === '/api/admin/events' && req.method === 'GET') return await apiAdminEvents(req, res);
    if (p === '/api/admin/password' && req.method === 'POST') return await apiAdminPassword(req, res);
    const adminSvcMatch = /^\/api\/admin\/services\/([a-zA-Z0-9]+)\/(unpublish|delete)$/.exec(p);
    if (adminSvcMatch && req.method === 'POST') {
      if (adminSvcMatch[2] === 'unpublish') return await apiAdminUnpublish(req, res, adminSvcMatch[1]);
      return await apiAdminDeleteService(req, res, adminSvcMatch[1]);
    }

    if (p === '/api/services' && req.method === 'GET') return await apiListServices(req, res);
    if (p === '/api/generate' && req.method === 'POST') return await apiGenerate(req, res);
    if (p === '/api/events' && req.method === 'POST') return await apiRecordEvent(req, res);
    if (p === '/api/fetch-spec' && req.method === 'POST') return await apiFetchSpec(req, res);

    const testMatch = /^\/api\/services\/([a-zA-Z0-9]+)\/test$/.exec(p);
    if (testMatch && req.method === 'POST') return await apiTestTool(req, res, testMatch[1]);

    const statsMatch = /^\/api\/services\/([a-zA-Z0-9]+)\/stats$/.exec(p);
    if (statsMatch && req.method === 'GET') return await apiGetStats(req, res, statsMatch[1]);

    const callsMatch = /^\/api\/services\/([a-zA-Z0-9]+)\/calls$/.exec(p);
    if (callsMatch && req.method === 'GET') return await apiGetCalls(req, res, callsMatch[1]);

    const exportMatch = /^\/api\/services\/([a-zA-Z0-9]+)\/export$/.exec(p);
    if (exportMatch && req.method === 'GET') return await apiExportService(req, res, exportMatch[1]);

    const publishMatch = /^\/api\/services\/([a-zA-Z0-9]+)\/publish$/.exec(p);
    if (publishMatch && req.method === 'POST') return await apiPublishService(req, res, publishMatch[1]);

    if (p === '/api/market' && req.method === 'GET') return await apiMarketList(req, res);

    const installMatch = /^\/api\/market\/([a-z0-9-]+)\/install$/.exec(p);
    if (installMatch && req.method === 'POST') return await apiInstallService(req, res, installMatch[1]);

    const svcMatch = /^\/api\/services\/([a-zA-Z0-9]+)(\/rotate-key)?$/.exec(p);
    if (svcMatch) {
      const id = svcMatch[1];
      if (svcMatch[2] && req.method === 'POST') return await apiRotateKey(req, res, id);
      if (req.method === 'GET') return await apiGetService(req, res, id);
      if (req.method === 'PUT') return await apiUpdateService(req, res, id);
      if (req.method === 'DELETE') return await apiDeleteService(req, res, id);
    }

    if (p === '/api/health') return json(res, 200, { ok: true, version: generator.SERVER_VERSION });

    // KPI 看板数据：快照脚本产物位于 DATA_DIR，经此只读路由暴露。
    // 内容已是脱敏聚合值，不含 service id / ownerHash / 密钥 / 明细 log。
    if (p === '/kpi-snapshot.json' && (req.method === 'GET' || req.method === 'HEAD')) {
      try {
        const raw = fs.readFileSync(path.join(store.DATA_DIR, 'kpi-snapshot.json'), 'utf8');
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        return res.end(req.method === 'HEAD' ? undefined : raw);
      } catch {
        return json(res, 200, {}); // 尚未生成快照：空对象让看板显示「—」
      }
    }

    // 部署诊断：只回显请求头名称与长度（不含任何值），用于排查网关是否剥离鉴权头。
    if (p === '/api/diag-headers') {
      const h = req.headers;
      return json(res, 200, {
        path: p,
        names: Object.keys(h).sort(),
        hasAuthorization: !!h.authorization, authLen: (h.authorization || '').length,
        hasApiKey: !!h['x-api-key'], apiKeyLen: (h['x-api-key'] || '').length,
        hasMcpKey: !!h['x-mcp-key'], mcpKeyLen: (h['x-mcp-key'] || '').length,
        hasOwnerKey: !!h['x-owner-key'], ownerKeyLen: (h['x-owner-key'] || '').length
      });
    }

    if (req.method === 'GET' || req.method === 'HEAD') return serveStatic(res, p);
    return json(res, 404, { error: 'Not Found' });
  } catch (e) {
    generator.log(`request error: ${e.stack || e.message}`);
    if (!res.headersSent) return json(res, 500, { error: e.message });
    res.end();
  }
});

// 首次启动填充官方示例到市场（幂等）。失败不影响服务启动。
try {
  const n = store.ensureOfficialSeeds();
  generator.log(`official seeds ensured: ${n} services`);
} catch (e) {
  generator.log(`official seeds skipped: ${e.message}`);
}

server.listen(PORT, '0.0.0.0', () => {
  generator.log(`api2mcp Cloud listening on http://0.0.0.0:${PORT}`);
  generator.log(`management UI: /  |  MCP endpoints: /mcp/:slug`);
});
