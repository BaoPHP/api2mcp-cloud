'use strict';

// 运行面内部 API 入口（:9443），实现架构 §3 的全部契约。
//
// 安全要点（架构 §1.2 TB-2 / §3）：
//   - **mTLS**（可选启用）：客户端证书 + 独立 CA；生产必须启用。
//   - **每请求 HMAC 签名**（双保险）：X-A2M-Timestamp / X-A2M-Nonce / X-A2M-Signature。
//     签名 canonical = METHOD + "\n" + PATH(含 query) + "\n" + TIMESTAMP + "\n" + NONCE
//                   + "\n" + sha256hex(body)；时间偏差 ±300s；nonce 去重窗口 600s。
//   - **argv 验签**（ADR-6 / G3）：控制面下发的 `command.sig` 必须验签通过才执行，
//     验签失败 → 403 FORBIDDEN，**绝不执行任何东西**。
//   - 响应包络：成功 { ok: true, ... }；失败 { ok: false, error: { code, message } }。
//   - 幂等：写操作必须带 Idempotency-Key，按 (key, path) 去重 24h。
//
// 零依赖，仅用 Node 内置模块。

const http = require('node:http');
const https = require('node:https');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const adapters = require('./adapters/index.js');
const egress = require('./egress.js');

// ---------------------------------------------------------------------------
// 配置
// ---------------------------------------------------------------------------

const PORT = parseInt(process.env.A2M_RUNTIME_PORT || '9443', 10);
const HOST = process.env.A2M_RUNTIME_HOST || '127.0.0.1';

// HMAC 共享密钥（与控制面一致）。
const SHARED_SECRET = process.env.A2M_RUNTIME_SHARED_SECRET || '';

// argv 验签密钥（与控制面 registry 的 A2M_CLI_COMMAND_SECRET 一致）。
const COMMAND_SECRET = process.env.A2M_CLI_COMMAND_SECRET || '';

// mTLS 材料（可选；生产必须配置）。
const TLS_CERT = process.env.A2M_RUNTIME_TLS_CERT || '';
const TLS_KEY = process.env.A2M_RUNTIME_TLS_KEY || '';
const TLS_CA = process.env.A2M_RUNTIME_TLS_CA || '';

// 签名校验参数。
const MAX_CLOCK_SKEW_SEC = 300;
const NONCE_TTL_MS = 600 * 1000;
const IDEMPOTENCY_TTL_MS = 24 * 60 * 60 * 1000;

// 请求体上限 4MB（契约 §1）。
const MAX_BODY_BYTES = 4 * 1024 * 1024;

// ---------------------------------------------------------------------------
// 状态
// ---------------------------------------------------------------------------

// nonce 去重表：nonce → 过期时间戳。
const nonces = new Map();

// 幂等表：(key + '|' + path) → { body, status, at }。
const idempotency = new Map();

// 定期清理过期项（避免内存无限增长）。
const sweeper = setInterval(() => {
  const now = Date.now();
  for (const [k, v] of nonces) if (v <= now) nonces.delete(k);
  for (const [k, v] of idempotency) if (v.at + IDEMPOTENCY_TTL_MS <= now) idempotency.delete(k);
}, 60 * 1000);
if (sweeper.unref) sweeper.unref();

// ---------------------------------------------------------------------------
// 工具
// ---------------------------------------------------------------------------

function bodyDigest(body) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(body ? String(body) : '', 'utf8');
  return crypto.createHash('sha256').update(buf).digest('hex');
}

// 计算 HMAC 签名（与控制面 runtime-client.js 的 sign() 逐字对齐）。
function sign(method, reqPath, timestamp, nonce, body, sharedSecret) {
  const h = crypto.createHmac('sha256', sharedSecret);
  h.update(String(method).toUpperCase());
  h.update('\n');
  h.update(String(reqPath));
  h.update('\n');
  h.update(String(timestamp));
  h.update('\n');
  h.update(String(nonce));
  h.update('\n');
  h.update(bodyDigest(body));
  return h.digest('hex');
}

// 校验 argv 签名（ADR-6 / G3）：**6 个字段**全部入签，与控制面 registry.signArgv 逐字对齐。
//   versionId \n runtime \n imageRef \n argvCanonical \n envHash \n egressAllowlist
//   · argv 项间用 \u0000 分隔（argv 不 trim）
//   · envHash：键排序后 k=v 用 \u0000 连接再 sha256
//   · egressAllowlist：trim + 转小写 + 去重 + 排序 + join(",")
//   · timingSafeEqual + hex 小写；密钥缺失或 < 32 字节 → 拒绝验签。
function verifyArgvSig(versionId, argv, sig, extras) {
  if (!COMMAND_SECRET) {
    const e = new Error('未配置命令签名密钥，拒绝执行任何命令');
    e.code = 'FORBIDDEN';
    throw e;
  }
  if (Buffer.from(COMMAND_SECRET, 'utf8').length < 32) {
    const e = new Error('命令签名密钥长度不足（≥32 字节），拒绝验签');
    e.code = 'FORBIDDEN';
    throw e;
  }
  const x = extras && typeof extras === 'object' ? extras : {};
  const runtime = String(x.runtime || '');
  const imageRef = String(x.imageRef || '');
  // envHash：键排序后 k=v 用 \u0000 连接再 sha256（与控制面逐字对齐）。
  const envSrc = x.env && typeof x.env === 'object' && !Array.isArray(x.env) ? x.env : {};
  const envCanonical = Object.keys(envSrc).sort()
    .map(k => `${k}=${String(envSrc[k])}`).join('\u0000');
  const envHashHex = crypto.createHash('sha256').update(envCanonical).digest('hex');
  // egressAllowlist：trim + 转小写 + 去重 + 排序 + join(",")（与控制面逐字对齐）。
  const allowSrc = Array.isArray(x.egressAllowlist) ? x.egressAllowlist : [];
  const allowCanonical = Array.from(new Set(allowSrc.map(a => String(a).trim().toLowerCase()).filter(Boolean)))
    .sort().join(',');
  const argvCanonical = (argv || []).join('\u0000');

  const h = crypto.createHmac('sha256', COMMAND_SECRET);
  h.update(String(versionId));
  h.update('\n');
  h.update(runtime);
  h.update('\n');
  h.update(imageRef);
  h.update('\n');
  h.update(argvCanonical);
  h.update('\n');
  h.update(envHashHex);
  h.update('\n');
  h.update(allowCanonical);
  const expected = h.digest('hex');
  const given = String(sig || '').replace(/^hmac-sha256:/, '');
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(given, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    const e = new Error('命令签名校验失败');
    e.code = 'FORBIDDEN';
    throw e;
  }
  return true;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', c => {
      size += c.length;
      if (size > MAX_BODY_BYTES) {
        reject(new Error('请求体过大'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

// 统一失败包络。
function fail(res, code, message, extra) {
  const status = (extra && extra.httpStatus) || {
    INVALID_REQUEST: 400,
    UNAUTHORIZED: 401,
    FORBIDDEN: 403,
    NOT_FOUND: 404,
    INSTANCE_EXISTS: 409,
    CONCURRENCY_LIMITED: 429,
    QUOTA_EXCEEDED: 429,
    RATE_LIMITED: 429,
    TIMEOUT: 504,
    UPSTREAM_UNAVAILABLE: 503,
    RESPONSE_TOO_LARGE: 502
  }[code] || 500;
  sendJson(res, status, Object.assign({
    ok: false,
    error: { code, message: String(message || code) }
  }, (extra && extra.extra) || {}));
}

// ---------------------------------------------------------------------------
// 请求前置校验：签名 + 幂等
// ---------------------------------------------------------------------------

// 校验 HMAC 签名。失败抛 UNAUTHORIZED。
function verifySignature(req, method, reqPath, rawBody) {
  if (!SHARED_SECRET) {
    // 未配置共享密钥 → 拒绝（生产必须配置；本地 mock 演示可显式放开）。
    if (process.env.A2M_RUNTIME_ALLOW_UNSIGNED === '1') return true;
    const e = new Error('未配置共享密钥，拒绝请求');
    e.code = 'UNAUTHORIZED';
    throw e;
  }
  const ts = req.headers['x-a2m-timestamp'];
  const nonce = req.headers['x-a2m-nonce'];
  const sig = req.headers['x-a2m-signature'];
  if (!ts || !nonce || !sig) {
    const e = new Error('缺少签名头');
    e.code = 'UNAUTHORIZED';
    throw e;
  }
  // 时钟偏差 ±300s。
  const tsMs = Date.parse(ts);
  if (!Number.isFinite(tsMs) || Math.abs(Date.now() - tsMs) > MAX_CLOCK_SKEW_SEC * 1000) {
    const e = new Error('时间戳偏差超出允许范围');
    e.code = 'UNAUTHORIZED';
    throw e;
  }
  // nonce 去重窗口 600s。
  const now = Date.now();
  const expiry = nonces.get(nonce);
  if (expiry && expiry > now) {
    const e = new Error('nonce 重放');
    e.code = 'UNAUTHORIZED';
    throw e;
  }
  nonces.set(nonce, now + NONCE_TTL_MS);
  // 签名比对。
  const expected = sign(method, reqPath, ts, nonce, rawBody, SHARED_SECRET);
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(String(sig), 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    const e = new Error('签名校验失败');
    e.code = 'UNAUTHORIZED';
    throw e;
  }
  return true;
}

// 幂等查询：命中则返回缓存的响应体。
function lookupIdempotency(key, reqPath) {
  if (!key) return null;
  const rec = idempotency.get(key + '|' + reqPath);
  if (!rec) return null;
  if (rec.at + IDEMPOTENCY_TTL_MS <= Date.now()) {
    idempotency.delete(key + '|' + reqPath);
    return null;
  }
  return rec;
}

function saveIdempotency(key, reqPath, status, body) {
  if (!key) return;
  idempotency.set(key + '|' + reqPath, { status, body, at: Date.now() });
}

// ---------------------------------------------------------------------------
// 路由
// ---------------------------------------------------------------------------

// 当前适配器（按 A2M_RUNTIME_PROVIDER 选择，默认 mock）。
function currentAdapter() {
  return adapters.getProvider();
}

/**
 * 处理一个 HTTP 请求。
 * @param {object} req
 * @param {object} res
 * @returns {Promise<void>}
 */
async function handleRequest(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const reqPath = url.pathname + url.search;   // 签名用完整 request-target（契约 §1.1）
  const method = req.method;

  // CORS（本地调试用）。
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,DELETE,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-A2M-Timestamp, X-A2M-Nonce, X-A2M-Signature, Idempotency-Key');
  if (method === 'OPTIONS') { res.writeHead(204); res.end(); return; }

  let raw = Buffer.alloc(0);
  try {
    raw = await readBody(req);
  } catch (e) {
    fail(res, 'INVALID_REQUEST', '请求体过大');
    return;
  }

  // 签名校验（除 health 外全部端点）。
  if (url.pathname !== '/rt/health') {
    try {
      verifySignature(req, method, reqPath, raw);
    } catch (e) {
      fail(res, 'UNAUTHORIZED', e.message);
      return;
    }
  }

  const idemKey = req.headers['idempotency-key'] || null;
  let body = {};
  if (raw.length) {
    try { body = JSON.parse(raw.toString('utf8')); }
    catch { fail(res, 'INVALID_REQUEST', '请求体不是合法 JSON'); return; }
  }

  // 幂等：写操作命中则返回首次的 body。
  if (idemKey && method !== 'GET') {
    const cached = lookupIdempotency(idemKey, reqPath);
    if (cached) { sendJson(res, cached.status, cached.body); return; }
  }

  const adapter = currentAdapter();

  try {
    // ---- GET /rt/health ----
    if (url.pathname === '/rt/health' && method === 'GET') {
      sendJson(res, 200, {
        ok: true,
        capacity: { maxInstances: 100, usedInstances: (adapter._instances ? adapter._instances.size : 0) },
        provider: adapter.name
      });
      return;
    }

    // ---- POST /rt/instances（provision）----
    if (url.pathname === '/rt/instances' && method === 'POST') {
      if (!idemKey) { fail(res, 'INVALID_REQUEST', '写操作必须带 Idempotency-Key'); return; }
      const argv = body && body.command && body.command.argv;
      // **argv 验签**（ADR-6，6 字段口径）：不通过 → 403，绝不执行。
      try {
        verifyArgvSig(body.versionId, argv, body.command && body.command.sig, {
          runtime: body.runtime,
          imageRef: body.imageRef,
          env: body.env,
          egressAllowlist: body.egressAllowlist
        });
      } catch (e) {
        fail(res, 'FORBIDDEN', e.message);
        return;
      }
      // 出网白名单校验（拒绝非法条目）。
      const policy = egress.createEgressPolicy(body.egressAllowlist || []);
      if (policy.errors.length) {
        fail(res, 'INVALID_REQUEST', '出网白名单不合法：' + policy.errors.map(e => e.reason).join('; '));
        return;
      }
      const result = await adapter.provision(body, idemKey);
      const payload = Object.assign({ ok: true, instanceId: body.instanceId, state: 'PROVISIONING', createdAt: new Date().toISOString() }, result);
      saveIdempotency(idemKey, reqPath, 201, payload);
      sendJson(res, 201, payload);
      return;
    }

    // ---- POST /rt/builds ----
    if (url.pathname === '/rt/builds' && method === 'POST') {
      if (!idemKey) { fail(res, 'INVALID_REQUEST', '写操作必须带 Idempotency-Key'); return; }
      const result = await adapter.build(body);
      const payload = Object.assign({ ok: true }, result);
      saveIdempotency(idemKey, reqPath, 202, payload);
      sendJson(res, 202, payload);
      return;
    }

    // ---- /rt/instances/:id/... ----
    const m = /^\/rt\/instances\/([^/]+)(?:\/(\w+))?$/.exec(url.pathname);
    if (m) {
      const instanceId = decodeURIComponent(m[1]);
      const action = m[2] || '';

      // DELETE /rt/instances/:id（release）
      if (!action && method === 'DELETE') {
        const graceSec = url.searchParams.get('graceSec');
        const result = await adapter.release(instanceId, graceSec === null ? undefined : parseInt(graceSec, 10));
        const payload = Object.assign({ ok: true, instanceId, state: 'STOPPED', stoppedAt: new Date().toISOString() }, result);
        saveIdempotency(idemKey, reqPath, 200, payload);
        sendJson(res, 200, payload);
        return;
      }

      // POST /rt/instances/:id/restart
      if (action === 'restart' && method === 'POST') {
        const result = await adapter.restart(instanceId, body.reason);
        const payload = Object.assign({ ok: true, instanceId, state: 'STARTING' }, result);
        saveIdempotency(idemKey, reqPath, 202, payload);
        sendJson(res, 202, payload);
        return;
      }

      // GET /rt/instances/:id/status
      if (action === 'status' && method === 'GET') {
        const result = await adapter.status(instanceId);
        sendJson(res, 200, Object.assign({ ok: true, instanceId }, result));
        return;
      }

      // GET /rt/instances/:id/logs
      if (action === 'logs' && method === 'GET') {
        const cursor = url.searchParams.get('cursor');
        const limit = url.searchParams.get('limit');
        const stream = url.searchParams.get('stream');
        const result = await adapter.logs(instanceId, cursor, limit);
        sendJson(res, 200, Object.assign({ ok: true }, result, { stream: stream || 'stderr' }));
        return;
      }

      // POST /rt/instances/:id/invoke
      if (action === 'invoke' && method === 'POST') {
        const rpc = body && body.rpc;
        // MCP 2025-06-18 已移除 batch → 拒绝数组。
        if (!rpc || typeof rpc !== 'object' || Array.isArray(rpc)) {
          fail(res, 'INVALID_REQUEST', 'rpc 必须是单个 JSON-RPC 消息（不支持 batch）');
          return;
        }
        try {
          const result = await adapter.invoke(instanceId, rpc, body.timeoutMs);
          sendJson(res, 200, Object.assign({ ok: true }, result));
        } catch (e) {
          const code = e && e.code === 'INVOKE_TIMEOUT' ? 'INVOKE_TIMEOUT' : 'INVOKE_FAILED';
          sendJson(res, 200, {
            ok: false,
            error: { code, message: e && e.message ? e.message : '调用失败' },
            stderrTail: (e && e.stderrTail) || '',
            elapsedMs: e && e.elapsedMs
          });
        }
        return;
      }
    }

    // ---- POST /rt/events（运行面 → 控制面方向的本地上报入口）----
    if (url.pathname === '/rt/events' && method === 'POST') {
      const events = Array.isArray(body.events) ? body.events : [];
      sendJson(res, 202, { ok: true, accepted: events.length, cursor: String(events.length) });
      return;
    }

    fail(res, 'NOT_FOUND', '未找到该端点');
  } catch (e) {
    const code = (e && e.code) || 'UPSTREAM_UNAVAILABLE';
    fail(res, code, e && e.message ? e.message : '内部错误');
  }
}

// ---------------------------------------------------------------------------
// 启动
// ---------------------------------------------------------------------------

function createServer() {
  const useTls = !!(TLS_CERT && TLS_KEY);
  if (useTls) {
    const opts = {
      cert: fs.readFileSync(TLS_CERT),
      key: fs.readFileSync(TLS_KEY)
    };
    if (TLS_CA) opts.ca = fs.readFileSync(TLS_CA);
    opts.requestCert = true;          // mTLS：要求客户端证书
    opts.rejectUnauthorized = true;   // 必须由受信 CA 签发
    return https.createServer(opts, handleRequest);
  }
  return http.createServer(handleRequest);
}

function start(port, host) {
  // P1-6：启动时**先探一次 provider** —— 配置错误（如 A2M_RUNTIME_PROVIDER="k8"）
  // 在启动时即炸掉（fail fast），而不是等到首个请求才发现自己在跑无沙箱的 mock。
  const adapter = currentAdapter();
  const useTls = !!(TLS_CERT && TLS_KEY);
  const server = createServer();
  const p = Number(port) > 0 ? Number(port) : PORT;
  const h = host || HOST;
  return new Promise((resolve, reject) => {
    server.listen(p, h, () => resolve(server));
    server.on('error', reject);
    // 把 provider 名挂在 server 上，供启动日志打印。
    server.providerName = adapter.name;
  });
}

module.exports = {
  PORT,
  HOST,
  MAX_BODY_BYTES,
  MAX_CLOCK_SKEW_SEC,
  NONCE_TTL_MS,
  IDEMPOTENCY_TTL_MS,
  sign,
  bodyDigest,
  verifyArgvSig,
  verifySignature,
  handleRequest,
  createServer,
  start,
  currentAdapter,
  _state: { nonces, idempotency }
};

if (require.main === module) {
  start().then((server) => {
    const addr = server.address();
    const scheme = (TLS_CERT && TLS_KEY) ? 'https' : 'http';
    process.stderr.write(`[runtime-plane] 监听 ${scheme}://${addr.address}:${addr.port}（provider=${currentAdapter().name}）\n`);
  }).catch((e) => {
    process.stderr.write(`[runtime-plane] 启动失败：${e.message}\n`);
    process.exit(1);
  });
}
