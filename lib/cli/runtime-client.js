'use strict';

// 运行面 HTTP 客户端：mTLS + HMAC 签名、幂等键、重试退避、超时、错误码归一。
// 依据《架构设计》§3（契约）与 ADR-5 / ADR-6：
//   - **mTLS**：客户端证书 + 服务端 CA（独立于公网 CA）；
//   - **HMAC 签名**（双保险）：
//       X-A2M-Signature = HMAC-SHA256(sharedSecret,
//         method + "\n" + path + "\n" + timestamp + "\n" + nonce + "\n" + sha256(body))
//     头：X-A2M-Timestamp / X-A2M-Nonce / X-A2M-Signature；
//     时钟允许偏差 ±300s；nonce 去重窗口 600s（运行面侧校验）；
//   - **写操作必须带 Idempotency-Key**；
//   - 响应包络：成功 { ok: true, ... }；失败 { ok: false, error: { code, message } }；
//   - 错误码归一表见 §3.8（INVALID_REQUEST / UNAUTHORIZED / FORBIDDEN / NOT_FOUND /
//     INSTANCE_EXISTS / CONCURRENCY_LIMITED / QUOTA_EXCEEDED / RATE_LIMITED /
//     TIMEOUT / INVOKE_TIMEOUT / INVOKE_FAILED / SANDBOX_VIOLATION / BUILD_FAILED /
//     UPSTREAM_UNAVAILABLE）。
// 零依赖，仅用 Node 内置模块。

const http = require('node:http');
const https = require('node:https');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

// 签名时钟允许偏差（秒）。
const MAX_CLOCK_SKEW_SEC = 300;

// 默认超时（毫秒）。建连 3s（§4.6）；整体超时按操作类型覆盖。
const DEFAULT_CONNECT_TIMEOUT_MS = 3000;
const DEFAULT_TIMEOUT_MS = 30000;

// 默认重试次数与退避。
const DEFAULT_RETRIES = 2;
const DEFAULT_BACKOFF_MS = 200;
const DEFAULT_MAX_BACKOFF_MS = 2000;

// 响应体上限：4MB（契约 §1 表格「响应体上限 4MB」）。
const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;

// 错误码全表（§3.8）→ HTTP 状态。归一后统一返回。
const ERROR_CODES = {
  INVALID_REQUEST: 400,
  UNAUTHORIZED: 401,
  FORBIDDEN: 403,
  NOT_FOUND: 404,
  INSTANCE_EXISTS: 409,
  CONCURRENCY_LIMITED: 429,
  QUOTA_EXCEEDED: 429,
  RATE_LIMITED: 429,
  TIMEOUT: 504,
  INVOKE_TIMEOUT: 200,
  INVOKE_FAILED: 200,
  SANDBOX_VIOLATION: 403,
  BUILD_FAILED: 200,
  UPSTREAM_UNAVAILABLE: 503,
  // 控制面本地错误：响应体超限（不进契约表，但需要明确归一）。
  RESPONSE_TOO_LARGE: 502
};

// 可重试的错误码集合。
// P1-2：契约 §2 明确标注 CONCURRENCY_LIMITED「是（排队 ≤20）」，必须纳入可重试集合。
const RETRYABLE_CODES = new Set([
  'UPSTREAM_UNAVAILABLE',
  'RATE_LIMITED',
  'TIMEOUT',
  'CONCURRENCY_LIMITED'
]);

// 归一错误码：未知码映射为 UPSTREAM_UNAVAILABLE。
function normalizeErrorCode(code) {
  const c = String(code || '').toUpperCase();
  if (Object.prototype.hasOwnProperty.call(ERROR_CODES, c)) return c;
  return 'UPSTREAM_UNAVAILABLE';
}

// 归一错误对象：{ code, message, httpStatus, retryable }。
function normalizeError(code, message, extra) {
  const c = normalizeErrorCode(code);
  return Object.assign({
    code: c,
    message: String(message || c),
    httpStatus: ERROR_CODES[c],
    retryable: RETRYABLE_CODES.has(c)
  }, extra || {});
}

// 计算请求体摘要（sha256 hex）。
function bodyDigest(body) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(body ? String(body) : '', 'utf8');
  return crypto.createHash('sha256').update(buf).digest('hex');
}

// 计算 HMAC 签名。规范见 §3.0。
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

// 客户端配置：
//   baseUrl        —— 运行面地址（必须 https://，除本地 mock 允许 http://）
//   sharedSecret   —— HMAC 共享密钥（Buffer 或字符串）
//   clientCert/clientKey/ca —— mTLS 材料（文件路径或 Buffer）
//   timeoutMs / connectTimeoutMs / retries / backoffMs
class RuntimeClient {
  constructor(options) {
    const opts = options || {};
    this.baseUrl = String(opts.baseUrl || process.env.A2M_RUNTIME_BASE_URL || '').replace(/\/+$/, '');
    this.sharedSecret = opts.sharedSecret !== undefined
      ? opts.sharedSecret
      : (process.env.A2M_RUNTIME_SHARED_SECRET || '');
    this.clientCert = this._readPem(opts.clientCert || process.env.A2M_RUNTIME_CLIENT_CERT);
    this.clientKey = this._readPem(opts.clientKey || process.env.A2M_RUNTIME_CLIENT_KEY);
    this.ca = this._readPem(opts.ca || process.env.A2M_RUNTIME_CA);
    this.timeoutMs = Number(opts.timeoutMs) > 0 ? Number(opts.timeoutMs) : DEFAULT_TIMEOUT_MS;
    this.connectTimeoutMs = Number(opts.connectTimeoutMs) > 0
      ? Number(opts.connectTimeoutMs) : DEFAULT_CONNECT_TIMEOUT_MS;
    this.retries = Number.isInteger(opts.retries) ? opts.retries : DEFAULT_RETRIES;
    this.backoffMs = Number(opts.backoffMs) > 0 ? Number(opts.backoffMs) : DEFAULT_BACKOFF_MS;
    this.maxBackoffMs = Number(opts.maxBackoffMs) > 0 ? Number(opts.maxBackoffMs) : DEFAULT_MAX_BACKOFF_MS;
    this.agent = opts.agent || null;
    // 便于测试：注入自定义 request 实现。
    this._requestImpl = opts.requestImpl || null;

    // P2-6：非本地开发环境**强制 https**（mTLS 的前提）。
    // 生产误配 http:// 会让 mTLS 形同虚设，这里直接拒绝启动。
    this.insecureHttpAllowed = opts.insecureHttpAllowed === true
      || String(process.env.A2M_RUNTIME_ALLOW_INSECURE_HTTP || '') === '1';
    this.baseUrlError = this._validateBaseUrl(this.baseUrl);
  }

  // 校验运行面地址。返回错误描述（null 表示通过）。
  _validateBaseUrl(url) {
    if (!url) return null;                     // 未配置：交给 request() 报错
    let u;
    try { u = new URL(url); } catch { return '运行面地址不是合法 URL'; }
    if (u.protocol === 'https:') return null;
    if (u.protocol !== 'http:') return `运行面地址协议必须是 http/https，收到 ${u.protocol}`;
    // http:// 只允许本地开发（localhost / 回环 / 私网调试地址）。
    const host = u.hostname.replace(/^\[|\]$/g, '');
    const isLocal = host === 'localhost' || host === '127.0.0.1' || host === '::1'
      || /^127\./.test(host) || /^10\./.test(host) || /^192\.168\./.test(host)
      || /^172\.(1[6-9]|2\d|3[01])\./.test(host);
    if (isLocal || this.insecureHttpAllowed) return null;
    return '运行面地址必须使用 https（mTLS 前提）；非本地地址不允许 http://';
  }

  // 读取 PEM：支持 Buffer / 文件路径。
  _readPem(v) {
    if (!v) return null;
    if (Buffer.isBuffer(v)) return v;
    try {
      return fs.readFileSync(path.resolve(String(v)));
    } catch {
      return null;
    }
  }

  // 是否具备签名能力。
  canSign() {
    return !!this.sharedSecret;
  }

  // 生成 16 字节 hex nonce。
  static newNonce() {
    return crypto.randomBytes(16).toString('hex');
  }

  // 构造请求头（含 HMAC 签名与幂等键）。
  buildHeaders(method, reqPath, body, extraHeaders, idempotencyKey) {
    const ts = new Date().toISOString();
    const nonce = RuntimeClient.newNonce();
    const headers = Object.assign({
      'Content-Type': 'application/json',
      'Accept': 'application/json',
      'X-A2M-Timestamp': ts,
      'X-A2M-Nonce': nonce
    }, extraHeaders || {});
    if (this.canSign()) {
      headers['X-A2M-Signature'] = sign(method, reqPath, ts, nonce, body, this.sharedSecret);
    }
    if (idempotencyKey) headers['Idempotency-Key'] = String(idempotencyKey);
    return headers;
  }

  // 单次请求（无重试）。返回 { ok, status, body } 或 { ok:false, error }。
  _once(method, reqPath, bodyObj, options) {
    const opts = options || {};
    const bodyText = bodyObj === undefined || bodyObj === null
      ? ''
      : JSON.stringify(bodyObj);
    const headers = this.buildHeaders(method, reqPath, bodyText, opts.headers, opts.idempotencyKey);
    const isHttps = this.baseUrl.startsWith('https://');
    const url = new URL(this.baseUrl + reqPath);
    const lib = isHttps ? https : http;

    const requestOptions = {
      method: String(method).toUpperCase(),
      hostname: url.hostname,
      port: url.port || (isHttps ? 443 : 80),
      path: url.pathname + url.search,
      headers: Object.assign({}, headers, { 'Content-Length': Buffer.byteLength(bodyText) })
    };
    if (isHttps) {
      if (this.clientCert) requestOptions.cert = this.clientCert;
      if (this.clientKey) requestOptions.key = this.clientKey;
      if (this.ca) requestOptions.ca = this.ca;
      requestOptions.rejectUnauthorized = opts.rejectUnauthorized !== false;
    }
    if (this.agent) requestOptions.agent = this.agent;

    const timeoutMs = Number(opts.timeoutMs) > 0 ? Number(opts.timeoutMs) : this.timeoutMs;

    return new Promise((resolve) => {
      let settled = false;
      let deadlineTimer = null;
      const done = (v) => {
        if (settled) return;
        settled = true;
        if (deadlineTimer) clearTimeout(deadlineTimer);
        resolve(v);
      };

      let req;
      try {
        req = lib.request(requestOptions, (res) => {
          const chunks = [];
          let size = 0;
          res.on('data', c => {
            size += c.length;
            // P0-5：超过响应体上限走**明确的错误路径**，而不是挂死。
            // （旧实现只 req.destroy()，res 上无 error/end 监听 → Promise 永不 resolve）
            if (size > MAX_RESPONSE_BYTES) {
              done({
                ok: false,
                status: res.statusCode || 0,
                error: normalizeError('RESPONSE_TOO_LARGE',
                  `运行面响应体超过 ${MAX_RESPONSE_BYTES} 字节上限`)
              });
              try { res.destroy(); } catch { /* 已断开 */ }
              try { req.destroy(); } catch { /* 已断开 */ }
              return;
            }
            chunks.push(c);
          });
          res.on('error', (e) => {
            done({
              ok: false,
              status: res.statusCode || 0,
              error: normalizeError('UPSTREAM_UNAVAILABLE', e && e.message)
            });
          });
          res.on('end', () => {
            const text = Buffer.concat(chunks).toString('utf8');
            let parsed = null;
            if (text) {
              try { parsed = JSON.parse(text); }
              catch { parsed = { ok: false, error: { code: 'INVALID_REQUEST', message: '运行面返回了非 JSON 响应' } }; }
            }
            const status = res.statusCode || 0;
            if (parsed && parsed.ok === false) {
              const err = normalizeError(
                parsed.error && parsed.error.code,
                parsed.error && parsed.error.message,
                { httpStatus: status, stderrTail: parsed.stderrTail, elapsedMs: parsed.elapsedMs }
              );
              done({ ok: false, status, error: err, body: parsed });
              return;
            }
            if (status >= 400) {
              const err = normalizeError(status === 401 ? 'UNAUTHORIZED' : 'UPSTREAM_UNAVAILABLE', `运行面返回 HTTP ${status}`, { httpStatus: status });
              done({ ok: false, status, error: err, body: parsed });
              return;
            }
            done({ ok: true, status, body: parsed || { ok: true } });
          });
        });
      } catch (e) {
        done({ ok: false, status: 0, error: normalizeError('UPSTREAM_UNAVAILABLE', e.message) });
        return;
      }

      // P0-4：**整体截止时间**（wall-clock deadline）。
      // req.setTimeout() 只是 socket 空闲超时 —— 服务端只要持续吐数据就永不 idle，
      // Promise 会永久挂起。因此必须用独立的定时器从「发请求开始」计总时长。
      deadlineTimer = setTimeout(() => {
        done({
          ok: false,
          status: 0,
          error: normalizeError('TIMEOUT', `运行面请求超过整体截止时间（${timeoutMs}ms）`)
        });
        try { req.destroy(new Error('运行面请求超时')); } catch { /* 已断开 */ }
      }, timeoutMs);
      if (deadlineTimer.unref) deadlineTimer.unref();

      // socket 空闲超时（辅助，不能替代整体截止时间）。
      req.setTimeout(timeoutMs, () => {
        try { req.destroy(new Error('运行面请求超时')); } catch { /* 已断开 */ }
      });
      req.on('error', (e) => {
        const isTimeout = /超时|timeout|ETIMEDOUT/i.test(String(e && e.message));
        done({
          ok: false,
          status: 0,
          error: normalizeError(isTimeout ? 'TIMEOUT' : 'UPSTREAM_UNAVAILABLE', e && e.message)
        });
      });
      if (bodyText) req.write(bodyText);
      req.end();
    });
  }

  // 带重试与指数退避的请求。
  async request(method, reqPath, bodyObj, options) {
    const opts = options || {};
    if (!this.baseUrl) {
      return { ok: false, status: 0, error: normalizeError('UPSTREAM_UNAVAILABLE', '未配置运行面地址') };
    }
    if (this.baseUrlError) {
      return { ok: false, status: 0, error: normalizeError('UPSTREAM_UNAVAILABLE', this.baseUrlError) };
    }
    if (opts.requestImpl) {
      return opts.requestImpl(method, reqPath, bodyObj, opts);
    }
    const maxAttempts = Math.max(1, this.retries + 1);
    let last = null;
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      const r = await this._once(method, reqPath, bodyObj, opts);
      if (r.ok) return r;
      last = r;
      const retryable = r.error && r.error.retryable;
      const noRetry = opts.noRetry === true || opts.retryable === false;
      if (!retryable || noRetry || attempt === maxAttempts - 1) return r;
      // 指数退避（带上限）。
      const wait = Math.min(this.maxBackoffMs, this.backoffMs * Math.pow(2, attempt));
      await new Promise(resolve => setTimeout(resolve, wait));
    }
    return last;
  }

  // -------------------------------------------------------------------------
  // §3 契约方法
  // -------------------------------------------------------------------------

  // POST /rt/instances —— provision（幂等）。
  async provision(spec, idempotencyKey) {
    return this.request('POST', '/rt/instances', spec, { idempotencyKey, timeoutMs: this.timeoutMs });
  }

  // DELETE /rt/instances/:id —— release。
  async release(runtimeInstanceId, graceSec) {
    const q = graceSec === undefined || graceSec === null ? '' : `?graceSec=${encodeURIComponent(graceSec)}`;
    return this.request('DELETE', `/rt/instances/${encodeURIComponent(runtimeInstanceId)}${q}`, undefined, {
      idempotencyKey: `rel-${runtimeInstanceId}`
    });
  }

  // POST /rt/instances/:id/restart。
  async restart(runtimeInstanceId, reason) {
    return this.request('POST', `/rt/instances/${encodeURIComponent(runtimeInstanceId)}/restart`,
      { reason: reason || 'manual' }, { idempotencyKey: `rst-${runtimeInstanceId}-${reason || 'manual'}` });
  }

  // GET /rt/instances/:id/status。
  async status(runtimeInstanceId) {
    return this.request('GET', `/rt/instances/${encodeURIComponent(runtimeInstanceId)}/status`, undefined, {});
  }

  // GET /rt/instances/:id/logs —— 增量拉取。
  async logs(runtimeInstanceId, cursor, limit, stream) {
    const q = [];
    if (cursor !== undefined && cursor !== null) q.push(`cursor=${encodeURIComponent(cursor)}`);
    if (limit !== undefined && limit !== null) q.push(`limit=${encodeURIComponent(limit)}`);
    if (stream) q.push(`stream=${encodeURIComponent(stream)}`);
    const qs = q.length ? '?' + q.join('&') : '';
    return this.request('GET', `/rt/instances/${encodeURIComponent(runtimeInstanceId)}/logs${qs}`, undefined, {});
  }

  // POST /rt/instances/:id/invoke —— JSON-RPC 透传。
  async invoke(runtimeInstanceId, rpc, timeoutMs, maxBytes) {
    return this.request('POST', `/rt/instances/${encodeURIComponent(runtimeInstanceId)}/invoke`,
      { rpc, timeoutMs: timeoutMs || 30000, maxBytes: maxBytes || 4 * 1024 * 1024 },
      { timeoutMs: (timeoutMs || 30000) + 5000 });
  }

  // GET /rt/health —— 健康检查。
  async health() {
    return this.request('GET', '/rt/health', undefined, { timeoutMs: this.connectTimeoutMs, noRetry: true });
  }

  // POST /rt/builds —— 触发构建。
  async createBuild(spec, idempotencyKey) {
    return this.request('POST', '/rt/builds', spec, { idempotencyKey });
  }
}

module.exports = {
  MAX_CLOCK_SKEW_SEC,
  DEFAULT_CONNECT_TIMEOUT_MS,
  DEFAULT_TIMEOUT_MS,
  DEFAULT_RETRIES,
  DEFAULT_BACKOFF_MS,
  DEFAULT_MAX_BACKOFF_MS,
  MAX_RESPONSE_BYTES,
  ERROR_CODES,
  RETRYABLE_CODES,
  RuntimeClient,
  normalizeError,
  normalizeErrorCode,
  bodyDigest,
  sign
};
