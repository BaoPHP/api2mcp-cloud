'use strict';

// MCP Streamable HTTP 桥接：会话管理 + JSON-RPC 转发 + Accept 协商 + Origin 校验。
//
// 依据架构 §4（2025-06-18 规范）与 §4.7 的逐条核对：
//   - **单一端点**：POST / 同一路径处理消息；GET 无服务端推送需求 → 405（规范允许）。
//   - **Accept 宽容校验**（D11）：规范要求两个都带，但为兼容现有客户端，
//     缺 `text/event-stream` 时仍按 JSON 响应；缺 `application/json` 且含
//     `text/event-stream` → 走 SSE。
//   - **拒绝 batch**：MCP 2025-06-18 已移除 batch → 400 + `-32600`。
//   - **通知 / 响应 → 202**：无 body。
//   - **请求 → 200 + JSON-RPC 响应**。
//   - **Mcp-Session-Id**：initialize 成功时分配（base64url，可见 ASCII 0x21–0x7E）；
//     后续请求必须带；缺 → 400。
//   - **会话失效 → 404**：实例重启 / 回收 / 过期 → 404（规范要求，不是 bug）。
//   - **Origin 校验**（规范 MUST）：不在允许列表 → 403（防 DNS rebinding）。
//   - **MCP-Protocol-Version 头**：接受 2025-06-18（默认）/ 2025-03-26（降级）；其他 → 400。
//   - **配额超限**：HTTP 200 + result.isError=true + content 内嵌 QUOTA_EXCEEDED
//     （与既有 spec 模式逐字对齐）。
//
// 零依赖，仅用 Node 内置模块。

const crypto = require('node:crypto');
const cliStore = require('./store');
const registry = require('./registry');
const quota = require('./quota');
const usage = require('./usage');
const redact = require('./redact');
const generator = require('../generator');

// 支持的 MCP 协议版本（2025-06-18 默认，2025-03-26 降级兼容）。
const SUPPORTED_PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26'];
const DEFAULT_PROTOCOL_VERSION = '2025-06-18';

// 会话默认存活时间（2 小时空闲过期，架构 §4.4）。
const SESSION_TTL_MS = 2 * 60 * 60 * 1000;

// JSON-RPC 错误码。
const JSONRPC_PARSE_ERROR = -32700;
const JSONRPC_INVALID_REQUEST = -32600;
const JSONRPC_METHOD_NOT_FOUND = -32601;
const JSONRPC_INTERNAL_ERROR = -32603;
const JSONRPC_SERVER_ERROR = -32000;
// D9 会话失效（架构 §4.4.1）：-32001 + error.data 四字段。
const JSONRPC_SESSION_STALE = -32001;
// reasonDetail 六值枚举（§4.4.1 5c，六者必须可区分）。
const SESSION_STALE_REASONS = [
  'instance_recycled', 'instance_restarted', 'instance_crashed',
  'instance_stopped', 'session_expired', 'version_switched'
];

// ---------------------------------------------------------------------------
// 工具
// ---------------------------------------------------------------------------

function mcpError(id, code, message) {
  return { jsonrpc: '2.0', id: id === undefined ? null : id, error: { code, message } };
}

function mcpOk(id, result) {
  return { jsonrpc: '2.0', id, result };
}

// D9 会话失效（架构 §4.4.1 权威格式）。
// HTTP 404 + JSON-RPC error，code = **-32001**（规范保留区间 -32000~-32099），
// error.data 四字段固定：reason / reasonDetail / reinitializeRequired / action。
// 语义：404 =「会话失效，请重新 initialize」，**不是**服务故障。
function sessionStaleError(id, reasonDetail) {
  return {
    jsonrpc: '2.0',
    id: id === undefined || id === null ? null : id,
    error: {
      code: JSONRPC_SESSION_STALE,
      message: '会话已失效：服务实例已重启或空闲回收，请重新 initialize 以建立新会话。',
      data: {
        reason: 'SESSION_STALE',
        reasonDetail: String(reasonDetail || 'session_expired'),
        reinitializeRequired: true,
        action: 'Send a fresh initialize request without the Mcp-Session-Id header.'
      }
    }
  };
}

// 分配 sessionId：base64url（可见 ASCII 0x21–0x7E，符合规范）。
function newSessionId() {
  return 'McSt' + crypto.randomBytes(12).toString('base64url');
}

// Accept 头协商（宽容策略，架构 §4.7）。
// 返回 'json' | 'sse'。
function negotiate(acceptHeader) {
  const raw = String(acceptHeader || '').toLowerCase();
  const hasJson = raw.includes('application/json');
  const hasSse = raw.includes('text/event-stream');
  if (hasJson) return 'json';
  if (hasSse) return 'sse';
  // 都没有：按 JSON 处理（宽容）。
  return 'json';
}

// Origin 校验（规范 MUST）。返回 { ok, reason }。
// 规则：空 Origin（无浏览器上下文的非浏览器请求）放行；
//       否则必须命中允许列表（配置的公开域名 + 同源）。
function validateOrigin(origin, allowedOrigins) {
  const raw = String(origin || '').trim();
  if (!raw) return { ok: true, reason: '无 Origin 头（非浏览器请求）' };
  const list = Array.isArray(allowedOrigins) ? allowedOrigins : [];
  for (const item of list) {
    const s = String(item || '').trim();
    if (!s) continue;
    if (s === '*') return { ok: true, reason: '允许任意 Origin（开发模式）' };
    if (s.toLowerCase() === raw.toLowerCase()) return { ok: true, reason: 'Origin 命中允许列表' };
  }
  return { ok: false, reason: 'Origin 不在允许列表内（防 DNS rebinding）' };
}

// ---------------------------------------------------------------------------
// 桥接
// ---------------------------------------------------------------------------

class Bridge {
  /**
   * @param {object} options
   * @param {object} options.runtimeClient 运行面客户端（lib/cli/runtime-client.js 实例）
   * @param {string[]} [options.allowedOrigins]
   * @param {number} [options.sessionTtlMs]
   */
  constructor(options) {
    const opts = options || {};
    this.runtimeClient = opts.runtimeClient || null;
    this.allowedOrigins = Array.isArray(opts.allowedOrigins) ? opts.allowedOrigins : [];
    this.sessionTtlMs = Number(opts.sessionTtlMs) > 0 ? Number(opts.sessionTtlMs) : SESSION_TTL_MS;
  }

  // 解析会话（sessionId → 记录）。
  // **P1-7（架构 §4.4.1 D9 权威格式）**：会话失效必须**区分原因**，
  // 返回 { ok: true, session } 或 { ok: false, reasonDetail, reason }。
  // reasonDetail 六值枚举（§4.4.1 5c）：
  //   instance_recycled / instance_restarted / instance_crashed /
  //   instance_stopped / session_expired / version_switched
  resolveSession(sessionId) {
    const stale = (reasonDetail) => ({ ok: false, reason: 'SESSION_STALE', reasonDetail });
    // 无 / 未知的 sessionId → 会话超时（客户端拿着旧 id，或来自已重启的进程）。
    if (!sessionId) return stale('session_expired');
    const rec = cliStore.readSessions().find(s => s && s.sessionId === sessionId);
    if (!rec) return stale('session_expired');
    // 会话 TTL 过期 → session_expired。
    if (rec.expiresAt && Date.parse(rec.expiresAt) <= Date.now()) {
      return stale('session_expired');
    }
    // 实例记录被删除（显式删除服务）→ instance_stopped。
    const inst = registry.getInstance(rec.ownerHash, rec.instanceId);
    if (!inst) return stale('instance_stopped');
    // 活动版本已切换 → version_switched（客户端需要对新版本重新 initialize）。
    const server = registry.getServer(rec.ownerHash, rec.serverId);
    if (server && server.activeVersionId && rec.versionId
      && server.activeVersionId !== rec.versionId) {
      return stale('version_switched');
    }
    // 实例崩溃 → instance_crashed。
    if (inst.state === 'FAILED') return stale('instance_crashed');
    // 实例重启（runtimeInstanceId 变化）→ instance_restarted（架构 §4.4）。
    if (rec.runtimeInstanceId && inst.runtimeInstanceId
      && rec.runtimeInstanceId !== inst.runtimeInstanceId) {
      return stale('instance_restarted');
    }
    // 实例已无运行面句柄（回收 / 从未起起来）→ instance_recycled。
    if (!inst.runtimeInstanceId) return stale('instance_recycled');
    // 实例已停止（release / 显式停止）→ instance_stopped。
    if (inst.state === 'STOPPED') return stale('instance_stopped');
    return { ok: true, session: rec };
  }

  // 创建会话记录。
  _createSession(ownerHash, serverId, versionId, instanceId, runtimeInstanceId, protocolVersion, clientInfo) {
    const sessionId = newSessionId();
    const now = Date.now();
    const record = {
      sessionId,
      serverId,
      versionId,
      instanceId,
      runtimeInstanceId: runtimeInstanceId || null,
      ownerHash,
      protocolVersion: protocolVersion || DEFAULT_PROTOCOL_VERSION,
      clientInfo: clientInfo || null,
      createdAt: new Date(now).toISOString(),
      lastSeenAt: new Date(now).toISOString(),
      expiresAt: new Date(now + this.sessionTtlMs).toISOString(),
      state: 'ACTIVE'
    };
    cliStore.mutateSessions(list => { list.push(record); return list; });
    return record;
  }

  // 触碰会话（延长最后活跃时间）。
  _touchSession(sessionId) {
    cliStore.mutateSessions(list => {
      const idx = list.findIndex(s => s && s.sessionId === sessionId);
      if (idx < 0) return list;
      const now = Date.now();
      list[idx].lastSeenAt = new Date(now).toISOString();
      list[idx].expiresAt = new Date(now + this.sessionTtlMs).toISOString();
      return list;
    });
  }

  // 结束会话。
  _endSession(sessionId) {
    cliStore.mutateSessions(list => list.filter(s => !(s && s.sessionId === sessionId)));
  }

  /**
   * 处理 POST（客户端发消息）。
   * @param {object} req  Node 原生 req（需 headers / method）
   * @param {object} res  Node 原生 res
   * @param {string} slug 服务 slug
   * @param {object} [ctx] { ownerHash, body, accept, origin, protocolVersion, sessionId }
   * @returns {Promise<object>} { status, body, headers }
   */
  async handlePost(req, res, slug, ctx) {
    const c = ctx || {};

    // 1) Origin 校验（规范 MUST → 403）。
    const origin = validateOrigin(c.origin, this.allowedOrigins);
    if (!origin.ok) {
      return { status: 403, body: mcpError(null, JSONRPC_INVALID_REQUEST, origin.reason) };
    }

    // 2) 协议版本校验（不支持 → 400）。
    const proto = String(c.protocolVersion || DEFAULT_PROTOCOL_VERSION);
    if (!SUPPORTED_PROTOCOL_VERSIONS.includes(proto)) {
      return {
        status: 400,
        body: mcpError(null, JSONRPC_INVALID_REQUEST, `不支持的 MCP 协议版本：${proto}`)
      };
    }

    // 3) 解析服务（owner 隔离）。
    const server = registry.getServerBySlug(c.ownerHash, slug);
    if (!server) {
      return { status: 404, body: mcpError(null, JSONRPC_INVALID_REQUEST, '服务不存在') };
    }

    // 4) 解析请求体。
    const body = c.body;
    if (body === undefined || body === null) {
      return { status: 400, body: mcpError(null, JSONRPC_PARSE_ERROR, 'Parse error') };
    }
    // batch 被 MCP 2025-06-18 移除 → 400 + -32600。
    if (Array.isArray(body)) {
      return { status: 400, body: mcpError(null, JSONRPC_INVALID_REQUEST, 'Invalid Request：MCP 2025-06-18 不支持 batch') };
    }
    if (typeof body !== 'object') {
      return { status: 400, body: mcpError(null, JSONRPC_INVALID_REQUEST, 'Invalid Request') };
    }

    const isInitialize = body.method === 'initialize';
    const sessionId = c.sessionId || null;

    // 5) 会话校验（非 initialize 必须带 Mcp-Session-Id → 400）。
    let sess = null;
    if (!isInitialize) {
      if (!sessionId) {
        return { status: 400, body: mcpError(body.id, JSONRPC_INVALID_REQUEST, '缺少 Mcp-Session-Id 请求头') };
      }
      sess = this.resolveSession(sessionId);
      if (!sess.ok) {
        // 会话失效（实例重启 / 回收 / 过期）→ 404 + D9 权威格式（架构 §4.4.1）。
        return { status: 404, body: sessionStaleError(body.id, sess.reasonDetail) };
      }
      sess = sess.session;
    }

    // 6) 通知（无 id）→ 202 无 body。
    const isNotification = body.id === undefined || body.id === null;
    if (isNotification && !isInitialize) {
      // 转发给运行面（尽力而为），然后 202。
      if (this.runtimeClient && sess) {
        try {
          await this.runtimeClient.invoke(sess.instanceId, body, 5000);
        } catch { /* 通知失败不阻塞 */ }
      }
      return { status: 202, body: null };
    }

    // 7) 配额闸门（调用次数口径）。被拦下 → 200 + isError（与 spec 模式逐字对齐）。
    if (body.method === 'tools/call') {
      const check = quota.check(c.ownerHash, 'calls', { planId: c.planId });
      if (!check.ok) {
        quota.appendQuotaEvent(c.ownerHash, check.metric, check.used, check.limit);
        return {
          status: 200,
          body: mcpOk(body.id, quota.toMcpErrorResult(check.detail))
        };
      }
    }

    // 8) initialize：分配会话 + 转发。
    if (isInitialize) {
      const prepared = await this._ensureInstance(c.ownerHash, server);
      if (prepared.error) {
        return { status: prepared.status || 503, body: mcpError(body.id, JSONRPC_INTERNAL_ERROR, prepared.error) };
      }
      const forwarded = await this._forward(prepared.instance.runtimeInstanceId, body, prepared.timeoutMs);
      if (forwarded.error) {
        return { status: forwarded.status || 200, body: mcpError(body.id, JSONRPC_INTERNAL_ERROR, forwarded.error) };
      }
      const sess = this._createSession(
        c.ownerHash, server.id, prepared.versionId, prepared.instance.id,
        prepared.instance.runtimeInstanceId, proto, body.params && body.params.clientInfo
      );
      this._bindSessionInstance(sess.sessionId, prepared.instance.id, prepared.instance.runtimeInstanceId);
      return {
        status: 200,
        body: forwarded.rpc,
        headers: {
          'Mcp-Session-Id': sess.sessionId,
          'MCP-Protocol-Version': proto
        }
      };
    }

    // 9) 普通请求：转发给运行面。
    const instance = registry.getInstance(c.ownerHash, sess.instanceId);
    if (!instance || !instance.runtimeInstanceId) {
      return { status: 404, body: mcpError(body.id, JSONRPC_INVALID_REQUEST, '实例已回收，请重新 initialize') };
    }
    const forwarded = await this._forward(instance.runtimeInstanceId, body, this._timeoutFor(instance));
    if (forwarded.error) {
      return { status: 200, body: mcpError(body.id, JSONRPC_INTERNAL_ERROR, forwarded.error) };
    }
    this._touchSession(sessionId);

    // 记录调用次数（控制面是唯一权威采集点）。
    if (body.method === 'tools/call') {
      usage.recordCall(c.ownerHash, server.id, (body.params && body.params.name) || '', false, forwarded.elapsedMs);
    }
    return { status: 200, body: forwarded.rpc };
  }

  // 处理 GET（无服务端推送需求 → 405，规范允许）。
  handleGet(req, res, slug, ctx) {
    const c = ctx || {};
    const origin = validateOrigin(c.origin, this.allowedOrigins);
    if (!origin.ok) {
      return { status: 403, body: mcpError(null, JSONRPC_INVALID_REQUEST, origin.reason) };
    }
    return {
      status: 405,
      body: { error: 'Method Not Allowed', message: '本端点不提供服务端推送（SSE）' }
    };
  }

  // 处理 DELETE（终止会话）。
  handleDelete(req, res, slug, ctx) {
    const c = ctx || {};
    const sessionId = c.sessionId || null;
    if (!sessionId) {
      return { status: 400, body: { error: '缺少 Mcp-Session-Id 请求头' } };
    }
    const resolved = this.resolveSession(sessionId);
    if (!resolved.ok) {
      return { status: 404, body: { error: '会话不存在或已失效', reasonDetail: resolved.reasonDetail } };
    }
    this._endSession(sessionId);
    return { status: 200, body: { ok: true, terminated: true } };
  }

  // 把 runtimeInstanceId 写回会话（用于重启检测）。
  _bindSessionInstance(sessionId, instanceId, runtimeInstanceId) {
    cliStore.mutateSessions(list => {
      const idx = list.findIndex(s => s && s.sessionId === sessionId);
      if (idx < 0) return list;
      list[idx].instanceId = instanceId;
      list[idx].runtimeInstanceId = runtimeInstanceId || null;
      return list;
    });
  }

  // 调用超时（实例配置优先）。
  _timeoutFor(instance) {
    const server = instance ? registry.getServer(instance.ownerHash, instance.serverId) : null;
    const limits = server && server.config && server.config.limits;
    return (limits && limits.callTimeoutMs) || 30000;
  }

  // 确保有可用实例（无则 provision 一个）。
  async _ensureInstance(ownerHash, server) {
    const version = server.activeVersionId
      ? registry.getVersion(ownerHash, server.activeVersionId)
      : null;
    if (!version || version.state !== 'READY') {
      return { error: '服务没有可用版本（需先完成构建）' };
    }
    // 复用存活实例。
    const live = registry.listInstances(ownerHash, server.id)
      .filter(i => i && i.runtimeInstanceId
        && (i.state === 'RUNNING' || i.state === 'STARTING' || i.state === 'PROVISIONING' || i.state === 'IDLE'));
    if (live.length) {
      return { instance: live[0], versionId: version.id };
    }
    // 新建实例。
    const created = registry.createInstance(ownerHash, server.id, version.id, {});
    if (created.error) return { error: created.error };
    if (!this.runtimeClient) return { error: '未配置运行面客户端' };
    const provision = await this.runtimeClient.provision({
      instanceId: created.record.id,
      serverId: server.id,
      versionId: version.id,
      runtime: version.runtime,
      imageRef: version.imageRef,
      command: { argv: version.argv, sig: version.argvSig },
      env: server.config.env || {},
      secrets: [],
      limits: server.config.limits || {},
      egressAllowlist: version.egressAllowlist || [],
      network: { defaultPolicy: 'deny', dnsPolicy: 'revalidate-per-request' },
      metadata: { ownerHash }
    }, created.record.idempotencyKey);
    if (!provision.ok) {
      return { error: '运行面 provision 失败：' + (provision.error && provision.error.message) };
    }
    registry.touchInstance(ownerHash, created.record.id, { runtimeInstanceId: provision.body.runtimeInstanceId });
    registry.transitionInstance(ownerHash, created.record.id, 'RUNNING', { runtimeInstanceId: provision.body.runtimeInstanceId });
    const instance = registry.getInstance(ownerHash, created.record.id);
    return { instance, versionId: version.id };
  }

  // 转发 JSON-RPC 到运行面。
  async _forward(runtimeInstanceId, rpc, timeoutMs) {
    if (!this.runtimeClient) return { error: '未配置运行面客户端' };
    const res = await this.runtimeClient.invoke(runtimeInstanceId, rpc, timeoutMs);
    if (!res.ok) {
      const code = res.error && res.error.code === 'INVOKE_TIMEOUT' ? 'INVOKE_TIMEOUT' : 'INVOKE_FAILED';
      return { error: (res.error && res.error.message) || '运行面调用失败', code };
    }
    const rpcResponse = res.body && res.body.rpc ? res.body.rpc : null;
    if (!rpcResponse) return { error: '运行面未返回 JSON-RPC 响应' };
    // JSON-RPC 层错误（method not found 等）原样透传。
    return { rpc: rpcResponse, elapsedMs: res.body.elapsedMs };
  }
}

module.exports = {
  Bridge,
  SUPPORTED_PROTOCOL_VERSIONS,
  DEFAULT_PROTOCOL_VERSION,
  SESSION_TTL_MS,
  JSONRPC_PARSE_ERROR,
  JSONRPC_INVALID_REQUEST,
  JSONRPC_METHOD_NOT_FOUND,
  JSONRPC_INTERNAL_ERROR,
  JSONRPC_SERVER_ERROR,
  JSONRPC_SESSION_STALE,
  SESSION_STALE_REASONS,
  sessionStaleError,
  mcpError,
  mcpOk,
  newSessionId,
  negotiate,
  validateOrigin
};
