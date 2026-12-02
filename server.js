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
const generator = require('./lib/generator');
const store = require('./lib/store');

const PORT = parseInt(process.env.PORT || '3000', 10);
const PUBLIC_DIR = path.join(__dirname, 'public');
const FREE_QUOTA = 3;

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
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Owner-Key, Accept, Mcp-Session-Id');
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
  const key = req.headers['x-owner-key'];
  if (!key) return null;
  return crypto.createHash('sha256').update(String(key)).digest('hex');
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
  const list = store.readServices()
    .filter(s => s.ownerHash === oh)
    .map(store.publicView);
  return json(res, 200, { services: list, quota: FREE_QUOTA });
}

async function apiGenerate(req, res) {
  const oh = ownerHashFromReq(req);
  if (!oh) return json(res, 400, { error: '缺少 X-Owner-Key' });

  const body = await readJson(req);
  let spec = body.spec;
  if (typeof spec === 'string') {
    try { spec = JSON.parse(spec); }
    catch { return json(res, 400, { error: 'spec 字符串不是合法 JSON' }); }
  }
  let meta;
  try { meta = generator.validateSpec(spec); }
  catch (e) { return json(res, 400, { error: e.message }); }

  const owned = store.readServices().filter(s => s.ownerHash === oh);
  if (owned.length >= FREE_QUOTA) {
    return json(res, 403, { error: `免费额度为 ${FREE_QUOTA} 个 MCP Server，已达上限。`, code: 'QUOTA_EXCEEDED' });
  }

  const baseUrl = body.baseUrl || meta.serverUrl;
  if (!/^https?:\/\//i.test(baseUrl || '')) {
    return json(res, 400, { error: '需要有效的 baseUrl（http/https），或在 spec.servers 中提供。' });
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
  const patch = {};
  for (const key of ['name', 'allowWrite', 'baseUrl', 'retry', 'retryDelayMs', 'timeoutMs', 'headers']) {
    if (body[key] !== undefined) patch[key] = body[key];
  }
  if (patch.baseUrl && !/^https?:\/\//i.test(patch.baseUrl)) return json(res, 400, { error: 'baseUrl 无效' });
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

  // API Key 鉴权：Authorization: Bearer <key>
  const auth = req.headers.authorization || '';
  const key = /^Bearer\s+(.+)$/i.exec(auth.trim());
  if (!key || !store.verifyApiKey(record, key[1])) {
    return json(res, 401, { error: '无效的 API Key。请在请求头携带 Authorization: Bearer <apiKey>' });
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

const server = http.createServer(async (req, res) => {
  cors(res);
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }

  let url;
  try { url = new URL(req.url, `http://${req.headers.host || 'localhost'}`); }
  catch { return json(res, 400, { error: '无效 URL' }); }
  const p = url.pathname;

  try {
    // MCP 端点优先匹配
    const mcpMatch = /^\/mcp\/([a-z0-9-]+)\/?$/.exec(p);
    if (mcpMatch) return await handleMcpEndpoint(req, res, mcpMatch[1]);

    if (p === '/api/services' && req.method === 'GET') return await apiListServices(req, res);
    if (p === '/api/generate' && req.method === 'POST') return await apiGenerate(req, res);

    const testMatch = /^\/api\/services\/([a-zA-Z0-9]+)\/test$/.exec(p);
    if (testMatch && req.method === 'POST') return await apiTestTool(req, res, testMatch[1]);

    const statsMatch = /^\/api\/services\/([a-zA-Z0-9]+)\/stats$/.exec(p);
    if (statsMatch && req.method === 'GET') return await apiGetStats(req, res, statsMatch[1]);

    const svcMatch = /^\/api\/services\/([a-zA-Z0-9]+)(\/rotate-key)?$/.exec(p);
    if (svcMatch) {
      const id = svcMatch[1];
      if (svcMatch[2] && req.method === 'POST') return await apiRotateKey(req, res, id);
      if (req.method === 'GET') return await apiGetService(req, res, id);
      if (req.method === 'PUT') return await apiUpdateService(req, res, id);
      if (req.method === 'DELETE') return await apiDeleteService(req, res, id);
    }

    if (p === '/api/health') return json(res, 200, { ok: true, version: generator.SERVER_VERSION });

    if (req.method === 'GET' || req.method === 'HEAD') return serveStatic(res, p);
    return json(res, 404, { error: 'Not Found' });
  } catch (e) {
    generator.log(`request error: ${e.stack || e.message}`);
    if (!res.headersSent) return json(res, 500, { error: e.message });
    res.end();
  }
});

server.listen(PORT, '0.0.0.0', () => {
  generator.log(`api2mcp Cloud listening on http://0.0.0.0:${PORT}`);
  generator.log(`management UI: /  |  MCP endpoints: /mcp/:slug`);
});
