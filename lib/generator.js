'use strict';

// 核心生成器逻辑：从 api2mcp v0.2.0 的 server.js 抽取，行为保持一致。
// 供 Cloud HTTP 服务在内存中解析 spec、构建工具、代理调用上游 API。
// 零依赖。stdout 不输出任何内容（HTTP 服务由 server.js 控制）。

const SERVER_NAME = 'api2mcp-cloud';
const SERVER_VERSION = '0.2.0';
const PROTOCOL_VERSION = '2025-06-18';
const HTTP_METHODS = ['get', 'post', 'put', 'delete', 'patch', 'head', 'options'];
const RETRYABLE_STATUS = new Set([408, 425, 429, 500, 502, 503, 504]);

function log(msg) { process.stderr.write(`[api2mcp-cloud] ${msg}\n`); }

function toolNameFromOperationId(operationId) {
  let rawName = String(operationId || '').replace(/^\//, '');
  const parts = rawName.split('_');
  if (parts.length >= 3 && /^(get|post|put|delete|patch|head|options)$/i.test(parts[parts.length - 1])) {
    rawName = parts.slice(0, 2).join('_').replace(/_+$/, '') || rawName;
  }
  return rawName;
}

function safeToolName(raw, used) {
  let name = String(raw || 'api')
    .replace(/[^a-zA-Z0-9_]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toLowerCase() || 'api';
  if (!/^[a-z]/.test(name)) name = `api_${name}`;
  if (used.has(name)) {
    let i = 2;
    while (used.has(`${name}_${i}`)) i++;
    name = `${name}_${i}`;
  }
  used.add(name);
  return name;
}

function resolveSchema(schema, spec, depth) {
  if (!schema || depth > 10) return { type: 'object' };
  if (schema.$ref && schema.$ref.startsWith('#/')) {
    const parts = schema.$ref.slice(2).split('/');
    let node = spec;
    for (const p of parts) node = node && node[p];
    if (!node) return { type: 'object' };
    return Object.assign({}, resolveSchema(node, spec, depth + 1), { description: schema.description || node.description });
  }
  if (Array.isArray(schema.allOf)) {
    const merged = { type: 'object', properties: {}, required: [] };
    for (const part of schema.allOf) {
      const r = resolveSchema(part, spec, depth + 1);
      if (r.properties) Object.assign(merged.properties, r.properties);
      if (r.required) merged.required.push(...r.required);
      if (r.type && r.type !== 'object') merged.type = r.type;
    }
    merged.required = Array.from(new Set(merged.required));
    if (!merged.required.length) delete merged.required;
    if (schema.description) merged.description = schema.description;
    return merged;
  }
  if (Array.isArray(schema.anyOf) || Array.isArray(schema.oneOf)) {
    const branches = schema.anyOf || schema.oneOf;
    const nonNull = branches.filter(b => b && b.type !== 'null' && !(Array.isArray(b.type) && b.type.indexOf('null') !== -1));
    const primary = nonNull.length ? nonNull[0] : branches[0];
    const resolved = primary ? resolveSchema(primary, spec, depth + 1) : { type: 'string' };
    if (branches.length !== nonNull.length) resolved.nullable = true;
    if (schema.description && !resolved.description) resolved.description = schema.description;
    return resolved;
  }
  const out = {};
  for (const key of ['type', 'description', 'enum', 'items', 'properties', 'required', 'format', 'default', 'nullable', 'minimum', 'maximum', 'minLength', 'maxLength']) {
    if (schema[key] === undefined) continue;
    if (key === 'items') out.items = resolveSchema(schema.items, spec, depth + 1);
    else if (key === 'properties') {
      out.properties = {};
      for (const [k, v] of Object.entries(schema.properties)) out.properties[k] = resolveSchema(v, spec, depth + 1);
    } else out[key] = schema[key];
  }
  if (Array.isArray(out.type)) {
    const nonNull = out.type.filter(t => t !== 'null');
    out.type = nonNull.length ? nonNull[0] : 'string';
    if (schema.type.includes('null')) out.nullable = true;
  }
  return out;
}

function operationInputSchema(op, spec) {
  const properties = {};
  const required = [];
  const locations = {};

  for (const p of (op.parameters || [])) {
    if (!p || !p.name) continue;
    properties[p.name] = resolveSchema(p.schema || {}, spec, 0);
    if (p.description && !properties[p.name].description) properties[p.name].description = p.description;
    locations[p.name] = p.in || 'query';
    if (p.required) required.push(p.name);
  }

  const body = op.requestBody;
  if (body) {
    const content = body.content || {};
    const jsonKey = Object.keys(content).find(k => k.toLowerCase().includes('json')) || Object.keys(content)[0];
    if (jsonKey && content[jsonKey] && content[jsonKey].schema) {
      const schema = resolveSchema(content[jsonKey].schema, spec, 0);
      if (schema.type === 'object' && schema.properties) {
        for (const [k, v] of Object.entries(schema.properties)) {
          properties[k] = Object.assign({ description: '请求体字段' }, v);
          locations[k] = 'body';
        }
        if (schema.required) for (const k of schema.required) if (!required.includes(k)) required.push(k);
      } else {
        properties.body = Object.assign({ description: '请求体' }, schema);
        locations.body = 'bodyRaw';
      }
      if (body.required && !(schema.type === 'object' && schema.properties) && !required.includes('body')) {
        required.push('body');
      }
    }
  }

  const schema = { type: 'object', properties };
  if (required.length) schema.required = required;
  return { schema, locations };
}

function buildTools(spec, opts) {
  const tools = [];
  const used = new Set();
  const allowWrite = !!(opts && opts.allowWrite);
  for (const [p, item] of Object.entries(spec.paths || {})) {
    for (const [method, op] of Object.entries(item || {})) {
      const m = method.toLowerCase();
      if (!HTTP_METHODS.includes(m)) continue;
      if (!allowWrite && !['get', 'head', 'options'].includes(m)) continue;
      const rawName = toolNameFromOperationId(op.operationId || `${m}_${p}`);
      const name = safeToolName(rawName, used);
      const { schema, locations } = operationInputSchema(op, spec);
      const desc = [op.summary || '', op.description || '', `${m.toUpperCase()} ${p}`].filter(Boolean).join(' — ').slice(0, 400);
      tools.push({
        name,
        description: desc,
        inputSchema: schema,
        _meta: { method: m, path: p, locations, operationId: op.operationId || null }
      });
    }
  }
  return tools;
}

function detectAuthRequirements(spec) {
  const schemes = (spec.components && spec.components.securitySchemes) || {};
  const schemeNames = Object.keys(schemes);
  if (!schemeNames.length) return [];
  const out = [];
  for (const name of schemeNames) {
    const s = schemes[name] || {};
    if (s.type === 'http' && /^bearer$/i.test(s.scheme || '')) {
      out.push({ name, type: 'bearer' });
    } else if (s.type === 'apiKey') {
      out.push({ name, type: 'apiKey', location: s.in || 'header', param: s.name || '' });
    } else if (s.type === 'oauth2') {
      out.push({ name, type: 'oauth2' });
    } else {
      out.push({ name, type: s.type || 'unknown' });
    }
  }
  return out;
}

function substitutePath(tpl, args) {
  return tpl.replace(/\{([^}]+)\}/g, (_, key) => {
    const v = args[key];
    return v === undefined || v === null ? `{${key}}` : encodeURIComponent(String(v));
  });
}

function buildRequest(tool, args, opts) {
  const meta = tool._meta;
  let url = String(opts.baseUrl).replace(/\/+$/, '') + substitutePath(meta.path, args);
  const query = new URLSearchParams();
  const body = {};
  let hasBody = false;
  const headers = Object.assign({ Accept: 'application/json' }, opts.headers || {});

  for (const [key, value] of Object.entries(args || {})) {
    if (value === undefined || value === null) continue;
    const loc = meta.locations[key];
    if (loc === 'path' || loc === 'header') continue;
    if (loc === 'query') query.append(key, String(value));
    else if (loc === 'body') { body[key] = value; hasBody = true; }
    else if (loc === 'bodyRaw') {
      headers['Content-Type'] = 'application/json';
      return { url, headers, body: JSON.stringify(value), method: meta.method };
    }
  }
  if (query.toString()) url += (url.includes('?') ? '&' : '?') + query.toString();
  if (hasBody) {
    headers['Content-Type'] = 'application/json';
    return { url, headers, body: JSON.stringify(body), method: meta.method };
  }
  return { url, headers, body: null, method: meta.method };
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

function parseErrorBody(status, text) {
  let payload;
  try { payload = JSON.parse(text); } catch { payload = text; }
  let message = '';
  if (payload && typeof payload === 'object') {
    message = payload.detail || payload.message || payload.error || payload.title || '';
    if (!message && typeof payload.error === 'object') message = payload.error.message || '';
  } else if (typeof payload === 'string') {
    message = payload.slice(0, 500);
  }
  return { status, message: String(message).slice(0, 1000), body: payload };
}

async function invoke(tool, args, opts) {
  const req = buildRequest(tool, args, opts);
  const endpoint = `${req.method.toUpperCase()} ${req.url}`;
  let lastErr = null;
  const maxAttempts = (opts.retry || 0) + 1;
  const timeoutMs = opts.timeoutMs || 15000;
  const retryDelayMs = opts.retryDelayMs || 500;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(req.url, {
        method: req.method,
        headers: req.headers,
        body: req.body,
        signal: controller.signal
      });
      const text = await res.text();

      if (RETRYABLE_STATUS.has(res.status) && attempt < maxAttempts) {
        const retryAfter = res.headers.get('retry-after');
        let delay = retryDelayMs * Math.pow(2, attempt - 1);
        if (retryAfter) {
          const secs = Number(retryAfter);
          if (Number.isFinite(secs)) delay = Math.max(delay, secs * 1000);
        }
        clearTimeout(timer);
        await sleep(delay);
        continue;
      }

      let payload;
      try { payload = JSON.parse(text); } catch { payload = text; }
      const out = {
        status: res.status,
        ok: res.ok,
        endpoint,
        attempts: attempt,
        data: payload
      };
      if (!res.ok) out.error = parseErrorBody(res.status, text);
      return {
        content: [{ type: 'text', text: JSON.stringify(out, null, 2) }],
        isError: !res.ok
      };
    } catch (err) {
      lastErr = err;
      if (attempt < maxAttempts) {
        const delay = retryDelayMs * Math.pow(2, attempt - 1);
        clearTimeout(timer);
        await sleep(delay);
        continue;
      }
      clearTimeout(timer);
      return {
        content: [{ type: 'text', text: JSON.stringify({ error: err.message, endpoint, attempts: attempt }, null, 2) }],
        isError: true
      };
    } finally { clearTimeout(timer); }
  }
  return {
    content: [{ type: 'text', text: JSON.stringify({ error: lastErr ? lastErr.message : 'unknown', endpoint }, null, 2) }],
    isError: true
  };
}

// 校验 spec 合法性，返回摘要信息。
function validateSpec(spec) {
  if (!spec || typeof spec !== 'object') throw new Error('spec 必须是 JSON 对象');
  if (!spec.openapi && !spec.swagger) throw new Error('不是有效的 OpenAPI 定义（缺少 openapi / swagger 字段）');
  if (!spec.paths || typeof spec.paths !== 'object') throw new Error('spec 缺少 paths 字段');
  const serverUrl = (spec.servers && spec.servers[0] && spec.servers[0].url) || '';
  return {
    title: (spec.info && spec.info.title) || 'Untitled API',
    version: (spec.info && spec.info.version) || '',
    serverUrl,
    pathCount: Object.keys(spec.paths).length
  };
}

module.exports = {
  SERVER_NAME,
  SERVER_VERSION,
  PROTOCOL_VERSION,
  log,
  buildTools,
  detectAuthRequirements,
  buildRequest,
  invoke,
  validateSpec,
  resolveSchema
};
