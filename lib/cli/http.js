'use strict';

// CLI 域 HTTP 工具：json() / cors() / readBody() / readJson() / ownerHashFromReq()。
// **不改 server.js**（零回归铁律）：这里是 server.js 同款实现的独立副本，
// 供 T06 挂载 CLI 路由时复用，避免把 CLI 逻辑混进既有文件。
// 与 server.js 的差异仅两处：
//   1. readBody 默认上限 1MB（架构设计 §4.6：CLI 请求体上限 1MB）；
//   2. cors() 额外暴露 CLI 需要的自定义头。
// 零依赖，仅用 Node 内置模块。

const crypto = require('node:crypto');
const auth = require('../auth');

// CLI 域默认请求体上限：1MB（§4.6「请求体上限 1MB（HTTP 入口），≤ 4MB」）。
const DEFAULT_BODY_LIMIT = 1024 * 1024;

// 写 JSON 响应。
function json(res, status, obj, extraHeaders) {
  const body = JSON.stringify(obj);
  res.writeHead(status, Object.assign({
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store'
  }, extraHeaders || {}));
  res.end(body);
}

// CORS 头。CLI 端点沿用现有开放策略（同 spec 模式），并暴露会话头。
function cors(res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,DELETE,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Owner-Key, Accept, Mcp-Session-Id, MCP-Protocol-Version, X-Mcp-Key, X-Api-Key, X-Session-Token');
  res.setHeader('Access-Control-Expose-Headers', 'Mcp-Session-Id');
}

// 读取请求体（字符串）。超限直接拒绝并断开。
function readBody(req, limitBytes) {
  const limit = limitBytes || DEFAULT_BODY_LIMIT;
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', chunk => {
      size += chunk.length;
      if (size > limit) {
        reject(new Error(`请求体过大（上限 ${Math.floor(limit / 1024)}KB）`));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

// 读取并解析 JSON 请求体。空体返回 {}；非法 JSON 抛错。
async function readJson(req, limitBytes) {
  const text = await readBody(req, limitBytes);
  if (!text) return {};
  try { return JSON.parse(text); }
  catch { throw new Error('请求体不是合法 JSON'); }
}

// 解析请求归属：
//   - 登录态：账号固定 ownerHash（换浏览器/清缓存都不丢工作区）；
//   - 匿名态：X-Owner-Key 的 SHA-256（与既有 spec 模式同一通道）。
function ownerHashFromReq(req) {
  const session = auth.resolveSession(req);
  if (session) return session.ownerHash;
  const key = req.headers && req.headers['x-owner-key'];
  if (!key) return null;
  return crypto.createHash('sha256').update(String(key)).digest('hex');
}

module.exports = {
  DEFAULT_BODY_LIMIT,
  json,
  cors,
  readBody,
  readJson,
  ownerHashFromReq
};
