'use strict';

// 阶段 07 MVP 实现 · 第 2 周：协议兼容性（假设 2）+ 在线测试台 30 秒可用性（假设 4）
// 自包含：启动 mock 上游 + 本地 api2mcp-cloud 服务（独立 DATA_DIR），走完整链路。
// 零依赖，stdout 输出测试结果。

const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const CLOUD_PORT = 38912;
const MOCK_PORT = 38911;
const BASE = `http://127.0.0.1:${CLOUD_PORT}`;
const OWNER = 'verify-owner-key';
const DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'a2m-verify-'));
const CLOUD_DIR = path.join(__dirname, '..');

let pass = 0, fail = 0;
const failures = [];
function check(name, cond, detail) {
  if (cond) { pass++; console.log(`  PASS  ${name}`); }
  else { fail++; failures.push(name + (detail ? ' — ' + detail : '')); console.log(`  FAIL  ${name}${detail ? ' — ' + detail : ''}`); }
}
function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

async function request(url, { method = 'GET', headers = {}, body } = {}) {
  const res = await fetch(url, {
    method,
    headers: { 'Content-Type': 'application/json', ...headers },
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  const text = await res.text();
  let data;
  try { data = JSON.parse(text); } catch { data = text; }
  return { status: res.status, data, headers: res.headers };
}

async function waitForHealth(url, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try { const r = await request(url); if (r.status === 200) return true; } catch {}
    await sleep(200);
  }
  return false;
}

(async () => {
  // ---------- 启动 mock 上游 ----------
  const mock = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, path: req.url, items: [{ id: 1, name: 'alpha' }, { id: 2, name: 'beta' }] }));
  });
  await new Promise(resolve => mock.listen(MOCK_PORT, '127.0.0.1', resolve));

  // ---------- 启动 api2mcp-cloud（独立数据目录） ----------
  const cloud = spawn(process.execPath, ['server.js'], {
    cwd: CLOUD_DIR,
    env: { ...process.env, PORT: String(CLOUD_PORT), A2M_DATA_DIR: DATA_DIR },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let cloudLog = '';
  cloud.stdout.on('data', d => { cloudLog += d.toString(); });
  cloud.stderr.on('data', d => { cloudLog += d.toString(); });

  try {
    const healthy = await waitForHealth(`${BASE}/api/health`);
    check('本地服务健康检查 200', healthy, healthy ? '' : cloudLog.slice(-300));

    // ---------- 生成服务 ----------
    const spec = {
      openapi: '3.0.3',
      info: { title: 'Verify API', version: '1.0.0' },
      servers: [{ url: `http://127.0.0.1:${MOCK_PORT}` }],
      paths: {
        '/items': {
          get: {
            operationId: 'listItems',
            summary: 'List items',
            parameters: [{ name: 'limit', in: 'query', required: false, schema: { type: 'integer' } }],
            responses: { '200': { description: 'ok' } }
          }
        }
      }
    };

    console.log('\n=== 假设 4：在线测试台 30 秒可用性（生成→首次真实调用计时）===');
    const t0 = Date.now();
    const gen = await request(`${BASE}/api/generate`, {
      method: 'POST',
      headers: { 'X-Owner-Key': OWNER },
      body: { spec, name: 'verify', slug: 'verify' }
    });
    check('生成服务返回 201', gen.status === 201, `status=${gen.status} ${JSON.stringify(gen.data).slice(0, 200)}`);
    const apiKey = gen.data && gen.data.apiKey;
    const service = gen.data && gen.data.service;
    check('生成返回 API Key（仅此一次）', !!apiKey);
    check('生成返回 service id/slug', !!(service && service.id && service.slug));

    // ---------- 假设 2：协议兼容性完整握手 ----------
    console.log('\n=== 假设 2：MCP Streamable HTTP 协议兼容性（完整握手）===');
    const mcpUrl = `${BASE}/api/mcp/${service.slug}`;
    async function mcpCall(msg) {
      return request(mcpUrl, { method: 'POST', headers: { 'X-Mcp-Key': apiKey }, body: msg });
    }

    // 鉴权闸门
    const noAuth = await request(mcpUrl, { method: 'POST', body: { jsonrpc: '2.0', id: 0, method: 'ping' } });
    check('无 API Key 返回 401', noAuth.status === 401, `status=${noAuth.status}`);

    // initialize
    const init = await mcpCall({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {} } });
    check('initialize 返回 200', init.status === 200, `status=${init.status}`);
    check('initialize 返回 serverInfo', init.data && init.data.result && init.data.result.serverInfo && init.data.result.serverInfo.name, JSON.stringify(init.data).slice(0, 200));
    check('initialize 返回 capabilities.tools', init.data && init.data.result && init.data.result.capabilities && init.data.result.capabilities.tools, JSON.stringify(init.data).slice(0, 200));
    check('initialize 带 Mcp-Session-Id 响应头', !!init.headers.get('mcp-session-id'));

    // ping
    const ping = await mcpCall({ jsonrpc: '2.0', id: 2, method: 'ping' });
    check('ping 返回 200', ping.status === 200);
    check('ping result 为空对象', ping.data && ping.data.result && typeof ping.data.result === 'object');

    // tools/list（真实客户端从这里动态读取工具名，不硬编码）
    const list = await mcpCall({ jsonrpc: '2.0', id: 3, method: 'tools/list' });
    check('tools/list 返回 200', list.status === 200);
    check('tools/list 返回至少一个工具', list.data && list.data.result && Array.isArray(list.data.result.tools) && list.data.result.tools.length >= 1, JSON.stringify(list.data).slice(0, 200));
    const toolName = list.data && list.data.result && list.data.result.tools[0] && list.data.result.tools[0].name;
    check('工具名非空（safeToolName 已规范化为小写）', !!toolName && /^[a-z][a-z0-9_]*$/.test(toolName), `实际工具名=${toolName}`);

    // 在线测试台调用（用 tools/list 返回的真实工具名）
    console.log('\n=== 假设 4：在线测试台 30 秒可用性（生成→首次真实调用计时）===');
    const test = await request(`${BASE}/api/services/${service.id}/test`, {
      method: 'POST',
      headers: { 'X-Owner-Key': OWNER },
      body: { name: toolName, arguments: { limit: 2 } }
    });
    const totalMs = Date.now() - t0;
    check('在线测试台调用返回 200', test.status === 200, `status=${test.status}`);
    check('在线测试台真实调用成功（非错误）', test.data && test.data.isError === false, JSON.stringify(test.data).slice(0, 300));
    check('在线测试台返回上游真实数据', test.data && JSON.stringify(test.data.content || '').includes('alpha'), JSON.stringify(test.data).slice(0, 300));
    check('生成→首次调用总耗时 ≤30 秒', totalMs <= 30000, `耗时 ${totalMs}ms`);
    console.log(`  INFO  生成→首次真实调用总耗时：${totalMs}ms（工具名 ${toolName}）`);

    // tools/call（用 tools/list 返回的真实工具名）
    console.log('\n=== 假设 2（续）：tools/call 真实调用 ===');
    const call = await mcpCall({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: toolName, arguments: { limit: 2 } } });
    check('tools/call 返回 200', call.status === 200);
    check('tools/call 真实调用成功（非错误）', call.data && call.data.result && call.data.result.isError === false, JSON.stringify(call.data).slice(0, 300));
    check('tools/call 返回上游真实数据', call.data && JSON.stringify(call.data.result.content || '').includes('alpha'), JSON.stringify(call.data).slice(0, 300));

    // 错误路径：未知方法
    const unknown = await mcpCall({ jsonrpc: '2.0', id: 5, method: 'does/not/exist' });
    check('未知方法返回 JSON-RPC -32601', unknown.data && unknown.data.error && unknown.data.error.code === -32601, JSON.stringify(unknown.data).slice(0, 200));

    // GET 方法返回 405（Streamable HTTP stateless 规范）
    const getReq = await request(mcpUrl, { headers: { 'X-Mcp-Key': apiKey } });
    check('GET 端点返回 405（仅接受 POST）', getReq.status === 405, `status=${getReq.status}`);

  } finally {
    cloud.kill('SIGTERM');
    await new Promise(resolve => mock.close(resolve));
    try { fs.rmSync(DATA_DIR, { recursive: true, force: true }); } catch {}
  }

  console.log(`\n=== 结果：${pass}/${pass + fail} PASS ===`);
  if (fail) {
    console.log('失败项：');
    failures.forEach(f => console.log('  - ' + f));
    process.exit(1);
  }
})().catch(e => { console.error('验证脚本异常：', e); process.exit(1); });
