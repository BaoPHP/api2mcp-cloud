'use strict';

// api2mcp Cloud 端到端测试：启动真实 HTTP 服务，走完整链路。
// 覆盖：健康检查、鉴权隔离、生成、额度、MCP 协议握手、tools/list、
//       管理 API 隔离、更新、密钥轮换、删除、以及真实上游调用（mock HTTP）。

const { spawn } = require('child_process');
const http = require('http');
const fs = require('fs');
const path = require('path');
const os = require('os');

const ROOT = path.join(__dirname, '..');
const SERVER = path.join(ROOT, 'server.js');
const SPEC = path.join(__dirname, 'fixtures', 'petstore.openapi.json');

let pass = 0, fail = 0;
function ok(name) { console.log('PASS ' + name); pass++; }
function no(name, err) { console.log('FAIL ' + name + (err ? ' — ' + err : '')); fail++; }
function assert(cond, name, err) { if (cond) ok(name); else no(name, err); }

function freePort() {
  return new Promise(resolve => {
    const s = http.createServer();
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}

function request(port, method, pathname, { headers, body } = {}) {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? null : (typeof body === 'string' ? body : JSON.stringify(body));
    const h = Object.assign({}, headers || {});
    if (data && !h['Content-Type']) h['Content-Type'] = 'application/json';
    if (data) h['Content-Length'] = Buffer.byteLength(data);
    const req = http.request({ host: '127.0.0.1', port, method, path: pathname, headers: h }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json;
        try { json = JSON.parse(text); } catch { json = null; }
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    if (data) req.write(data);
    req.end();
  });
}

function waitReady(port, proc) {
  return new Promise((resolve, reject) => {
    let tries = 0;
    const timer = setInterval(async () => {
      tries++;
      if (proc.exitCode !== null) { clearInterval(timer); reject(new Error('server exited early')); return; }
      try { const r = await request(port, 'GET', '/api/health'); if (r.status === 200) { clearInterval(timer); resolve(); } }
      catch (e) { if (tries > 50) { clearInterval(timer); reject(e); } }
    }, 100);
  });
}

// 对 stdio MCP server 发一批 JSON-RPC 消息，收齐同数量响应后返回（导出产物真实握手用）。
function runStdioMcp(file, env, messages, timeoutMs) {
  return new Promise((resolve, reject) => {
    const proc = spawn(process.execPath, [file], {
      env: Object.assign({}, process.env, env || {}),
      stdio: ['pipe', 'pipe', 'ignore']
    });
    const out = [];
    let buf = '', done = false;
    function finish() {
      if (done) return;
      done = true;
      clearTimeout(timer);
      proc.kill();
      resolve(out);
    }
    const timer = setTimeout(finish, timeoutMs || 12000);
    proc.stdout.setEncoding('utf8');
    proc.stdout.on('data', chunk => {
      buf += chunk;
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i).trim();
        buf = buf.slice(i + 1);
        if (!line) continue;
        try { out.push(JSON.parse(line)); } catch (e) { /* 忽略非协议行 */ }
        if (out.length >= messages.length) finish();
      }
    });
    proc.on('error', reject);
    proc.on('exit', () => setTimeout(finish, 100));
    for (const m of messages) proc.stdin.write(JSON.stringify(m) + '\n');
  });
}

async function main() {
  // 用临时数据目录，避免污染真实数据：复制 server 与 lib 到临时目录运行
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'api2mcp-cloud-e2e-'));
  fs.cpSync(path.join(ROOT, 'server.js'), path.join(tmp, 'server.js'));
  fs.cpSync(path.join(ROOT, 'lib'), path.join(tmp, 'lib'), { recursive: true });
  fs.mkdirSync(path.join(tmp, 'public'), { recursive: true });
  fs.copyFileSync(path.join(ROOT, 'public', 'index.html'), path.join(tmp, 'public', 'index.html'));

  // 启动一个 mock 上游 API
  const mock = http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.url === '/openapi.json') { res.writeHead(200); res.end(fs.readFileSync(SPEC)); return; }
    if (req.url === '/badjson.txt') { res.writeHead(200); res.end('not json at all'); return; }
    if (req.url.startsWith('/pets') && req.method === 'GET') {
      res.writeHead(200);
      res.end(JSON.stringify([{ id: 1, name: 'Rex' }, { id: 2, name: 'Fido' }]));
      return;
    }
    res.writeHead(200);
    res.end(JSON.stringify({ ok: true, url: req.url, method: req.method }));
  });
  const mockPort = await freePort();
  await new Promise(r => mock.listen(mockPort, '127.0.0.1', r));

  const port = await freePort();
  const proc = spawn(process.execPath, [path.join(tmp, 'server.js')], {
    env: Object.assign({}, process.env, { PORT: String(port), E2E_TEST_SECRET: 'SECRET_SHOULD_NOT_LEAK' }),
    stdio: ['ignore', 'ignore', 'ignore']
  });

  try {
    await waitReady(port, proc);
    ok('服务启动 + 健康检查');

    const OWNER_A = 'owner-a-e2e';
    const OWNER_B = 'owner-b-e2e';
    const HA = { 'X-Owner-Key': OWNER_A };
    const HB = { 'X-Owner-Key': OWNER_B };

    // 鉴权隔离
    let r = await request(port, 'GET', '/api/services');
    assert(r.status === 400, '缺少 X-Owner-Key 被拒绝');
    r = await request(port, 'GET', '/api/services', { headers: HA });
    assert(r.status === 200 && r.json.services.length === 0, '空列表返回正常');

    const spec = JSON.parse(fs.readFileSync(SPEC, 'utf8'));
    // 覆盖 baseUrl 为本地 mock
    const genBody = {
      spec,
      name: 'E2E Petstore',
      slug: 'e2e-petstore',
      baseUrl: 'http://127.0.0.1:' + mockPort + '/v3',
      allowWrite: false,
      headers: [{ name: 'X-Secret', value: '$E2E_TEST_SECRET' }]
    };
    r = await request(port, 'POST', '/api/generate', { headers: HA, body: genBody });
    assert(r.status === 201 && r.json.apiKey && r.json.service.id, '生成服务返回 201 + apiKey');
    const apiKey = r.json.apiKey;
    const serviceId = r.json.service.id;
    const slug = r.json.service.slug;
    assert(r.json.toolCount > 0, '生成了至少一个工具（toolCount>0）');
    assert(Array.isArray(r.json.tools) && r.json.tools.length === r.json.toolCount, '工具清单数量一致');

    // 密钥不落盘：生成响应里的 config.headers 不应含明文密钥
    const genRespText = JSON.stringify(r.json);
    assert(genRespText.indexOf('SECRET_SHOULD_NOT_LEAK') === -1,
      '生成响应不回显明文密钥（即使请求里带了）');

    // 密钥不出现在公开视图
    r = await request(port, 'GET', '/api/services', { headers: HA });
    assert(r.status === 200 && r.json.services.length === 1, 'owner A 看到自己的服务');
    assert(JSON.stringify(r.json).indexOf(apiKey) === -1, 'apiKey 明文不出现在管理 API 响应');
    assert(r.json.services[0].config.apiKeyHash === undefined, '公开视图不含 apiKeyHash');

    // 明文密钥不落盘：检查 services.json 原文
    const diskRaw = fs.readFileSync(path.join(tmp, 'data', 'services.json'), 'utf8');
    assert(diskRaw.indexOf('SECRET_SHOULD_NOT_LEAK') === -1 &&
           diskRaw.indexOf('$E2E_TEST_SECRET') !== -1,
      '$ENV 模板落盘、环境变量明文不落盘');

    // 隔离：owner B 看不到
    r = await request(port, 'GET', '/api/services', { headers: HB });
    assert(r.status === 200 && r.json.services.length === 0, 'owner B 看不到 owner A 的服务（隔离）');
    r = await request(port, 'GET', '/api/services/' + serviceId, { headers: HB });
    assert(r.status === 404, 'owner B 访问 A 的服务返回 404');

    // MCP 端点鉴权
    const mcpPath = '/mcp/' + slug;
    r = await request(port, 'POST', mcpPath, { body: { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} } });
    assert(r.status === 401, 'MCP 端点无 Key 返回 401');
    r = await request(port, 'POST', mcpPath, {
      headers: { Authorization: 'Bearer wrong-key' },
      body: { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }
    });
    assert(r.status === 401, 'MCP 端点错误 Key 返回 401');

    const AUTH = { Authorization: 'Bearer ' + apiKey };
    r = await request(port, 'POST', mcpPath, {
      headers: AUTH,
      body: { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } }
    });
    assert(r.status === 200 && r.json.result.serverInfo.name, 'MCP initialize 握手成功');
    assert(r.headers['mcp-session-id'], '响应带 Mcp-Session-Id');

    r = await request(port, 'POST', mcpPath, {
      headers: AUTH,
      body: { jsonrpc: '2.0', id: 2, method: 'ping' }
    });
    assert(r.status === 200 && r.json.id === 2 && 'result' in r.json, 'MCP ping 成功');

    r = await request(port, 'POST', mcpPath, {
      headers: AUTH,
      body: { jsonrpc: '2.0', id: 3, method: 'tools/list' }
    });
    const tools = r.json && r.json.result && r.json.result.tools;
    assert(Array.isArray(tools) && tools.length === r.json.result.tools.length && tools.length > 0, 'MCP tools/list 返回工具');
    assert(tools.every(t => t.name && t.inputSchema), '每个工具有 name 与 inputSchema');

    // 只读约束：用 lib 直接对比 allowWrite=true/false 的工具数，确认写工具被过滤。
    const generator = require(path.join(ROOT, 'lib', 'generator'));
    const specObj = JSON.parse(fs.readFileSync(SPEC, 'utf8'));
    const readOnlyCount = generator.buildTools(specObj, { allowWrite: false }).length;
    const writeCount = generator.buildTools(specObj, { allowWrite: true }).length;
    assert(writeCount > readOnlyCount && tools.length === readOnlyCount,
      '只读约束生效（默认工具数=' + readOnlyCount + ' < 含写=' + writeCount + '）');

    // 真实调用：tools/call 打到 mock 上游
    const firstTool = tools[0];
    // 找一个 GET /pets 类的工具
    let callTool = firstTool;
    for (const t of tools) { if (/list|get|pet/i.test(t.name)) { callTool = t; break; } }
    r = await request(port, 'POST', mcpPath, {
      headers: AUTH,
      body: { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: callTool.name, arguments: {} } }
    });
    assert(r.status === 200 && r.json.id === 4, 'MCP tools/call 返回 200');
    const content = r.json.result && r.json.result.content && r.json.result.content[0];
    assert(content && content.type === 'text', 'tools/call 返回 text content');
    let payload;
    try { payload = JSON.parse(content.text); } catch { payload = null; }
    assert(payload && typeof payload.status === 'number' && payload.endpoint, '调用结果含 status/endpoint（真实 HTTP 已发出）');

    // 在线测试 API：管理面按 owner key 直接调用工具，走同一生成器逻辑
    r = await request(port, 'POST', '/api/services/' + serviceId + '/test', {
      headers: HA,
      body: { name: callTool.name, arguments: {} }
    });
    assert(r.status === 200 && typeof r.json.elapsedMs === 'number', '在线测试 API 返回 200 + 耗时');
    let testPayload;
    try {
      const tc = r.json.content && r.json.content[0];
      testPayload = tc && JSON.parse(tc.text);
    } catch (e) { testPayload = null; }
    assert(testPayload && typeof testPayload.status === 'number',
      '在线测试真实调用上游成功（含 status）');
    assert(r.json.isError === false, '在线测试成功时 isError=false');

    // 在线测试：未知工具
    r = await request(port, 'POST', '/api/services/' + serviceId + '/test', {
      headers: HA,
      body: { name: 'no_such_tool', arguments: {} }
    });
    assert(r.status === 404, '在线测试未知工具返回 404');

    // 在线测试：owner B 不能用 A 的服务
    r = await request(port, 'POST', '/api/services/' + serviceId + '/test', {
      headers: HB,
      body: { name: callTool.name, arguments: {} }
    });
    assert(r.status === 404, '在线测试跨 owner 被拒绝');

    // 在线测试：缺工具名
    r = await request(port, 'POST', '/api/services/' + serviceId + '/test', {
      headers: HA, body: { arguments: {} }
    });
    assert(r.status === 400, '在线测试缺工具名返回 400');

    // 调用统计：此刻已发生 2 次有效调用（MCP 成功 1 + 测试成功 1）。
    // 注意：未知工具 / 跨 owner / 缺参等在计算 invoke 之前就返回，不计入用量（没打到上游）。
    r = await request(port, 'GET', '/api/services/' + serviceId + '/stats', { headers: HA });
    assert(r.status === 200 && r.json.id === serviceId, '统计 API 返回 200');
    const st = r.json.stats || {};
    assert(st.total === 2, '统计 total=2（MCP 1 + 测试 1），实际=' + st.total);
    assert(st.success === 2 && st.failed === 0, '统计成功 2 / 失败 0，实际=' + st.success + '/' + st.failed);
    assert(st.bySource && st.bySource.mcp === 1 && st.bySource.test === 1,
      '统计按来源区分 mcp=1 / test=1');
    assert(typeof st.avgMs === 'number' && st.avgMs >= 0 && st.totalMs === undefined,
      '统计含 avgMs 且不暴露内部 totalMs');
    assert(st.lastCallAt && st.byTool && Object.keys(st.byTool).length > 0,
      '统计含 lastCallAt 与按工具分布');
    // 详情接口也带统计
    r = await request(port, 'GET', '/api/services/' + serviceId, { headers: HA });
    assert(r.json.stats && r.json.stats.total === 2, '详情接口附带统计');
    // 跨 owner 不可读统计
    r = await request(port, 'GET', '/api/services/' + serviceId + '/stats', { headers: HB });
    assert(r.status === 404, '统计跨 owner 被拒绝');
    // 再次有效调用后 total 递增（证明统计在累加）
    r = await request(port, 'POST', '/api/services/' + serviceId + '/test', {
      headers: HA, body: { name: callTool.name, arguments: {} }
    });
    assert(r.status === 200, '再次在线测试成功');
    r = await request(port, 'GET', '/api/services/' + serviceId + '/stats', { headers: HA });
    assert(r.json.stats.total === 3 && r.json.stats.bySource.test === 2,
      '再次调用后 total=3 / test=2（统计累加）');

    // ---- 最近调用记录 API ----
    r = await request(port, 'GET', '/api/services/' + serviceId + '/calls', { headers: HA });
    assert(r.status === 200 && Array.isArray(r.json.calls) && r.json.calls.length === 3,
      '调用记录返回 3 条（与有效调用数一致），实际=' + ((r.json && r.json.calls) || []).length);
    assert(r.json.calls && r.json.calls[0] && r.json.calls[0].source === 'test' &&
      r.json.calls[0].name === callTool.name && typeof r.json.calls[0].ms === 'number' &&
      r.json.calls[0].ok === true,
      '调用记录最新一条字段完整（时间/工具/来源/状态/耗时）');
    assert(/^\d{4}-\d{2}$/.test(r.json.month || '') && r.json.monthCalls === 3,
      '调用记录附 month / monthCalls');
    r = await request(port, 'GET', '/api/services/' + serviceId + '/calls', { headers: HB });
    assert(r.status === 404, '调用记录跨 owner 被拒绝');

    // ---- URL 拉取：默认 SSRF 防护 ----
    r = await request(port, 'POST', '/api/fetch-spec', {
      headers: HA, body: { url: 'http://127.0.0.1:' + mockPort + '/openapi.json' }
    });
    assert(r.status === 400 && String(r.json.error || '').indexOf('内网') !== -1,
      'fetch-spec 默认拦截回环地址');
    r = await request(port, 'POST', '/api/fetch-spec', {
      headers: HA, body: { url: 'http://localhost:9/x.json' }
    });
    assert(r.status === 400, 'fetch-spec 拦截 localhost 主机名');
    r = await request(port, 'POST', '/api/fetch-spec', {
      headers: HA, body: { url: 'file:///etc/passwd' }
    });
    assert(r.status === 400 && String(r.json.error || '').indexOf('http/https') !== -1,
      'fetch-spec 拒绝非 http/https 协议');
    r = await request(port, 'POST', '/api/fetch-spec', { headers: HA, body: {} });
    assert(r.status === 400, 'fetch-spec 缺 url 返回 400');

    // ---- 导出独立 server：内容检查 + 真实 stdio 握手调用 ----
    r = await request(port, 'GET', '/api/services/' + serviceId + '/export', { headers: HA });
    assert(r.status === 200 && /\.mcp\.js/.test(r.headers['content-disposition'] || ''),
      'export 返回附件文件名 .mcp.js');
    const exportCode = r.text || '';
    assert(exportCode.indexOf('EMBEDDED_SPEC') !== -1 && exportCode.indexOf('buildTools') !== -1,
      '导出文件内联了生成器与 spec');
    assert(exportCode.indexOf('SECRET_SHOULD_NOT_LEAK') === -1 &&
      exportCode.indexOf('$E2E_TEST_SECRET') !== -1,
      '导出文件保留 $ENV 模板、不含明文密钥');
    r = await request(port, 'GET', '/api/services/' + serviceId + '/export', { headers: HB });
    assert(r.status === 404, 'export 跨 owner 被拒绝');

    const exportFile = path.join(tmp, 'export-server.js');
    fs.writeFileSync(exportFile, exportCode, 'utf8');
    const stdioResp = await runStdioMcp(exportFile, { E2E_TEST_SECRET: 'SECRET_SHOULD_NOT_LEAK' }, [
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} },
      { jsonrpc: '2.0', id: 2, method: 'tools/list' },
      { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: callTool.name, arguments: {} } }
    ]);
    const initR = stdioResp.find(x => x.id === 1);
    const listR = stdioResp.find(x => x.id === 2);
    const callR = stdioResp.find(x => x.id === 3);
    assert(initR && initR.result && initR.result.serverInfo && initR.result.serverInfo.name,
      '导出 server：stdio initialize 握手成功');
    assert(listR && listR.result && Array.isArray(listR.result.tools) &&
      listR.result.tools.length === readOnlyCount,
      '导出 server：tools/list 工具数与 Cloud 端一致（' + readOnlyCount + '）');
    const callText = callR && callR.result && callR.result.content && callR.result.content[0];
    let callPayload = null;
    try { callPayload = callText && JSON.parse(callText.text); } catch (e) {}
    assert(callR && !callR.result.isError && callPayload && typeof callPayload.status === 'number',
      '导出 server：tools/call 真实打到 mock 上游（$ENV 密钥运行时解析生效）');

    // 未知工具
    r = await request(port, 'POST', mcpPath, {
      headers: AUTH,
      body: { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'no_such_tool', arguments: {} } }
    });
    assert(r.status === 200 && r.json.result.isError === true, '调用未知工具返回 isError');

    // 通知消息无需响应（202）
    r = await request(port, 'POST', mcpPath, {
      headers: AUTH,
      body: { jsonrpc: '2.0', method: 'notifications/initialized' }
    });
    assert(r.status === 202, '通知返回 202 Accepted');

    // 更新服务
    r = await request(port, 'PUT', '/api/services/' + serviceId, {
      headers: HA,
      body: { name: 'Renamed E2E' }
    });
    assert(r.status === 200 && r.json.service.name === 'Renamed E2E', '更新服务名称成功');
    // 回归：config 类字段更新必须写进 record.config（运行时只读 config 子对象）
    r = await request(port, 'PUT', '/api/services/' + serviceId, {
      headers: HA,
      body: { baseUrl: 'http://127.0.0.1:' + mockPort + '/v9', category: 'data' }
    });
    assert(r.status === 200, '更新 baseUrl/category 返回 200');
    r = await request(port, 'GET', '/api/services/' + serviceId, { headers: HA });
    assert(r.json.service.config.baseUrl === 'http://127.0.0.1:' + mockPort + '/v9',
      'PUT baseUrl 生效（写入 config 而非顶层），实际=' + r.json.service.config.baseUrl);
    assert(r.json.service.config.category === 'data', 'PUT category 生效（写入 config）');
    r = await request(port, 'PUT', '/api/services/' + serviceId, { headers: HA, body: { category: 'bogus' } });
    assert(r.status === 400, '非法 category 被拒 400');

    // 密钥轮换
    r = await request(port, 'POST', '/api/services/' + serviceId + '/rotate-key', { headers: HA });
    assert(r.status === 200 && r.json.apiKey && r.json.apiKey !== apiKey, '密钥轮换返回新 Key');
    const newKey = r.json.apiKey;
    r = await request(port, 'POST', mcpPath, {
      headers: { Authorization: 'Bearer ' + apiKey },
      body: { jsonrpc: '2.0', id: 6, method: 'ping' }
    });
    assert(r.status === 401, '旧 Key 轮换后失效');
    r = await request(port, 'POST', mcpPath, {
      headers: { Authorization: 'Bearer ' + newKey },
      body: { jsonrpc: '2.0', id: 7, method: 'ping' }
    });
    assert(r.status === 200, '新 Key 可用');

    // X-Api-Key 备用通道（托管网关可能剥离 Authorization）
    r = await request(port, 'POST', mcpPath, {
      headers: { 'X-Api-Key': newKey },
      body: { jsonrpc: '2.0', id: 20, method: 'tools/list' }
    });
    assert(r.status === 200 && r.json.result && r.json.result.tools.length > 0,
      'X-Api-Key 头可用（tools/list 正常返回）');
    r = await request(port, 'POST', mcpPath, {
      headers: { 'X-Api-Key': 'wrong-key-xyz' },
      body: { jsonrpc: '2.0', id: 21, method: 'ping' }
    });
    assert(r.status === 401, '错误 X-Api-Key 返回 401');

    // X-Mcp-Key 第三通道（网关按名单剥离 Authorization/X-Api-Key 时的逃生门）
    r = await request(port, 'POST', mcpPath, {
      headers: { 'X-Mcp-Key': newKey, 'Authorization': 'Bearer gateway-injected-token' },
      body: { jsonrpc: '2.0', id: 23, method: 'tools/list' }
    });
    assert(r.status === 200 && r.json.result && r.json.result.tools.length > 0,
      'X-Mcp-Key 可用（即使 Authorization 被网关注入错误值）');
    r = await request(port, 'POST', mcpPath, {
      headers: { 'X-Mcp-Key': 'wrong-mcp-key' },
      body: { jsonrpc: '2.0', id: 24, method: 'ping' }
    });
    assert(r.status === 401, '错误 X-Mcp-Key 返回 401');

    // /api/mcp/:slug 别名（托管网关对 /mcp 前缀特殊处理时的等价通道）
    r = await request(port, 'POST', '/api/mcp/' + slug, {
      headers: { 'X-Api-Key': newKey },
      body: { jsonrpc: '2.0', id: 22, method: 'tools/list' }
    });
    assert(r.status === 200 && r.json.result && r.json.result.tools.length > 0,
      '/api/mcp 别名端点可用');

    // 额度上限：再生成 2 个后第 4 个应被拒
    for (let i = 0; i < 2; i++) {
      await request(port, 'POST', '/api/generate', {
        headers: HA,
        body: Object.assign({}, genBody, { slug: 'extra-' + i, name: 'extra-' + i, baseUrl: genBody.baseUrl })
      });
    }
    r = await request(port, 'POST', '/api/generate', { headers: HA, body: Object.assign({}, genBody, { slug: 'over-quota' }) });
    assert(r.status === 403 && r.json.code === 'QUOTA_EXCEEDED', '超出免费额度返回 403 QUOTA_EXCEEDED');

    // 删除服务
    r = await request(port, 'DELETE', '/api/services/' + serviceId, { headers: HA });
    assert(r.status === 200 && r.json.ok === true, '删除服务成功');
    // 删除后统计记录一并清理
    const statsRaw = fs.readFileSync(path.join(tmp, 'data', 'stats.json'), 'utf8');
    assert(JSON.parse(statsRaw)[serviceId] === undefined, '删除服务后统计数据被清理');
    r = await request(port, 'POST', mcpPath, {
      headers: { Authorization: 'Bearer ' + newKey },
      body: { jsonrpc: '2.0', id: 8, method: 'ping' }
    });
    assert(r.status === 404, '删除后 MCP 端点 404');

    // ---- 月度调用配额（独立子进程：FREE_CALLS_PER_MONTH=2 + 独立数据目录）----
    const dirC = fs.mkdtempSync(path.join(os.tmpdir(), 'a2mc-quota-'));
    const portC = await freePort();
    const procC = spawn(process.execPath, [path.join(tmp, 'server.js')], {
      env: Object.assign({}, process.env, {
        PORT: String(portC), A2M_DATA_DIR: dirC, FREE_CALLS_PER_MONTH: '2',
        E2E_TEST_SECRET: 'S3CRET_C'
      }),
      stdio: ['ignore', 'ignore', 'ignore']
    });
    try {
      await waitReady(portC, procC);
      r = await request(portC, 'POST', '/api/generate', {
        headers: HA, body: Object.assign({}, genBody, { name: 'QuotaSvc', slug: 'quota-svc' })
      });
      assert(r.status === 201, '配额子进程：生成服务成功');
      const QA = { Authorization: 'Bearer ' + r.json.apiKey };
      const qPath = '/mcp/quota-svc';
      let blocked = null;
      for (let i = 1; i <= 3; i++) {
        const rr = await request(portC, 'POST', qPath, {
          headers: QA,
          body: { jsonrpc: '2.0', id: 10 + i, method: 'tools/call', params: { name: callTool.name, arguments: {} } }
        });
        if (rr.json && rr.json.result && rr.json.result.isError) blocked = rr.json.result;
      }
      assert(blocked !== null, '配额：第 3 次 MCP 调用被阻断');
      let blockPayload = null;
      try { blockPayload = JSON.parse(blocked.content[0].text); } catch (e) {}
      assert(blockPayload && blockPayload.error === 'QUOTA_EXCEEDED' &&
        blockPayload.used === 2 && blockPayload.limit === 2,
        '配额：阻断返回结构化 QUOTA_EXCEEDED（used=2 / limit=2）');
      r = await request(portC, 'GET', '/api/services', { headers: HA });
      assert(r.json.quota && r.json.quota.callsPerMonth === 2 &&
        r.json.quota.callsUsed === 2 && r.json.quota.callsRemaining === 0,
        '配额：列表 API 显示 callsUsed=2 / callsRemaining=0');
      const qId = r.json.services[0].id;
      r = await request(portC, 'GET', '/api/services/' + qId + '/stats', { headers: HA });
      assert(r.json.stats.total === 2, '配额：被阻断的调用不计入用量（total 仍为 2）');
      // 跨月重置：把 stats 的 month 改成过去的月份 → 额度视为已重置
      const statsCFile = path.join(dirC, 'stats.json');
      const statsC = JSON.parse(fs.readFileSync(statsCFile, 'utf8'));
      statsC[qId].month = '2020-01';
      fs.writeFileSync(statsCFile, JSON.stringify(statsC), 'utf8');
      r = await request(portC, 'POST', qPath, {
        headers: QA,
        body: { jsonrpc: '2.0', id: 99, method: 'tools/call', params: { name: callTool.name, arguments: {} } }
      });
      assert(r.status === 200 && r.json.result && !r.json.result.isError,
        '配额：跨月后自动恢复（调用成功）');
      r = await request(portC, 'GET', '/api/services', { headers: HA });
      assert(r.json.quota.callsUsed === 1, '配额：跨月后 monthCalls 重新从 1 计');
    } finally {
      procC.kill();
      try { fs.rmSync(dirC, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); } catch (e) {}
    }

    // ---- URL 拉取：自托管豁免 A2M_ALLOW_PRIVATE=1（独立子进程）----
    const dirD = fs.mkdtempSync(path.join(os.tmpdir(), 'a2mc-fetch-'));
    const portD = await freePort();
    const procD = spawn(process.execPath, [path.join(tmp, 'server.js')], {
      env: Object.assign({}, process.env, {
        PORT: String(portD), A2M_DATA_DIR: dirD, A2M_ALLOW_PRIVATE: '1'
      }),
      stdio: ['ignore', 'ignore', 'ignore']
    });
    try {
      await waitReady(portD, procD);
      r = await request(portD, 'POST', '/api/fetch-spec', {
        headers: HA, body: { url: 'http://127.0.0.1:' + mockPort + '/openapi.json' }
      });
      assert(r.status === 200 && r.json.title === 'Swagger Petstore - OpenAPI 3.0' && r.json.pathCount === 13,
        'allow-private：回环 URL 拉取成功并解析出元信息');
      assert(r.json.specText && JSON.parse(r.json.specText).openapi,
        'allow-private：specText 是合法 OpenAPI JSON');
      // 回归：fixture 的 servers[0].url 是相对路径 "/api/v3"（与官方 Petstore 一致）。
      // 拉取接口必须基于 spec 实际 URL 解析为绝对地址，否则前端填入后生成会被校验拒绝。
      const fetched = r.json;
      assert(fetched.serverUrl === 'http://127.0.0.1:' + mockPort + '/api/v3',
        'allow-private：相对 servers[0].url(/api/v3) 已解析为绝对地址，实际=' + fetched.serverUrl);
      // 模拟前端：把解析后的 serverUrl 填入 baseUrl 再生成，应成功。
      r = await request(portD, 'POST', '/api/generate', {
        headers: HA,
        body: {
          spec: JSON.parse(fetched.specText),
          name: 'fetched-petstore', slug: 'fetched-petstore',
          baseUrl: fetched.serverUrl
        }
      });
      assert(r.status === 201 && r.json.toolCount > 0,
        'allow-private：拉取后以解析出的绝对 baseUrl 生成成功（Petstore 回归）');
      r = await request(portD, 'POST', '/api/fetch-spec', {
        headers: HA, body: { url: 'ftp://example.com/y.json' }
      });
      assert(r.status === 400, 'allow-private：仍拦截非 http/https 协议');
      r = await request(portD, 'POST', '/api/fetch-spec', {
        headers: HA, body: { url: 'http://127.0.0.1:' + mockPort + '/badjson.txt' }
      });
      assert(r.status === 400 && String(r.json.error || '').indexOf('JSON') !== -1,
        'allow-private：非 JSON 内容报解析错误');
    } finally {
      procD.kill();
      try { fs.rmSync(dirD, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); } catch (e) {}
    }

    // 静态首页
    r = await request(port, 'GET', '/');
    assert(r.status === 200 && r.text.indexOf('api2mcp Cloud') !== -1, '管理界面首页可访问');

    // UTF-8 校验：确认无编码损坏
    const htmlBytes = fs.readFileSync(path.join(ROOT, 'public', 'index.html'));
    assert(htmlBytes.length > 0, '前端页面文件非空');
    let decoded;
    try { decoded = new TextDecoder('utf-8', { fatal: true }).decode(htmlBytes); } catch (e) { decoded = null; }
    assert(decoded !== null && decoded.indexOf('生成 MCP Server') !== -1, '前端页面 UTF-8 合法且中文完好');

  } finally {
    proc.kill();
    mock.close();
    try { fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); } catch (e) { /* EBUSY 容忍 */ }
  }

  console.log('\n' + pass + '/' + (pass + fail) + ' passed');
  process.exit(fail ? 1 : 0);
}

main().catch(e => { console.error(e); process.exit(1); });
