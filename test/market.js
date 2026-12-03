'use strict';

// 阶段 07 MVP 实现 · 第 3 周：市场发布 / 目录 / 一键安装验证
// 重点验证安全红线：目录不泄露密钥、安装不复制发布者上游鉴权头。
// 自包含：启动独立 DATA_DIR 的本地 cloud 服务 + mock 上游。

const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const CLOUD_PORT = 38914;
const MOCK_PORT = 38913;
const BASE = `http://127.0.0.1:${CLOUD_PORT}`;
const OWNER_A = 'owner-a';
const OWNER_B = 'owner-b';
const DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'a2m-market-'));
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
  let data; try { data = JSON.parse(text); } catch { data = text; }
  return { status: res.status, data };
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
  const mock = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  await new Promise(r => mock.listen(MOCK_PORT, '127.0.0.1', r));

  const cloud = spawn(process.execPath, ['server.js'], {
    cwd: CLOUD_DIR,
    env: { ...process.env, PORT: String(CLOUD_PORT), A2M_DATA_DIR: DATA_DIR },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let log = '';
  cloud.stdout.on('data', d => { log += d.toString(); });
  cloud.stderr.on('data', d => { log += d.toString(); });

  try {
    check('本地服务健康检查 200', await waitForHealth(`${BASE}/api/health`), log.slice(-300));

    const spec = {
      openapi: '3.0.3',
      info: { title: 'Market Test API', version: '1.0.0' },
      servers: [{ url: `http://127.0.0.1:${MOCK_PORT}` }],
      paths: {
        '/ping': { get: { operationId: 'pingApi', responses: { '200': { description: 'ok' } } } }
      }
    };

    // A 创建服务（带上游密钥头 + 描述）
    const gen = await request(`${BASE}/api/generate`, {
      method: 'POST',
      headers: { 'X-Owner-Key': OWNER_A },
      body: {
        spec, name: 'Market API', slug: 'market-api',
        headers: [{ name: 'Authorization', value: 'Bearer SECRET_PUBLISHER_TOKEN_12345' }]
      }
    });
    check('A 生成服务 201', gen.status === 201, `status=${gen.status} ${JSON.stringify(gen.data).slice(0, 200)}`);
    const idA = gen.data.service && gen.data.service.id;

    // 未发布时目录只含官方示例（基线）。官方 seed 让市场天然非空，后续断言改用增量。
    let market = await request(`${BASE}/api/market`, 'GET');
    const baselineCount = market.data.services.length;
    check('初始市场仅含官方示例', market.status === 200 && baselineCount >= 3 &&
      market.data.services.every(s => String(s.slug).startsWith('official-')),
      'baseline=' + baselineCount);

    // A 发布
    const pub = await request(`${BASE}/api/services/${idA}/publish`, {
      method: 'POST', headers: { 'X-Owner-Key': OWNER_A }, body: { published: true }
    });
    check('A 发布服务 200', pub.status === 200 && pub.data.service.published === true, JSON.stringify(pub.data).slice(0, 200));

    // 目录包含该服务
    market = await request(`${BASE}/api/market`, 'GET');
    check('发布后目录比基线多 1 个', market.status === 200 && market.data.services.length === baselineCount + 1,
      'count=' + market.data.services.length + ' baseline=' + baselineCount);
    const item = market.data.services.find(s => s.slug === 'market-api');
    check('目录条目含公开字段 name/slug', item && item.name === 'Market API' && item.slug === 'market-api');
    check('目录条目含 toolNames', item && Array.isArray(item.toolNames) && item.toolNames.length === 1, JSON.stringify(item && item.toolNames));

    // ===== 安全红线：目录不得泄露任何密钥 =====
    const dirText = JSON.stringify(market.data);
    check('安全：目录不含 apiKeyHash', !dirText.includes('apiKeyHash'), dirText.slice(0, 300));
    check('安全：目录不含 ownerHash', !dirText.includes('ownerHash'), dirText.slice(0, 300));
    check('安全：目录不含发布者上游密钥明文', !dirText.includes('SECRET_PUBLISHER_TOKEN_12345'), dirText.slice(0, 300));
    check('安全：目录不含 apiKey 明文（ac_ 前缀）', !/"apiKey"\s*:/.test(dirText), dirText.slice(0, 300));
    check('安全：目录不含 config.headers 对象', !dirText.includes('"headers"'), dirText.slice(0, 300));

    // B 一键安装
    const inst = await request(`${BASE}/api/market/market-api/install`, {
      method: 'POST', headers: { 'X-Owner-Key': OWNER_B }, body: {}
    });
    check('B 一键安装 201', inst.status === 201, `status=${inst.status} ${JSON.stringify(inst.data).slice(0, 200)}`);
    check('安装返回新 API Key（ac_ 前缀）', inst.data && typeof inst.data.apiKey === 'string' && inst.data.apiKey.startsWith('ac_'));
    check('安装返回新 service id', !!(inst.data && inst.data.service && inst.data.service.id));
    check('安装的服务 slug 不等于发布者（新工作区独立）', inst.data && inst.data.service.slug !== 'market-api', inst.data && inst.data.service.slug);
    check('安装的 API Key 与发布者不同', inst.data.apiKey !== gen.data.apiKey);

    // ===== 安全红线：安装的服务不得复制发布者上游密钥头 =====
    const svcB = await request(`${BASE}/api/services/${inst.data.service.id}`, {
      method: 'GET', headers: { 'X-Owner-Key': OWNER_B }
    });
    check('B 可读取安装的服务详情', svcB.status === 200);
    const detailText = JSON.stringify(svcB.data);
    check('安全：安装的服务不含发布者密钥明文', !detailText.includes('SECRET_PUBLISHER_TOKEN_12345'), detailText.slice(0, 300));
    check('安全：安装的服务 headers 为空', svcB.data && svcB.data.service && svcB.data.service.config && Object.keys(svcB.data.service.config.headers || {}).length === 0, JSON.stringify(svcB.data && svcB.data.service && svcB.data.service.config).slice(0, 300));

    // B 无法看到 A 的服务
    const bList = await request(`${BASE}/api/services`, { method: 'GET', headers: { 'X-Owner-Key': OWNER_B } });
    check('B 的服务列表只含自己安装的 1 个', bList.status === 200 && bList.data.services.length === 1, JSON.stringify(bList.data.services || []).slice(0, 200));

    // A 取消发布
    const unpub = await request(`${BASE}/api/services/${idA}/publish`, {
      method: 'POST', headers: { 'X-Owner-Key': OWNER_A }, body: { published: false }
    });
    check('A 取消发布 200', unpub.status === 200 && unpub.data.service.published === false);
    market = await request(`${BASE}/api/market`, 'GET');
    check('取消发布后目录回到基线', market.data.services.length === baselineCount,
      'count=' + market.data.services.length + ' baseline=' + baselineCount);

    // 取消发布后无法再安装
    const inst2 = await request(`${BASE}/api/market/market-api/install`, {
      method: 'POST', headers: { 'X-Owner-Key': OWNER_B }, body: {}
    });
    check('取消发布后安装返回 404', inst2.status === 404, `status=${inst2.status}`);

    // B 已安装的服务不受 A 取消发布影响
    const bList2 = await request(`${BASE}/api/services`, { method: 'GET', headers: { 'X-Owner-Key': OWNER_B } });
    check('A 取消发布不影响 B 已安装的服务', bList2.data.services.length === 1);

  } finally {
    cloud.kill('SIGTERM');
    await new Promise(r => mock.close(r));
    try { fs.rmSync(DATA_DIR, { recursive: true, force: true }); } catch {}
  }

  console.log(`\n=== 结果：${pass}/${pass + fail} PASS ===`);
  if (fail) { console.log('失败项：'); failures.forEach(f => console.log('  - ' + f)); process.exit(1); }
})().catch(e => { console.error('验证脚本异常：', e); process.exit(1); });
