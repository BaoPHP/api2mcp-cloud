'use strict';

// KPI 埋点 + 快照验证（自包含）：独立 A2M_DATA_DIR + spawn 真实 server + mock 上游。
// 验证事件流、各埋点、/api/events 白名单与限流、快照脱敏、UTF-8 与语法。

const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const crypto = require('crypto');
const { spawn, spawnSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'a2m-kpi-'));
process.env.A2M_DATA_DIR = DATA_DIR; // 必须在 require store 之前设置
const store = require(path.join(ROOT, 'lib', 'store'));

let pass = 0, fail = 0;
const failures = [];
function check(name, cond, detail) {
  if (cond) { pass++; console.log('  PASS  ' + name); }
  else { fail++; failures.push(name + (detail ? ' — ' + detail : '')); console.log('  FAIL  ' + name + (detail ? ' — ' + detail : '')); }
}
const sha256 = s => crypto.createHash('sha256').update(String(s)).digest('hex');
function freePort() {
  return new Promise(resolve => {
    const s = http.createServer();
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}
async function request(port, method, pathname, { headers, body } = {}) {
  const data = body === undefined ? null : JSON.stringify(body);
  const h = Object.assign({}, headers || {});
  if (data) { h['Content-Type'] = 'application/json'; h['Content-Length'] = Buffer.byteLength(data); }
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path: pathname, headers: h }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json; try { json = JSON.parse(text); } catch { json = null; }
        resolve({ status: res.statusCode, json, text });
      });
    });
    req.on('error', reject);
    if (data) req.write(data);
    req.end();
  });
}
async function waitReady(port, proc) {
  for (let i = 0; i < 100; i++) {
    if (proc.exitCode !== null) throw new Error('server exited: ' + proc.exitCode);
    try { const r = await request(port, 'GET', '/api/health'); if (r.status === 200) return; } catch {}
    await new Promise(r => setTimeout(r, 100));
  }
  throw new Error('server not ready');
}
const typesOf = () => store.readEvents().map(e => e.type);

(async () => {
  const mock = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, url: req.url }));
  });
  const mockPort = await freePort();
  await new Promise(r => mock.listen(mockPort, '127.0.0.1', r));

  const port = await freePort();
  const cloud = spawn(process.execPath, [path.join(ROOT, 'server.js')], {
    cwd: ROOT,
    env: Object.assign({}, process.env, {
      PORT: String(port), A2M_DATA_DIR: DATA_DIR, FREE_CALLS_PER_MONTH: '2'
    }),
    stdio: ['ignore', 'ignore', 'pipe']
  });
  let serverErr = '';
  cloud.stderr.on('data', d => { serverErr += d.toString(); });

  try {
    await waitReady(port, cloud);

    const OWNER_A = 'owner-a-kpi-test';
    const OWNER_B = 'owner-b-kpi-test';
    const OWNER_C = 'owner-c-kpi-test';
    const HA = { 'X-Owner-Key': OWNER_A };
    const HB = { 'X-Owner-Key': OWNER_B };
    const HC = { 'X-Owner-Key': OWNER_C };
    const hashA = sha256(OWNER_A);

    // ---- 1. 事件流基础能力 ----
    check('初始 events 为空', store.readEvents().length === 0);
    const e1 = store.appendEvent({ type: 'unit_test', ownerHash: hashA, src: 'zhihu', meta: { n: 1 } });
    check('appendEvent 返回事件对象', !!e1 && e1.type === 'unit_test');
    check('事件含 ISO8601 ts', !!e1 && /^\d{4}-\d{2}-\d{2}T/.test(e1.ts));
    check('events.json 已落盘', fs.existsSync(path.join(DATA_DIR, 'events.json')));
    check('readEvents 读回追加的事件', store.readEvents().length === 1 && typesOf()[0] === 'unit_test');
    check('非法 type 的 appendEvent 返回 null 且不崩溃', store.appendEvent({ type: 123 }) === null);
    // 合规：meta 中的明文密钥 / 邮箱 / IP 必须被剥离
    store.appendEvent({
      type: 'unit_test',
      meta: { email: 'someone@example.com', ip: '192.168.1.7', key: 'ac_' + 'a'.repeat(48), ok: 'zhihu' }
    });
    const rawEvents = fs.readFileSync(path.join(DATA_DIR, 'events.json'), 'utf8');
    check('事件不写邮箱 / IP / API Key 明文',
      !rawEvents.includes('someone@example.com') && !rawEvents.includes('192.168.1.7') && !rawEvents.includes('ac_aaaa'),
      rawEvents.slice(0, 200));
    check('事件保留安全的 meta 值', rawEvents.includes('zhihu'));

    // ---- 2. mock spec 与生成埋点 ----
    const spec = {
      openapi: '3.0.3',
      info: { title: 'KPI Test API', version: '1.0.0' },
      servers: [{ url: 'http://127.0.0.1:' + mockPort }],
      paths: { '/ping': { get: { operationId: 'pingKpi', responses: { '200': { description: 'ok' } } } } }
    };
    let r = await request(port, 'POST', '/api/generate?src=zhihu', {
      headers: HA,
      body: { spec, name: 'KPI Svc', slug: 'kpi-svc' }
    });
    check('生成服务成功 201', r.status === 201, JSON.stringify(r.json).slice(0, 200));
    const serviceId = r.json.service && r.json.service.id;
    const apiKey = r.json.apiKey;
    const slug = r.json.service && r.json.service.slug;
    check('生成响应含 service id 与 apiKey', !!serviceId && !!apiKey);

    const genEv = store.readEvents().filter(e => e.type === 'generate_success');
    check('generate_success 事件已写入', genEv.length === 1, 'count=' + genEv.length);
    check('generate_success 含 ownerHash / serviceId / src',
      !!genEv[0] && genEv[0].ownerHash === hashA && genEv[0].serviceId === serviceId && genEv[0].src === 'zhihu',
      JSON.stringify(genEv[0]));

    r = await request(port, 'POST', '/api/generate', {
      headers: HA, body: { spec: { openapi: '3.0.3' }, name: 'Bad' }
    });
    check('非法 spec 返回 400', r.status === 400);
    check('generate_failed 事件已写入', typesOf().includes('generate_failed'));

    // ---- 3. POST /api/events 白名单 / 频率限制 ----
    r = await request(port, 'POST', '/api/events', { headers: HC, body: { type: 'generate_success' } });
    check('非法事件类型被白名单拒绝（400）', r.status === 400, 'status=' + r.status);
    r = await request(port, 'POST', '/api/events', { body: { type: 'upgrade_intent' } });
    check('缺 X-Owner-Key 上报被拒绝（400）', r.status === 400);
    r = await request(port, 'POST', '/api/events', {
      headers: HC, body: { type: 'upgrade_intent', src: 'github', meta: { plan: 'pro' } }
    });
    check('upgrade_intent 合法上报成功（200）', r.status === 200 && r.json.ok === true);
    const upEv = store.readEvents().filter(e => e.type === 'upgrade_intent');
    check('upgrade_intent 事件落盘且带 src / ownerHash',
      upEv.length === 1 && upEv[0].src === 'github' && upEv[0].ownerHash === sha256(OWNER_C),
      JSON.stringify(upEv[0]));
    let limited = false;
    for (let i = 0; i < 11; i++) {
      const rr = await request(port, 'POST', '/api/events', { headers: HC, body: { type: 'upgrade_intent' } });
      if (rr.status === 429) { limited = true; break; }
    }
    check('客户端事件频率限制生效（429）', limited);

    // ---- 4. 市场埋点 ----
    r = await request(port, 'POST', '/api/services/' + serviceId + '/publish', {
      headers: HA, body: { published: true }
    });
    check('发布服务成功', r.status === 200 && r.json.service.published === true);
    check('market_publish 事件已写入', typesOf().includes('market_publish'));

    r = await request(port, 'POST', '/api/market/' + slug + '/install', { headers: HB, body: {} });
    check('一键安装成功 201', r.status === 201, JSON.stringify(r.json).slice(0, 200));
    const instEv = store.readEvents().filter(e => e.type === 'market_install');
    check('market_install 事件已写入且含来源 slug',
      instEv.length === 1 && instEv[0].meta && instEv[0].meta.fromSlug === slug,
      JSON.stringify(instEv[0]));

    r = await request(port, 'POST', '/api/services/' + serviceId + '/publish', {
      headers: HA, body: { published: false }
    });
    check('取消发布成功', r.status === 200 && r.json.service.published === false);
    check('market_unpublish 事件已写入', typesOf().includes('market_unpublish'));

    // ---- 5. MCP 配额闸门埋点（FREE_CALLS_PER_MONTH=2）----
    const AUTH = { Authorization: 'Bearer ' + apiKey };
    const mcpPath = '/mcp/' + slug;
    let toolName = null;
    r = await request(port, 'POST', mcpPath, {
      headers: AUTH, body: { jsonrpc: '2.0', id: 1, method: 'tools/list' }
    });
    toolName = r.json && r.json.result && r.json.result.tools && r.json.result.tools[0] && r.json.result.tools[0].name;
    check('MCP tools/list 可用', !!toolName);

    for (let i = 2; i <= 3; i++) {
      await request(port, 'POST', mcpPath, {
        headers: AUTH,
        body: { jsonrpc: '2.0', id: i, method: 'tools/call', params: { name: toolName, arguments: {} } }
      });
    }
    r = await request(port, 'POST', mcpPath, {
      headers: AUTH,
      body: { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: toolName, arguments: {} } }
    });
    let payload = null;
    try { payload = JSON.parse(r.json.result.content[0].text); } catch {}
    check('第 3 次 MCP 调用被配额阻断', payload && payload.error === 'QUOTA_EXCEEDED',
      JSON.stringify(r.json).slice(0, 200));
    const qEv = store.readEvents().filter(e => e.type === 'quota_exceeded');
    check('quota_exceeded 事件已写入（最强付费意愿信号）', qEv.length >= 1, 'count=' + qEv.length);
    check('quota_exceeded 含 ownerHash 与 limit',
      !!qEv[0] && qEv[0].ownerHash === hashA && qEv[0].meta && qEv[0].meta.limit === 2,
      JSON.stringify(qEv[0]));

    // ---- 6. 快照脚本与脱敏 ----
    const snapRun = spawnSync(process.execPath, [path.join(ROOT, 'scripts', 'kpi-snapshot.js')], {
      cwd: ROOT, env: Object.assign({}, process.env, { A2M_DATA_DIR: DATA_DIR }), encoding: 'utf8'
    });
    check('快照脚本执行成功', snapRun.status === 0, snapRun.stderr);
    const snapFile = path.join(DATA_DIR, 'kpi-snapshot.json');
    check('kpi-snapshot.json 已生成', fs.existsSync(snapFile));
    const snapText = fs.readFileSync(snapFile, 'utf8');
    const snap = JSON.parse(snapText);
    check('快照含北极星数值', typeof snap.northStar.value === 'number');
    check('快照含漏斗五个环节', snap.funnel && snap.funnel.length === 5);
    check('快照含健康与渠道区块', !!snap.health && Array.isArray(snap.channels));
    check('快照不含 ownerHash 原值', !snapText.includes(hashA));
    check('快照不含 service id 原值', !snapText.includes(serviceId));
    check('快照不含 API Key 明文', !snapText.includes(apiKey));
    check('快照不含邮箱 / IP', !snapText.includes('someone@example.com') && !snapText.includes('192.168.1.7'));
    check('快照不含调用明细 log', !snapText.includes('byTool') && !snapText.includes('"log"'));
    check('快照市场安全红线状态正常', snap.health.marketRedline === 'ok');
    check('快照漏斗计数：生成=1 / 安装=1 / 配额触顶≥1',
      snap.funnel[0].value === 1 && snap.funnel[2].value === 1 && snap.funnel[3].value >= 1,
      JSON.stringify(snap.funnel));

    r = await request(port, 'GET', '/kpi-snapshot.json');
    check('看板数据只读路由可用（200）', r.status === 200 && r.json && !!r.json.northStar);
    r = await request(port, 'GET', '/kpi.html');
    check('kpi.html 静态页可访问', r.status === 200 && r.text.includes('KPI 看板'));

    // ---- 7. UTF-8 与语法校验 ----
    const files = [
      'server.js', 'lib/store.js', 'scripts/kpi-snapshot.js', 'public/kpi.html', 'test/kpi.js'
    ];
    let utf8Ok = true, badFile = '';
    for (const rel of files) {
      const buf = fs.readFileSync(path.join(ROOT, rel));
      try { new TextDecoder('utf-8', { fatal: true }).decode(buf); }
      catch { utf8Ok = false; badFile = rel; break; }
    }
    check('新增/修改文件全部 UTF-8 合法', utf8Ok, badFile);
    let syntaxOk = true, badSyntax = '';
    for (const rel of ['server.js', 'lib/store.js', 'scripts/kpi-snapshot.js', 'test/kpi.js']) {
      const res = spawnSync(process.execPath, ['--check', path.join(ROOT, rel)], { encoding: 'utf8' });
      if (res.status !== 0) { syntaxOk = false; badSyntax = rel + ': ' + res.stderr; break; }
    }
    check('四个 JS 文件 node --check 通过', syntaxOk, badSyntax);
    check('服务端无异常 stderr', !serverErr.includes('appendEvent failed'), serverErr.slice(0, 200));

  } finally {
    cloud.kill('SIGTERM');
    await new Promise(r => mock.close(r));
    try { fs.rmSync(DATA_DIR, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); } catch {}
  }

  console.log('\n' + pass + '/' + (pass + fail) + ' passed');
  if (fail) { console.log('失败项：'); failures.forEach(f => console.log('  - ' + f)); }
  process.exit(fail ? 1 : 0);
})().catch(e => { console.error('测试脚本异常：', e); process.exit(1); });
