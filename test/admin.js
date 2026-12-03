'use strict';

// 运维端验证：口令设置/登录/会话/overview 聚合（升级登记聚合、服务脱敏、官方示例不混入）。
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const PORT = 38944;
const BASE = `http://127.0.0.1:${PORT}`;
const DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'a2m-admin-'));
const CLOUD_DIR = path.join(__dirname, '..');

let pass = 0, fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('  PASS  ' + name); }
  else { fail++; console.log('  FAIL  ' + name + (detail ? ' — ' + detail : '')); }
}
function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }
async function request(p, { method = 'GET', headers = {}, body } = {}) {
  const res = await fetch(BASE + p, {
    method, headers: { 'Content-Type': 'application/json', ...headers },
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  const text = await res.text();
  let data; try { data = JSON.parse(text); } catch { data = text; }
  return { status: res.status, data };
}
async function waitHealth() {
  for (let i = 0; i < 75; i++) {
    try { const r = await request('/'); if (r.status === 200) return true; } catch {}
    await sleep(200);
  }
  return false;
}

(async () => {
  const cloud = spawn(process.execPath, ['server.js'], {
    cwd: CLOUD_DIR,
    env: { ...process.env, PORT: String(PORT), A2M_DATA_DIR: DATA_DIR },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let stderr = '';
  cloud.stderr.on('data', d => { stderr += d.toString(); });

  try {
    check('服务启动', await waitHealth(), stderr.slice(0, 200));

    // 运维页可访问
    let r = await request('/admin');
    check('运维页 200', r.status === 200, 'status=' + r.status);

    // 初始状态：未配置口令
    r = await request('/api/admin/status');
    check('初始未配置口令', r.status === 200 && r.data.configured === false);

    // overview 未登录 401
    r = await request('/api/admin/overview');
    check('未登录 overview 401', r.status === 401);

    // setup：弱密码拒绝；成功设置
    r = await request('/api/admin/setup', { method: 'POST', body: { password: '123' } });
    check('弱口令被拒 400', r.status === 400);
    r = await request('/api/admin/setup', { method: 'POST', body: { password: 'admin-pass-123' } });
    check('设置口令成功', r.status === 200);
    r = await request('/api/admin/setup', { method: 'POST', body: { password: 'another-pass' } });
    check('重复设置被拒（防覆盖）', r.status === 400);
    r = await request('/api/admin/status');
    check('状态变为已配置', r.data.configured === true);

    // 口令哈希不落明文
    const adminText = fs.readFileSync(path.join(DATA_DIR, 'admin.json'), 'utf8');
    check('admin.json 不含明文口令', adminText.indexOf('admin-pass-123') === -1);
    check('admin.json 使用 scrypt 哈希', adminText.indexOf('scrypt$') !== -1);

    // login：错密码 / 正确
    r = await request('/api/admin/login', { method: 'POST', body: { password: 'wrong-pass' } });
    check('错误口令 401', r.status === 401);
    r = await request('/api/admin/login', { method: 'POST', body: { password: 'admin-pass-123' } });
    check('登录返回 token', r.status === 200 && typeof r.data.token === 'string');
    const token = r.data.token;

    // 用户动作制造数据：生成服务 + 发布 + 升级登记
    const OH = { 'X-Owner-Key': 'ops-owner-1' };
    const spec = { openapi: '3.0.0', info: { title: 'Ops API', version: '1' }, paths: {
      '/ping': { get: { operationId: 'ping', responses: { 200: { description: 'ok' } } } }
    } };
    r = await request('/api/generate', { method: 'POST', headers: OH, body: { spec, name: 'ops-svc', slug: 'ops-svc', baseUrl: 'https://jsonplaceholder.typicode.com', category: 'data' } });
    check('生成服务 201', r.status === 201, JSON.stringify(r.data).slice(0, 120));
    const svcId = r.data.service.id;
    r = await request('/api/services/' + svcId + '/publish', { method: 'POST', headers: OH, body: { published: true, category: 'data' } });
    check('发布 200', r.status === 200);
    await request('/api/events', { method: 'POST', headers: OH, body: { type: 'upgrade_intent', src: 'zhihu' } });

    // overview：聚合正确
    r = await request('/api/admin/overview', { headers: { 'X-Admin-Token': token } });
    check('overview 200', r.status === 200);
    check('升级登记聚合 1 条', r.data.totals.upgradeIntents === 1 && r.data.intents.length === 1,
      JSON.stringify(r.data.intents));
    check('登记渠道为 zhihu', r.data.intents[0] && r.data.intents[0].src === 'zhihu');
    check('owner 脱敏为 8 位前缀', r.data.intents[0] && r.data.intents[0].owner.length === 8);
    check('服务明细含用户服务', (r.data.services || []).some(s => s.slug === 'ops-svc'));
    check('官方示例不混入服务明细', !(r.data.services || []).some(s => s.slug === 'official-jsonplaceholder'));
    check('市场安装计数存在', typeof r.data.totals.marketInstalls === 'number');
    const svcRow = (r.data.services || []).find(s => s.slug === 'ops-svc');
    check('服务分类 data', svcRow && svcRow.category === 'data');

    // overview 不泄露敏感字段
    const ovText = JSON.stringify(r.data);
    check('overview 不含 apiKeyHash', ovText.indexOf('apiKeyHash') === -1);
    check('overview 不含完整 ownerHash（64 位）', !/[0-9a-f]{64}/.test(ovText));

    // 登出后 token 失效
    await request('/api/admin/logout', { method: 'POST', headers: { 'X-Admin-Token': token } });
    r = await request('/api/admin/overview', { headers: { 'X-Admin-Token': token } });
    check('登出后 overview 401', r.status === 401);

    check('运行期无异常 stderr', !/TypeError|Unhandled/.test(stderr), stderr.slice(0, 200));
  } finally {
    cloud.kill();
    try { fs.rmSync(DATA_DIR, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); } catch {}
  }

  console.log('\n=== ' + pass + '/' + (pass + fail) + ' PASS ===');
  process.exit(fail ? 1 : 0);
})().catch(e => { console.error('测试异常：', e); process.exit(1); });
