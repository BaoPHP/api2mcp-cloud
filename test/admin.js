'use strict';

// 运维端验证：口令设置/登录/会话/overview 聚合（升级登记聚合、服务脱敏、官方示例不混入）。
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');

// owner key → 服务端 ownerHash（与 ownerHashFromReq 的 X-Owner-Key 逻辑一致）
const ohOf = (k) => crypto.createHash('sha256').update(String(k)).digest('hex');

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

    // overview 不泄露敏感字段（ownerFull 允许出现完整 ownerHash——单向哈希，
    // 运维端配额/intent 操作契约需要；但绝不含 API Key 哈希或 ac_ 明文）
    const ovText = JSON.stringify(r.data);
    check('overview 不含 apiKeyHash', ovText.indexOf('apiKeyHash') === -1);
    check('overview 不含 ac_ 密钥', ovText.indexOf('ac_') === -1);
    check('overview services 行含 id 与 ownerFull', (r.data.services || []).every(s =>
      typeof s.id === 'string' && s.id.length === 18 && /^[0-9a-f]{64}$/.test(s.ownerFull || '')));
    check('overview intents 行含 ownerFull', (r.data.intents || []).every(x => /^[0-9a-f]{64}$/.test(x.ownerFull || '')));

    // 登出后 token 失效
    await request('/api/admin/logout', { method: 'POST', headers: { 'X-Admin-Token': token } });
    r = await request('/api/admin/overview', { headers: { 'X-Admin-Token': token } });
    check('登出后 overview 401', r.status === 401);

    // ================= 新增管理功能 =================
    // 各新端点未登录 401
    r = await request('/api/admin/quotas', { method: 'PUT', body: { ownerHash: ohOf('x'), servers: 4 } });
    check('未登录 PUT quotas 401', r.status === 401);
    r = await request('/api/admin/intents', { method: 'POST', body: { ownerHash: ohOf('x'), status: 'granted' } });
    check('未登录 POST intents 401', r.status === 401);
    r = await request('/api/admin/services/abc/unpublish', { method: 'POST' });
    check('未登录 unpublish 401', r.status === 401);
    r = await request('/api/admin/services/abc/delete', { method: 'POST' });
    check('未登录 delete 401', r.status === 401);
    r = await request('/api/admin/events');
    check('未登录 GET events 401', r.status === 401);
    r = await request('/api/admin/password', { method: 'POST', body: { oldPassword: 'a', newPassword: 'bbbbbbbb' } });
    check('未登录 POST password 401', r.status === 401);

    // 重新登录取新 token
    r = await request('/api/admin/login', { method: 'POST', body: { password: 'admin-pass-123' } });
    check('重新登录成功', r.status === 200 && r.data.token);
    const tok = r.data.token;
    const AH = { 'X-Admin-Token': tok };

    // ---- 1. 按 owner 配额覆盖 ----
    r = await request('/api/admin/quotas', { method: 'PUT', headers: AH, body: { ownerHash: 'not-a-hash', servers: 4 } });
    check('quotas 非法 ownerHash 400', r.status === 400);
    r = await request('/api/admin/quotas', { method: 'PUT', headers: AH, body: { ownerHash: ohOf('q-owner'), servers: 0 } });
    check('quotas servers<1 被拒 400', r.status === 400);
    r = await request('/api/admin/quotas', { method: 'PUT', headers: AH, body: { ownerHash: ohOf('q-owner'), servers: 4, callsPerMonth: 1000, note: 'vip' } });
    check('PUT quotas 成功', r.status === 200 && r.data.ok === true && r.data.quota.servers === 4);

    const spec2 = { openapi: '3.0.0', info: { title: 'Q', version: '1' }, paths: {
      '/ping': { get: { operationId: 'ping', responses: { 200: { description: 'ok' } } } }
    } };
    const QK = { 'X-Owner-Key': 'q-owner' };
    let qGenOk = 0;
    for (let i = 0; i < 4; i++) {
      const rr = await request('/api/generate', { method: 'POST', headers: QK, body: { spec: spec2, name: 'q' + i, slug: 'q-svc-' + i, baseUrl: 'https://jsonplaceholder.typicode.com' } });
      if (rr.status === 201) qGenOk++;
    }
    check('覆盖 owner 可生成 4 个', qGenOk === 4, 'qGenOk=' + qGenOk);
    r = await request('/api/generate', { method: 'POST', headers: QK, body: { spec: spec2, name: 'q5', slug: 'q-svc-5', baseUrl: 'https://jsonplaceholder.typicode.com' } });
    check('第 5 个仍 403', r.status === 403 && r.data.code === 'QUOTA_EXCEEDED');
    r = await request('/api/services', { headers: QK });
    check('quota.perOwner=true', r.data.quota && r.data.quota.perOwner === true && r.data.quota.servers === 4);

    // 其他 owner 仍默认 3
    const DK = { 'X-Owner-Key': 'd-owner' };
    let dGenOk = 0;
    for (let i = 0; i < 3; i++) {
      const rr = await request('/api/generate', { method: 'POST', headers: DK, body: { spec: spec2, name: 'd' + i, slug: 'd-svc-' + i, baseUrl: 'https://jsonplaceholder.typicode.com' } });
      if (rr.status === 201) dGenOk++;
    }
    r = await request('/api/generate', { method: 'POST', headers: DK, body: { spec: spec2, name: 'd4', slug: 'd-svc-4', baseUrl: 'https://jsonplaceholder.typicode.com' } });
    check('默认 owner 第 4 个 403', dGenOk === 3 && r.status === 403);
    r = await request('/api/services', { headers: DK });
    check('默认 owner perOwner=false', r.data.quota && r.data.quota.perOwner === false && r.data.quota.servers === 3);

    // ---- 2. callsPerMonth 覆盖 → 第二次真实调用 QUOTA_EXCEEDED ----
    r = await request('/api/admin/quotas', { method: 'PUT', headers: AH, body: { ownerHash: ohOf('c-owner'), callsPerMonth: 1 } });
    check('设置 callsPerMonth=1', r.status === 200 && r.data.quota.callsPerMonth === 1);
    const CK = { 'X-Owner-Key': 'c-owner' };
    r = await request('/api/generate', { method: 'POST', headers: CK, body: { spec: spec2, name: 'c1', slug: 'c-svc-1', baseUrl: 'https://jsonplaceholder.typicode.com', timeoutMs: 2000 } });
    const cId = r.data.service.id; const cKey = r.data.apiKey; const cTool = r.data.tools[0].name;
    // 用在线测试接口触发第一次计数
    await request('/api/services/' + cId + '/test', { method: 'POST', headers: CK, body: { name: cTool, arguments: {} } });
    // 第二次走 MCP 端点 → 配额闸门阻断
    r = await request('/mcp/c-svc-1', { method: 'POST', headers: { Authorization: 'Bearer ' + cKey }, body: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: cTool, arguments: {} } } });
    let cBlocked = null; try { cBlocked = JSON.parse(r.data.result.content[0].text); } catch {}
    check('callsPerMonth=1 第二次 MCP 调用 QUOTA_EXCEEDED', r.data.result && r.data.result.isError && cBlocked && cBlocked.error === 'QUOTA_EXCEEDED' && cBlocked.limit === 1, JSON.stringify(r.data).slice(0, 160));

    // ---- 3. intent 流转 ----
    const II = { 'X-Owner-Key': 'i-owner' };
    await request('/api/events', { method: 'POST', headers: II, body: { type: 'upgrade_intent', src: 'github' } });
    await request('/api/events', { method: 'POST', headers: II, body: { type: 'upgrade_intent', src: 'github' } });
    r = await request('/api/admin/overview', { headers: AH });
    const irow = (r.data.intents || []).find(x => x.owner === ohOf('i-owner').slice(0, 8));
    check('intent 出现且 status=new count=2', irow && irow.status === 'new' && irow.count === 2, JSON.stringify(irow));
    check('totals 含 intentNew', typeof r.data.totals.intentNew === 'number' && r.data.totals.intentNew >= 1);
    r = await request('/api/admin/intents', { method: 'POST', headers: AH, body: { ownerHash: ohOf('i-owner'), status: 'granted', note: 'ok' } });
    check('POST intents granted', r.status === 200 && r.data.intent.status === 'granted');
    r = await request('/api/admin/intents', { method: 'POST', headers: AH, body: { ownerHash: ohOf('nobody-here-xyz'), status: 'granted' } });
    check('不存在的 intent 404', r.status === 404);
    r = await request('/api/admin/intents', { method: 'POST', headers: AH, body: { ownerHash: ohOf('i-owner'), status: 'bogus' } });
    check('非法 status 400', r.status === 400);
    r = await request('/api/admin/overview', { headers: AH });
    const irow2 = (r.data.intents || []).find(x => x.owner === ohOf('i-owner').slice(0, 8));
    check('overview intent 状态更新为 granted', irow2 && irow2.status === 'granted' && irow2.note === 'ok');
    check('totals.intentGranted>=1', r.data.totals.intentGranted >= 1);

    // ---- 4. admin unpublish / delete ----
    r = await request('/api/admin/services/' + svcId + '/unpublish', { method: 'POST', headers: AH });
    check('admin unpublish 200', r.status === 200 && r.data.ok === true);
    r = await request('/api/market');
    check('unpublish 后市场无该服务', !(r.data.services || []).some(s => s.slug === 'ops-svc'));
    r = await request('/api/admin/services/nonexistent-id/unpublish', { method: 'POST', headers: AH });
    check('unpublish 不存在 404', r.status === 404);
    r = await request('/api/admin/services/' + cId + '/delete', { method: 'POST', headers: AH });
    check('admin delete 200', r.status === 200 && r.data.ok === true);
    r = await request('/api/services', { headers: CK });
    check('delete 后 owner 工作区无该服务', !(r.data.services || []).some(s => s.id === cId));
    r = await request('/api/admin/services/nonexistent-id/delete', { method: 'POST', headers: AH });
    check('delete 不存在 404', r.status === 404);

    // ---- 5. GET events 脱敏 ----
    r = await request('/api/admin/events?limit=500', { headers: AH });
    check('GET events 200 且为数组', r.status === 200 && Array.isArray(r.data.events));
    const evText = JSON.stringify(r.data);
    check('events 无 64 位完整 hash', !/[0-9a-f]{64}/.test(evText), evText.slice(0, 120));
    check('events 无 ac_ 密钥', evText.indexOf('ac_') === -1);
    check('events 时间倒序', r.data.events.length < 2 || (r.data.events[0].ts >= r.data.events[r.data.events.length - 1].ts));
    r = await request('/api/admin/events?type=upgrade_intent', { headers: AH });
    check('events type 过滤', (r.data.events || []).every(e => e.type === 'upgrade_intent'));
    // 前端趋势图：三个 type 在 limit=500 下均正常返回且各有数据
    for (const t of ['generate_success', 'quota_exceeded', 'upgrade_intent']) {
      const rr = await request('/api/admin/events?type=' + t + '&limit=500', { headers: AH });
      check('events ' + t + ' limit=500 正常', rr.status === 200 && Array.isArray(rr.data.events) && rr.data.events.length > 0 && rr.data.events.every(e => e.type === t), 'n=' + (rr.data.events || []).length);
    }
    // 契约闭环：overview 的 ownerFull 可直接用于 PUT quotas / POST intents
    const ovFull = await request('/api/admin/overview', { headers: AH });
    const srow = (ovFull.data.services || []).find(s => s.slug === 'd-svc-0');
    const rr = await request('/api/admin/quotas', { method: 'PUT', headers: AH, body: { ownerHash: srow.ownerFull, servers: 5 } });
    check('overview ownerFull 可直接 PUT quotas', rr.status === 200 && rr.data.quota.servers === 5);

    // ---- 5.5 用户管理：GET /api/admin/users + POST /api/admin/users/delete ----
    // 未登录 401
    r = await request('/api/admin/users');
    check('未登录 GET users 401', r.status === 401);
    r = await request('/api/admin/users/delete', { method: 'POST', body: { ownerHash: ohOf('x') } });
    check('未登录 POST users/delete 401', r.status === 401);

    // 造数：u1 匿名工作区（服务+发布+真实调用+配额+登记），随后注册认领
    const U1K = { 'X-Owner-Key': 'u1-owner' };
    const specU = { openapi: '3.0.0', info: { title: 'U1', version: '1' }, paths: {
      '/todos/1': { get: { operationId: 'getTodo', responses: { 200: { description: 'ok' } } } }
    } };
    r = await request('/api/generate', { method: 'POST', headers: U1K, body: { spec: specU, name: 'u1-svc', slug: 'u1-svc', baseUrl: 'https://jsonplaceholder.typicode.com' } });
    check('u1 生成服务 201', r.status === 201, JSON.stringify(r.data).slice(0, 120));
    const u1Id = r.data.service.id; const u1Tool = r.data.tools[0].name;
    r = await request('/api/services/' + u1Id + '/publish', { method: 'POST', headers: U1K, body: { published: true, category: 'data' } });
    check('u1 发布 200', r.status === 200);
    await request('/api/services/' + u1Id + '/test', { method: 'POST', headers: U1K, body: { name: u1Tool, arguments: {} } });
    r = await request('/api/admin/quotas', { method: 'PUT', headers: AH, body: { ownerHash: ohOf('u1-owner'), servers: 7, note: 'u1-vip' } });
    check('u1 配额覆盖 200', r.status === 200);
    await request('/api/events', { method: 'POST', headers: U1K, body: { type: 'upgrade_intent', src: 'github' } });
    r = await request('/api/auth/register', { method: 'POST', headers: U1K, body: { email: 'u1@ops.test', password: 'pass-u1-123' } });
    check('u1 注册认领工作区 201', r.status === 201 && r.data.account, JSON.stringify(r.data).slice(0, 120));
    const u1Session = r.data.sessionToken; // 删除后此 token 必须级联失效
    r = await request('/api/services', { headers: { 'X-Session-Token': u1Session } });
    check('u1 会话删除前可见工作区', r.status === 200 && (r.data.services || []).some(x => x.id === u1Id), JSON.stringify(r.data).slice(0, 120));
    // 第二个账号（更晚注册），验证 users 按 createdAt 倒序
    await sleep(20); // 确保两条账号 createdAt 毫秒不同，倒序断言稳定
    r = await request('/api/auth/register', { method: 'POST', headers: { 'X-Owner-Key': 'u2-owner' }, body: { email: 'u2@ops.test', password: 'pass-u2-123' } });
    check('u2 注册 201', r.status === 201);

    r = await request('/api/admin/users', { headers: AH });
    check('GET users 200 结构完整', r.status === 200 && Array.isArray(r.data.users) && Array.isArray(r.data.anonymous) && r.data.totals, JSON.stringify(r.data).slice(0, 150));
    const u1row = (r.data.users || []).find(x => x.email === 'u1@ops.test');
    check('u1 出现在 users 且 ownerFull 正确', !!u1row && u1row.ownerFull === ohOf('u1-owner') && u1row.owner === ohOf('u1-owner').slice(0, 8));
    check('u1 聚合 services=1 published=1', u1row && u1row.services === 1 && u1row.published === 1, JSON.stringify(u1row));
    check('u1 调用计数 monthCalls=1 totalCalls=1', u1row && u1row.monthCalls === 1 && u1row.totalCalls === 1, JSON.stringify(u1row));
    check('u1 quota 关联（servers=7 note=u1-vip）', u1row && u1row.quota && u1row.quota.servers === 7 && u1row.quota.note === 'u1-vip');
    check('u1 intent 关联（new count=1 src=github）', u1row && u1row.intent && u1row.intent.status === 'new' && u1row.intent.count === 1 && u1row.intent.src === 'github', JSON.stringify(u1row && u1row.intent));
    check('u2 无 quota/intent 时为 null', (r.data.users.find(x => x.email === 'u2@ops.test') || {}).quota === null);
    const u2row = (r.data.users.find(x => x.email === 'u2@ops.test') || {});
    check('u2 intent 为 null', u2row.intent === null);
    check('users 按 createdAt 倒序（u2 在前）', r.data.users[0] && r.data.users[0].email === 'u2@ops.test', JSON.stringify((r.data.users || []).map(x => x.email)));
    check('users 行含 accountId/createdAt', r.data.users.every(x => typeof x.accountId === 'string' && typeof x.createdAt === 'string'));
    // anonymous：d-owner（3 服务）与 ops-owner（1 服务）均无账号；u1 已认领不在 anonymous
    const drow = (r.data.anonymous || []).find(x => x.ownerFull === ohOf('d-owner'));
    check('d-owner 出现在 anonymous 且 services=3', !!drow && drow.services === 3, JSON.stringify(drow));
    check('u1 不在 anonymous', !(r.data.anonymous || []).some(x => x.ownerFull === ohOf('u1-owner')));
    check('官方示例不在 anonymous', !(r.data.anonymous || []).some(x => x.ownerFull === crypto.createHash('sha256').update('__api2mcp_official__').digest('hex')));
    check('anonymous 按 services 倒序', (r.data.anonymous || []).every((x, i, arr) => i === 0 || arr[i - 1].services >= x.services));
    check('totals 字段齐全', r.data.totals && r.data.totals.accounts === 2 && typeof r.data.totals.anonymousWorkspaces === 'number' && typeof r.data.totals.totalServices === 'number' && typeof r.data.totals.totalMonthCalls === 'number', JSON.stringify(r.data.totals));
    const usersText = JSON.stringify(r.data);
    check('users 响应不含 passwordHash', usersText.indexOf('passwordHash') === -1);
    check('users 响应不含 apiKeyHash', usersText.indexOf('apiKeyHash') === -1);
    check('users 响应不含 ac_ 密钥', usersText.indexOf('ac_') === -1);

    // overview intents 行新增 email 字段
    r = await request('/api/admin/overview', { headers: AH });
    const u1IntentRow = (r.data.intents || []).find(x => x.ownerFull === ohOf('u1-owner'));
    check('overview intent 行含认领账号 email', u1IntentRow && u1IntentRow.email === 'u1@ops.test', JSON.stringify(u1IntentRow));
    const iIntentRow = (r.data.intents || []).find(x => x.ownerFull === ohOf('i-owner'));
    check('overview intent 行匿名 owner email=null', iIntentRow && iIntentRow.email === null, JSON.stringify(iIntentRow));

    // 删除：非法/官方 ownerHash 400
    r = await request('/api/admin/users/delete', { method: 'POST', headers: AH, body: { ownerHash: 'zzz' } });
    check('users/delete 非法 ownerHash 400', r.status === 400);
    r = await request('/api/admin/users/delete', { method: 'POST', headers: AH, body: { ownerHash: crypto.createHash('sha256').update('__api2mcp_official__').digest('hex') } });
    check('users/delete 官方 ownerHash 400', r.status === 400 && r.data.error === '不能删除官方示例', JSON.stringify(r.data));

    // 级联删除 u1
    r = await request('/api/admin/users/delete', { method: 'POST', headers: AH, body: { ownerHash: ohOf('u1-owner') } });
    check('users/delete 200 removed 计数正确', r.status === 200 && r.data.ok === true && r.data.removed.services === 1 && r.data.removed.accounts === 1 && r.data.removed.quota === true && r.data.removed.intent === true, JSON.stringify(r.data));
    r = await request('/api/services/' + u1Id, { headers: U1K });
    check('删除后服务 404', r.status === 404);
    r = await request('/api/services', { headers: U1K });
    check('删除后配额恢复默认 3', r.status === 200 && r.data.quota.servers === 3 && r.data.quota.perOwner === false, JSON.stringify(r.data.quota));
    r = await request('/api/admin/overview', { headers: AH });
    check('删除后 intent 消失', !(r.data.intents || []).some(x => x.ownerFull === ohOf('u1-owner')));
    r = await request('/api/auth/login', { method: 'POST', body: { email: 'u1@ops.test', password: 'pass-u1-123' } });
    check('删除后账号无法登录 401', r.status === 401);
    r = await request('/api/services', { headers: { 'X-Session-Token': u1Session } });
    check('删除后旧 session 失效（无 ownerHash 映射 400）', r.status === 400, 'status=' + r.status + ' ' + JSON.stringify(r.data).slice(0, 120));
    r = await request('/api/admin/users', { headers: AH });
    check('删除后 users/anonymous 均无 u1', !(r.data.users || []).some(x => x.ownerFull === ohOf('u1-owner')) && !(r.data.anonymous || []).some(x => x.ownerFull === ohOf('u1-owner')));
    check('删除后 totals.accounts=1', r.data.totals.accounts === 1);

    // ---- 6. 修改口令（放最后，会使会话失效）----
    r = await request('/api/admin/password', { method: 'POST', headers: AH, body: { oldPassword: 'wrong-old-pass', newPassword: 'brand-new-pass-999' } });
    check('改口令旧口令错 401', r.status === 401);
    r = await request('/api/admin/password', { method: 'POST', headers: AH, body: { oldPassword: 'admin-pass-123', newPassword: 'short' } });
    check('改口令新口令过短 400', r.status === 400);
    r = await request('/api/admin/password', { method: 'POST', headers: AH, body: { oldPassword: 'admin-pass-123', newPassword: 'brand-new-pass-999' } });
    check('改口令成功 200', r.status === 200 && r.data.ok === true);
    r = await request('/api/admin/overview', { headers: AH });
    check('改口令后旧 token 失效 401', r.status === 401);
    r = await request('/api/admin/login', { method: 'POST', body: { password: 'admin-pass-123' } });
    check('旧口令不能登录', r.status === 401);
    r = await request('/api/admin/login', { method: 'POST', body: { password: 'brand-new-pass-999' } });
    check('新口令可登录', r.status === 200 && r.data.token);

    check('运行期无异常 stderr', !/TypeError|Unhandled/.test(stderr), stderr.slice(0, 200));
  } finally {
    cloud.kill();
    try { fs.rmSync(DATA_DIR, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); } catch {}
  }

  console.log('\n=== ' + pass + '/' + (pass + fail) + ' PASS ===');
  process.exit(fail ? 1 : 0);
})().catch(e => { console.error('测试异常：', e); process.exit(1); });
