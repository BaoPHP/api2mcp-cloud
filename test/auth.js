'use strict';

// 账号系统验证：注册 / 登录 / 跨会话身份 / 认领匿名工作区 / 登出 / 密码安全 / 限流。
// 自包含：独立 DATA_DIR 的 cloud 子进程，不碰生产数据。

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const PORT = 38924;
const BASE = `http://127.0.0.1:${PORT}`;
const DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'a2m-auth-'));
const CLOUD_DIR = path.join(__dirname, '..');

let pass = 0, fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('  PASS  ' + name); }
  else { fail++; console.log('  FAIL  ' + name + (detail ? ' — ' + detail : '')); }
}
function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

// 返回 { status, data, setCookie }，调用方自行决定是否在下次请求带上 cookie。
async function request(p, { method = 'GET', headers = {}, body, cookie } = {}) {
  const h = { 'Content-Type': 'application/json', ...headers };
  if (cookie) h['Cookie'] = cookie;
  const res = await fetch(BASE + p, {
    method, headers: h,
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  const setCookie = res.headers.get('set-cookie');
  const text = await res.text();
  let data; try { data = JSON.parse(text); } catch { data = text; }
  return { status: res.status, data, setCookie };
}
async function waitHealth() {
  for (let i = 0; i < 75; i++) {
    try { const r = await request('/'); if (r.status === 200) return true; } catch {}
    await sleep(200);
  }
  return false;
}
// 从 Set-Cookie 中取 a2m_sid=... 段拼回 Cookie 头
function cookieFrom(setCookie) {
  if (!setCookie) return null;
  const m = /a2m_sid=[^;]+/.exec(setCookie);
  return m ? m[0] : null;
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

    // ---- 未登录 me ----
    let r = await request('/api/auth/me');
    check('未登录 me = authenticated:false', r.status === 200 && r.data.authenticated === false);

    // ---- 先用匿名 owner 建一个服务，供注册认领 ----
    const anonHeader = { 'X-Owner-Key': 'anon-claim-key' };
    const spec = { openapi: '3.0.0', info: { title: 'Auth Test', version: '1' }, paths: {
      '/ping': { get: { operationId: 'ping', responses: { 200: { description: 'ok' } } } }
    } };
    r = await request('/api/generate', { method: 'POST', headers: anonHeader, body: {
      spec, name: 'claim-svc', slug: 'claim-svc', baseUrl: 'http://127.0.0.1:9'
    }});
    check('匿名身份生成服务成功', r.status === 201, JSON.stringify(r.data).slice(0, 120));
    check('生成响应带 sessionToken 字段?（不应，匿名无 session）', r.data.sessionToken === undefined);

    // ---- 注册（带匿名 owner key，认领工作区）----
    r = await request('/api/auth/register', { method: 'POST', headers: anonHeader, body: {
      email: '  User@Example.COM ', password: 'strongpass123'
    }});
    check('注册成功 201', r.status === 201, JSON.stringify(r.data).slice(0, 160));
    check('邮箱规范化为小写去空格', r.data.account && r.data.account.email === 'user@example.com', r.data.account && r.data.account.email);
    check('注册返回 sessionToken', typeof r.data.sessionToken === 'string' && r.data.sessionToken.length === 64);
    check('注册设置 httpOnly cookie', /a2m_sid=/.test(r.setCookie || '') && /HttpOnly/i.test(r.setCookie || ''));
    const regCookie = cookieFrom(r.setCookie);

    // ---- 用 cookie 访问 me ----
    r = await request('/api/auth/me', { cookie: regCookie });
    check('登录态 me = authenticated:true', r.status === 200 && r.data.authenticated === true);
    check('me 返回账号邮箱', r.data.account && r.data.account.email === 'user@example.com');

    // ---- 认领：登录后应看到匿名时创建的服务（身份一致）----
    r = await request('/api/services', { cookie: regCookie });
    check('注册后认领到原匿名服务', r.status === 200 && r.data.services.some(s => s.slug === 'claim-svc'),
      'services=' + ((r.data.services || []).map(s => s.slug).join(',')));

    // ---- 换浏览器：不带 owner key，仅用 X-Session-Token 兜底通道 ----
    // 重新登录拿一个新的 sessionToken
    r = await request('/api/auth/login', { method: 'POST', body: { email: 'user@example.com', password: 'strongpass123' }});
    check('登录成功 200', r.status === 200, JSON.stringify(r.data).slice(0, 120));
    const loginCookie = cookieFrom(r.setCookie);
    const loginToken = r.data.sessionToken;
    r = await request('/api/services', { headers: { 'X-Session-Token': loginToken } });
    check('换浏览器用 X-Session-Token 可见服务', r.status === 200 && r.data.services.some(s => s.slug === 'claim-svc'));
    r = await request('/api/services', { cookie: loginCookie });
    check('换浏览器用 cookie 可见服务', r.status === 200 && r.data.services.some(s => s.slug === 'claim-svc'));

    // ---- 错误密码 ----
    r = await request('/api/auth/login', { method: 'POST', body: { email: 'user@example.com', password: 'wrongpass' }});
    check('错误密码返回 401', r.status === 401);
    check('错误信息不区分邮箱/密码（防枚举）', r.data.error === '邮箱或密码不正确');

    // ---- 重复注册 ----
    r = await request('/api/auth/register', { method: 'POST', body: { email: 'user@example.com', password: 'anotherpass' }});
    check('重复邮箱注册被拒 400', r.status === 400);

    // ---- 弱密码 / 非法邮箱 ----
    r = await request('/api/auth/register', { method: 'POST', body: { email: 'x@y.com', password: '123' }});
    check('弱密码被拒 400', r.status === 400);
    r = await request('/api/auth/register', { method: 'POST', body: { email: 'not-an-email', password: 'strongpass123' }});
    check('非法邮箱被拒 400', r.status === 400);

    // ---- 密码不明文落盘 ----
    const accountsText = fs.readFileSync(path.join(DATA_DIR, 'accounts.json'), 'utf8');
    check('accounts.json 不含明文密码', accountsText.indexOf('strongpass123') === -1);
    check('accounts.json 使用 scrypt 哈希', accountsText.indexOf('scrypt$') !== -1);
    const sessionsText = fs.readFileSync(path.join(DATA_DIR, 'sessions.json'), 'utf8');
    check('sessions.json 不含明文 sessionToken', sessionsText.indexOf(loginToken) === -1);

    // ---- 登出后会话失效 ----
    r = await request('/api/auth/logout', { method: 'POST', headers: { 'X-Session-Token': loginToken }});
    check('登出成功 200', r.status === 200);
    r = await request('/api/auth/me', { headers: { 'X-Session-Token': loginToken }});
    check('登出后 token 失效', r.status === 200 && r.data.authenticated === false);

    // ---- 登录后新服务归属账号，匿名 key 看不到 ----
    r = await request('/api/auth/login', { method: 'POST', body: { email: 'user@example.com', password: 'strongpass123' }});
    const cookie2 = cookieFrom(r.setCookie);
    r = await request('/api/generate', { method: 'POST', cookie: cookie2, body: {
      spec, name: 'acct-svc', slug: 'acct-svc', baseUrl: 'http://127.0.0.1:9'
    }});
    check('登录态生成服务 201', r.status === 201);
    r = await request('/api/services', { headers: { 'X-Owner-Key': 'a-totally-different-key' }});
    check('其他匿名身份看不到账号服务', r.status === 200 && !r.data.services.some(s => s.slug === 'acct-svc'));

    check('运行期无异常 stderr', !/Error|Unhandled|TypeError/.test(stderr), stderr.slice(0, 200));
  } finally {
    cloud.kill();
    try { fs.rmSync(DATA_DIR, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); } catch {}
  }

  console.log('\n=== ' + pass + '/' + (pass + fail) + ' PASS ===');
  process.exit(fail ? 1 : 0);
})().catch(e => { console.error('测试异常：', e); process.exit(1); });
