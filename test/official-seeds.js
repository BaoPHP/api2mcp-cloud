'use strict';

// 官方示例验证：市场非空、spec 可解析出工具、安装可用且密钥安全、幂等不重复。

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const PORT = 38934;
const BASE = `http://127.0.0.1:${PORT}`;
const DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'a2m-seeds-'));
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

    // 市场非空，含 3 个官方示例
    let r = await request('/api/market');
    check('市场返回 200', r.status === 200);
    const list = r.data.services || [];
    check('市场非空（>=3 个示例）', list.length >= 3, 'count=' + list.length);
    check('含 JSONPlaceholder 示例', list.some(s => s.slug === 'official-jsonplaceholder'));
    check('含 httpbin 示例', list.some(s => s.slug === 'official-httpbin'));
    check('含 DummyJSON 示例', list.some(s => s.slug === 'official-dummyjson'));

    // 示例解析出工具
    const jp = list.find(s => s.slug === 'official-jsonplaceholder');
    check('示例带 toolCount>0', jp && jp.toolCount > 0, 'toolCount=' + (jp && jp.toolCount));
    check('示例工具名含 listPosts', jp && jp.toolNames && jp.toolNames.some(n => /listPosts/i.test(n)),
      JSON.stringify(jp && jp.toolNames));
    check('示例有 baseUrl', jp && /^https?:\/\//.test(jp.baseUrl || ''));
    check('示例有描述', jp && typeof jp.description === 'string' && jp.description.length > 0);

    // 市场目录不泄露敏感字段
    const listText = JSON.stringify(list);
    check('市场不泄露 apiKeyHash', listText.indexOf('apiKeyHash') === -1);
    check('市场不泄露 ownerHash', listText.indexOf('ownerHash') === -1);

    // 安装示例到用户工作区
    r = await request('/api/market/official-jsonplaceholder/install', {
      method: 'POST', headers: { 'X-Owner-Key': 'installer-a' }, body: {}
    });
    check('安装示例 201', r.status === 201, JSON.stringify(r.data).slice(0, 160));
    check('安装返回新 API Key', typeof r.data.apiKey === 'string' && r.data.apiKey.startsWith('ac_'));
    const installed = r.data.service;

    // 安装物不含发布者 headers（示例本就无 headers，验证清空机制不报错）
    check('安装服务有独立 slug', installed && installed.slug && installed.slug !== 'official-jsonplaceholder');

    // 安装的服务可被 owner 看到，官方示例不出现在普通 owner 的"我的服务"
    r = await request('/api/services', { headers: { 'X-Owner-Key': 'installer-a' } });
    check('安装者能看到自己的服务', r.status === 200 && r.data.services.some(s => s.id === installed.id));
    check('官方示例不混入普通用户列表', !r.data.services.some(s => s.id === 'of-jsonplaceholder'));

    // 幂等：重启进程不应重复写入示例
    cloud.kill();
    await sleep(300);
    const cloud2 = spawn(process.execPath, ['server.js'], {
      cwd: CLOUD_DIR,
      env: { ...process.env, PORT: String(PORT), A2M_DATA_DIR: DATA_DIR },
      stdio: ['ignore', 'pipe', 'pipe']
    });
    await waitHealth();
    r = await request('/api/market');
    const list2 = r.data.services || [];
    const officialCount2 = list2.filter(s => String(s.slug).startsWith('official-')).length;
    check('重启后官方示例仍为 3（幂等）', officialCount2 === 3, 'count=' + officialCount2);
    cloud2.kill();

    check('运行期无异常 stderr', !/TypeError|Unhandled/.test(stderr), stderr.slice(0, 200));
  } finally {
    try { cloud.kill(); } catch {}
    try { fs.rmSync(DATA_DIR, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); } catch {}
  }

  console.log('\n=== ' + pass + '/' + (pass + fail) + ' PASS ===');
  process.exit(fail ? 1 : 0);
})().catch(e => { console.error('测试异常：', e); process.exit(1); });
