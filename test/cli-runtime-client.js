// 运行面客户端行为测试：整体截止时间（P0-4）、响应体上限（P0-5）、
// 错误码归一与可重试集合（P1-2）、baseUrl 传输安全（P2-6）。
// 沿用仓库自研 runner 形态：node test/cli-runtime-client.js 直接运行。

'use strict';

const os = require('os');
const path = require('path');
const fs = require('fs');
const http = require('node:http');

const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'a2m-cli-rt-'));
process.env.A2M_DATA_DIR = path.join(TMP_DIR, 'data');
process.env.A2M_CLI_DIR = path.join(TMP_DIR, 'data', 'cli');

const rt = require(path.join(__dirname, '..', 'lib', 'cli', 'runtime-client.js'));

let pass = 0, fail = 0;
function ok(name, cond, detail) {
  if (cond) { pass++; console.log('PASS ' + name); }
  else { fail++; console.log('FAIL ' + name + (detail !== undefined ? ' | ' + detail : '')); }
}

const SECRET = 'test-shared-secret';

async function main() {
  // ------------------------------------------------------------------
  // 1) 错误码归一与可重试集合（P1-2）
  // ------------------------------------------------------------------
  {
    ok('CONCURRENCY_LIMITED 可重试（契约 §2 标注「是」）',
      rt.normalizeError('CONCURRENCY_LIMITED', 'x').retryable === true);
    ok('UPSTREAM_UNAVAILABLE 可重试', rt.normalizeError('UPSTREAM_UNAVAILABLE', 'x').retryable === true);
    ok('RATE_LIMITED 可重试', rt.normalizeError('RATE_LIMITED', 'x').retryable === true);
    ok('TIMEOUT 可重试', rt.normalizeError('TIMEOUT', 'x').retryable === true);
    ok('FORBIDDEN 不可重试', rt.normalizeError('FORBIDDEN', 'x').retryable === false);
    ok('NOT_FOUND 不可重试', rt.normalizeError('NOT_FOUND', 'x').retryable === false);
    ok('未知错误码归一为 UPSTREAM_UNAVAILABLE', rt.normalizeErrorCode('SOMETHING_NEW') === 'UPSTREAM_UNAVAILABLE');
    ok('RESPONSE_TOO_LARGE 有明确 httpStatus', rt.ERROR_CODES.RESPONSE_TOO_LARGE !== undefined);
  }

  // ------------------------------------------------------------------
  // 2) baseUrl 传输安全（P2-6）
  // ------------------------------------------------------------------
  {
    const ok1 = new rt.RuntimeClient({ baseUrl: 'https://rt.internal:9443', sharedSecret: SECRET });
    ok('https 运行面地址被接受', ok1.baseUrlError === null);
    const bad = new rt.RuntimeClient({ baseUrl: 'http://rt.example.com:9443', sharedSecret: SECRET });
    ok('非本地 http:// 被拒绝（mTLS 前提）', !!bad.baseUrlError, String(bad.baseUrlError));
    const local = new rt.RuntimeClient({ baseUrl: 'http://127.0.0.1:9443', sharedSecret: SECRET });
    ok('本地 http:// 被允许（本地开发）', local.baseUrlError === null);
    const insecure = new rt.RuntimeClient({ baseUrl: 'http://rt.example.com:9443', sharedSecret: SECRET, insecureHttpAllowed: true });
    ok('显式 insecureHttpAllowed 可放行', insecure.baseUrlError === null);
  }

  // ------------------------------------------------------------------
  // 3) 真实 HTTP 行为：整体截止时间 / 响应体上限 / 错误包络
  // ------------------------------------------------------------------
  const seen = [];
  const srv = http.createServer((req, res) => {
    seen.push({ url: req.url, idem: req.headers['idempotency-key'], sig: req.headers['x-a2m-signature'] });
    if (req.url === '/rt/ok') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, instanceId: 'rt-1' }));
      return;
    }
    if (req.url === '/rt/instances' && req.method === 'POST') {
      res.writeHead(201, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, instanceId: 'rt-1', state: 'PROVISIONING' }));
      return;
    }
    if (req.url === '/rt/err') {
      res.writeHead(429, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: { code: 'RATE_LIMITED', message: 'slow down' } }));
      return;
    }
    if (req.url === '/rt/trickle') {
      // 持续吐数据 → socket 永不 idle
      res.writeHead(200, { 'Content-Type': 'application/json' });
      const t = setInterval(() => { try { res.write(' '); } catch (e) { /* 已断开 */ } }, 50);
      res.on('close', () => clearInterval(t));
      return;
    }
    if (req.url === '/rt/big') {
      // 8MB 响应
      res.writeHead(200, { 'Content-Type': 'application/json' });
      const buf = Buffer.alloc(1024 * 1024, 'x');
      let n = 0;
      const t = setInterval(() => {
        if (n++ > 7) { clearInterval(t); res.end(); return; }
        res.write(buf);
      }, 10);
      res.on('close', () => clearInterval(t));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: { code: 'NOT_FOUND', message: 'no' } }));
  });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  const client = new rt.RuntimeClient({
    baseUrl: 'http://127.0.0.1:' + port,
    sharedSecret: SECRET,
    timeoutMs: 800,
    retries: 0
  });

  // 正常路径
  {
    const p = await client.provision({ instanceId: 'i1' }, 'prov-srv-v-1');
    ok('provision 成功返回 ok:true', p.ok === true && p.body.instanceId === 'rt-1', JSON.stringify(p.error || p.body));
    ok('provision 透传 Idempotency-Key', seen.some(s => s.idem === 'prov-srv-v-1'));
    ok('provision 携带 X-A2M-Signature 头', seen.some(s => !!s.sig));
  }

  // 错误包络归一
  {
    const e1 = await client.request('GET', '/rt/err');
    ok('ok:false 包络归一为 RATE_LIMITED', e1.ok === false && e1.error.code === 'RATE_LIMITED');
    ok('归一后 httpStatus = 429', e1.error.httpStatus === 429);
    const e2 = await client.request('GET', '/rt/missing');
    ok('NOT_FOUND 被保真归一', e2.ok === false && e2.error.code === 'NOT_FOUND');
  }

  // P0-4：整体截止时间（持续吐数据的服务端）
  {
    const t0 = Date.now();
    const raced = await Promise.race([
      client.request('GET', '/rt/trickle'),
      new Promise(r => setTimeout(() => r('__NEVER__'), 4000))
    ]);
    const dt = Date.now() - t0;
    ok('整体截止时间对持续吐数据的服务端生效（不永久挂起）', raced !== '__NEVER__', '4s 内未 resolve');
    ok('整体超时归一为 TIMEOUT', raced && raced.ok === false && raced.error.code === 'TIMEOUT',
      JSON.stringify(raced && raced.error));
    ok('整体超时在截止时间内触发（' + dt + 'ms）', dt < 3000, dt);
  }

  // P0-5：响应体超 4MB
  {
    const raced2 = await Promise.race([
      client.request('GET', '/rt/big'),
      new Promise(r => setTimeout(() => r('__NEVER__'), 5000))
    ]);
    ok('超过 4MB 的响应被截断并报错（不挂死）', raced2 !== '__NEVER__', '5s 内未 resolve');
    ok('响应体超限归一为 RESPONSE_TOO_LARGE',
      raced2 && raced2.ok === false && raced2.error.code === 'RESPONSE_TOO_LARGE',
      JSON.stringify(raced2 && raced2.error));
  }

  await new Promise(r => { srv.close(r); if (srv.closeAllConnections) srv.closeAllConnections(); });

  console.log('\n=== ' + pass + '/' + (pass + fail) + ' PASS ===');
  process.exit(fail ? 1 : 0);
}

main().catch(e => {
  console.error(e);
  process.exit(1);
});
