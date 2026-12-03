'use strict';

// 端到端演示脚本（人工验收用）：真实跑通
//   provision → initialize → tools/list → tools/call → status → release
// 并打印每一步的真实响应。tools/call 的结果来自**真实子进程**。
//
// 运行：node scripts/cli-demo.js
// 零依赖，仅用 Node 内置模块。

'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const http = require('node:http');

const ROOT = path.join(__dirname, '..');

process.env.A2M_RUNTIME_PROVIDER = 'mock';
process.env.A2M_RUNTIME_SHARED_SECRET = 'demo-shared-secret-0123456789abcdef';
process.env.A2M_CLI_COMMAND_SECRET = 'demo-command-secret-0123456789abcdef';
process.env.A2M_CLI_MASTER_KEY = Buffer.alloc(32, 0x33).toString('base64');

const registry = require(path.join(ROOT, 'lib', 'cli', 'registry.js'));
const runtimeServer = require(path.join(ROOT, 'runtime-plane', 'server.js'));
const mockAdapter = require(path.join(ROOT, 'runtime-plane', 'adapters', 'mock.js'));

const SECRET = 'demo-shared-secret-0123456789abcdef';
const COMMAND_SECRET = 'demo-command-secret-0123456789abcdef';

// 造一个极简 MCP server（真实子进程，stdio 传输）。
const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'cli-demo-'));
const FIXTURE = path.join(TMP_DIR, 'echo-mcp.js');
fs.writeFileSync(FIXTURE, [
  "'use strict';",
  "const readline = require('node:readline');",
  "const rl = readline.createInterface({ input: process.stdin });",
  "rl.on('line', (line) => {",
  "  let msg; try { msg = JSON.parse(line); } catch (e) { return; }",
  "  if (msg.method === 'initialize') {",
  "    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: {",
  "      protocolVersion: '2025-06-18', capabilities: { tools: {} },",
  "      serverInfo: { name: 'echo-mcp', version: '1.0.0' } } }) + String.fromCharCode(10));",
  "  } else if (msg.method === 'tools/list') {",
  "    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { tools: [{",
  "      name: 'echo', description: '回显传入的 text',",
  "      inputSchema: { type: 'object', properties: { text: { type: 'string' } } } }] } }) + String.fromCharCode(10));",
  "  } else if (msg.method === 'tools/call') {",
  "    const args = (msg.params && msg.params.arguments) || {};",
  "    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: {",
  "      content: [{ type: 'text', text: JSON.stringify({ echo: args.text, pid: process.pid }) }],",
  "      isError: false } }) + String.fromCharCode(10));",
  "  }",
  "});"
].join('\n'), 'utf8');

// HMAC 签名（与控制面 runtime-client.js 同口径）。
function signedHeaders(method, reqPath, bodyText, idempotencyKey) {
  const ts = new Date().toISOString();
  const nonce = crypto.randomBytes(16).toString('hex');
  const h = crypto.createHmac('sha256', SECRET);
  h.update(String(method).toUpperCase());
  h.update('\n');
  h.update(reqPath);
  h.update('\n');
  h.update(ts);
  h.update('\n');
  h.update(nonce);
  h.update('\n');
  h.update(crypto.createHash('sha256').update(bodyText || '').digest('hex'));
  const headers = {
    'Content-Type': 'application/json',
    'X-A2M-Timestamp': ts,
    'X-A2M-Nonce': nonce,
    'X-A2M-Signature': h.digest('hex')
  };
  if (idempotencyKey) headers['Idempotency-Key'] = idempotencyKey;
  return headers;
}

function call(base, method, reqPath, body, idempotencyKey) {
  return new Promise((resolve, reject) => {
    const bodyText = body ? JSON.stringify(body) : '';
    const u = new URL(base + reqPath);
    const headers = signedHeaders(method, reqPath, bodyText, idempotencyKey);
    if (bodyText) headers['Content-Length'] = Buffer.byteLength(bodyText);
    const req = http.request({
      method,
      hostname: u.hostname,
      port: u.port,
      path: u.pathname + u.search,
      headers
    }, (res) => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let parsed = null;
        try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
        resolve({ status: res.statusCode, body: parsed });
      });
    });
    req.on('error', reject);
    if (bodyText) req.write(bodyText);
    req.end();
  });
}

async function main() {
  const server = runtimeServer.createServer();
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  const base = 'http://127.0.0.1:' + port;

  const argv = ['node', FIXTURE];
  const versionId = 'v_demo000000000001';
  // ADR-6：用**真实的控制面签名器**（registry.signArgv，6 字段口径）——
  // 保证与运行面 verifyArgvSig 逐字对齐（演示脚本手写 HMAC 容易漏字段）。
  const sig = registry.signArgv(versionId, argv, {
    runtime: 'node18',
    imageRef: 'registry.internal/cli2mcp/npm-node18@sha256:' + 'a'.repeat(64),
    env: {},
    egressAllowlist: ['api.example.com']
  });

  console.log('════════ 端到端演示（mock provider）════════\n');

  const health = await call(base, 'GET', '/rt/health');
  console.log('① GET /rt/health');
  console.log(JSON.stringify(health.body, null, 2));

  const prov = await call(base, 'POST', '/rt/instances', {
    instanceId: 'i_demo000000000001',
    serverId: 'srv_demo00000000001',
    versionId,
    runtime: 'node18',
    imageRef: 'registry.internal/cli2mcp/npm-node18@sha256:' + 'a'.repeat(64),
    command: { argv, sig },
    env: {},
    secrets: [],
    limits: { callTimeoutMs: 10000, startTimeoutMs: 10000, idleRecycleSec: 300, maxConcurrency: 2 },
    egressAllowlist: ['api.example.com'],
    network: { defaultPolicy: 'deny', dnsPolicy: 'revalidate-per-request' },
    metadata: { ownerHash: 'a'.repeat(64), month: '2026-12' }
  }, 'prov-demo-0');
  console.log('\n② POST /rt/instances（provision）');
  console.log(JSON.stringify(prov.body, null, 2));
  const rid = prov.body.runtimeInstanceId;

  const init = await call(base, 'POST', '/rt/instances/' + rid + '/invoke', {
    rpc: {
      jsonrpc: '2.0', id: 1, method: 'initialize',
      params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'demo', version: '1.0.0' } }
    },
    timeoutMs: 10000
  });
  console.log('\n③ invoke initialize（真实子进程返回）');
  console.log(JSON.stringify(init.body, null, 2));

  const list = await call(base, 'POST', '/rt/instances/' + rid + '/invoke', {
    rpc: { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    timeoutMs: 10000
  });
  console.log('\n④ invoke tools/list（真实子进程返回）');
  console.log(JSON.stringify(list.body, null, 2));

  const tc = await call(base, 'POST', '/rt/instances/' + rid + '/invoke', {
    rpc: {
      jsonrpc: '2.0', id: 3, method: 'tools/call',
      params: { name: 'echo', arguments: { text: '你好，cli2mcp' } }
    },
    timeoutMs: 10000
  });
  console.log('\n⑤ invoke tools/call（真实子进程返回，含子进程 pid）');
  console.log(JSON.stringify(tc.body, null, 2));
  if (tc.body && tc.body.rpc && tc.body.rpc.result) {
    const inner = JSON.parse(tc.body.rpc.result.content[0].text);
    console.log('   ↳ 回显内容：' + inner.echo + '（子进程 pid=' + inner.pid + '，本进程 pid=' + process.pid + '）');
  }

  const st = await call(base, 'GET', '/rt/instances/' + rid + '/status');
  console.log('\n⑥ GET /rt/instances/:id/status');
  console.log(JSON.stringify(st.body, null, 2));

  const rel = await call(base, 'DELETE', '/rt/instances/' + rid + '?graceSec=5', null, 'rel-demo-0');
  console.log('\n⑦ DELETE /rt/instances/:id（release，优雅停机）');
  console.log(JSON.stringify(rel.body, null, 2));

  console.log('\n════════ 演示结束 ════════\n');
  server.close();
  if (server.closeAllConnections) server.closeAllConnections();
  mockAdapter.reset();
  fs.rmSync(TMP_DIR, { recursive: true, force: true });
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
