// 端到端链路测试：控制面 → 运行面 → 用户进程的完整链路。
// 沿用仓库自研 runner 形态：node test/cli-e2e.js 直接运行。
//
// 覆盖（架构验收标准 1）：
//   提交一个包 → 构建 → provision → 起实例 → initialize / tools/list / tools/call 全通过，
//   且 tools/call **真的调到用户进程**（用 pid 证明是子进程返回的，不是 mock 假数据）。
//
// 零依赖，仅用 Node 内置模块。

'use strict';

const os = require('os');
const path = require('path');
const fs = require('fs');
const http = require('node:http');

const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'a2m-cli-e2e-'));
process.env.A2M_DATA_DIR = path.join(TMP_DIR, 'data');
process.env.A2M_CLI_DIR = path.join(TMP_DIR, 'data', 'cli');
process.env.A2M_RUNTIME_PROVIDER = 'mock';

// 控制面与运行面共用的密钥（生产由部署注入）。
const SHARED_SECRET = 'e2e-shared-secret-for-verification';
const COMMAND_SECRET = 'e2e-command-secret-for-verification';
process.env.A2M_RUNTIME_SHARED_SECRET = SHARED_SECRET;
process.env.A2M_CLI_COMMAND_SECRET = COMMAND_SECRET;
process.env.A2M_CLI_MASTER_KEY = Buffer.alloc(32, 0x33).toString('base64');

const ROOT = path.join(__dirname, '..');
const registry = require(path.join(ROOT, 'lib', 'cli', 'registry.js'));
const runtimeClient = require(path.join(ROOT, 'lib', 'cli', 'runtime-client.js'));
const runtimeServer = require(path.join(ROOT, 'runtime-plane', 'server.js'));
const mockAdapter = require(path.join(ROOT, 'runtime-plane', 'adapters', 'mock.js'));

let pass = 0, fail = 0;
function ok(name, cond, detail) {
  if (cond) { pass++; console.log('PASS ' + name); }
  else { fail++; console.log('FAIL ' + name + (detail !== undefined ? ' | ' + detail : '')); }
}

// ---------------------------------------------------------------------------
// 测试用 MCP server（真实子进程）—— 放在临时目录，不污染仓库。
// ---------------------------------------------------------------------------
const FIXTURE = path.join(TMP_DIR, 'echo-mcp.js');
fs.writeFileSync(FIXTURE, [
  "'use strict';",
  "const readline = require('node:readline');",
  "const rl = readline.createInterface({ input: process.stdin });",
  "rl.on('line', (line) => {",
  "  let msg; try { msg = JSON.parse(line); } catch (e) { return; }",
  "  if (msg.method === 'initialize') {",
  "    process.stdout.write(JSON.stringify({ jsonrpc:'2.0', id: msg.id, result:{ protocolVersion:'2025-06-18', capabilities:{ tools:{} }, serverInfo:{ name:'echo-mcp', version:'1.0.0' } } }) + '\\n');",
  "  } else if (msg.method === 'tools/list') {",
  "    process.stdout.write(JSON.stringify({ jsonrpc:'2.0', id: msg.id, result:{ tools:[{ name:'echo', description:'回显参数', inputSchema:{ type:'object', properties:{ text:{ type:'string' } } } }] } }) + '\\n');",
  "  } else if (msg.method === 'tools/call') {",
  "    const args = (msg.params && msg.params.arguments) || {};",
  "    process.stdout.write(JSON.stringify({ jsonrpc:'2.0', id: msg.id, result:{ content:[{ type:'text', text: JSON.stringify({ echo: args.text, pid: process.pid, marker: 'REAL_USER_PROCESS' }) }], isError:false } }) + '\\n');",
  "  }",
  "});"
].join('\n'), 'utf8');

const OWNER = 'a'.repeat(64);
const IMAGE_REF = 'registry.internal/cli2mcp/npm-node18@sha256:' + 'a'.repeat(64);

async function main() {
  // ------------------------------------------------------------------
  // 1) 启动运行面（真实 HTTP 服务）
  // ------------------------------------------------------------------
  const rtServer = runtimeServer.createServer();
  await new Promise(r => rtServer.listen(0, '127.0.0.1', r));
  const rtPort = rtServer.address().port;
  const rtBase = 'http://127.0.0.1:' + rtPort;
  ok('运行面已启动（mock provider）', rtPort > 0, String(rtPort));

  const client = new runtimeClient.RuntimeClient({
    baseUrl: rtBase,
    sharedSecret: SHARED_SECRET,
    timeoutMs: 10000,
    retries: 0
  });

  // ------------------------------------------------------------------
  // 2) 运行面健康检查
  // ------------------------------------------------------------------
  {
    const h = await client.health();
    ok('GET /rt/health 返回 ok', h.ok === true && h.body.provider === 'mock', JSON.stringify(h.body || h.error));
  }

  // ------------------------------------------------------------------
  // 3) 签名校验（双保险）
  // ------------------------------------------------------------------
  {
    // 无签名头 → 401
    const raw = await rawRequest(rtBase, 'GET', '/rt/instances/i_x/status', null, {});
    ok('缺签名头的请求被拒（401）', raw.status === 401, JSON.stringify(raw.body));
    // 错误签名 → 401
    const bad = await rawRequest(rtBase, 'GET', '/rt/instances/i_x/status', null, {
      'X-A2M-Timestamp': new Date().toISOString(),
      'X-A2M-Nonce': 'deadbeefdeadbeef',
      'X-A2M-Signature': 'f'.repeat(64)
    });
    ok('错误签名的请求被拒（401）', bad.status === 401, JSON.stringify(bad.body));
    // 时间戳偏差过大 → 401
    const skew = await rawRequest(rtBase, 'GET', '/rt/instances/i_x/status', null, {
      'X-A2M-Timestamp': new Date(Date.now() - 3600 * 1000).toISOString(),
      'X-A2M-Nonce': 'a'.repeat(32),
      'X-A2M-Signature': 'f'.repeat(64)
    });
    ok('时间戳偏差 > 300s 被拒（401）', skew.status === 401, JSON.stringify(skew.body));
  }

  // ------------------------------------------------------------------
  // 4) 控制面侧：提交服务 → 创建版本 → 构建 → 设为活动版本
  // ------------------------------------------------------------------
  let server;
  let version;
  {
    const created = registry.createServer(OWNER, {
      name: '端到端演示服务',
      form: 'npm',
      runtime: 'node18',
      command: { argv: ['node', FIXTURE] },
      image: { ref: IMAGE_REF },
      egressAllowlist: ['api.example.com']
    }, { accepted: true, termsVersion: 'cli-terms-2026-12-01' });
    ok('创建 CLI 服务成功', !!created.record);
    server = created.record;

    const vres = registry.createVersion(OWNER, server.id, {
      argv: ['node', FIXTURE],
      imageRef: IMAGE_REF,
      buildId: 'bld-e2e-1',
      secretBindings: [],
      egressAllowlist: ['api.example.com']
    });
    ok('创建版本成功', !!vres.record);
    version = vres.record;

    // 构建（运行面）：mock 直接置 READY。
    const build = await client.createBuild({
      buildId: 'bld-e2e-1',
      versionId: version.id,
      form: 'npm',
      runtime: 'node18',
      argv: version.argv,
      imageRef: version.imageRef
    }, 'bld-' + version.id + '-0');
    ok('构建成功（mock 直接 READY）', build.ok === true && build.body.state === 'READY',
      JSON.stringify(build.body || build.error));

    registry.transitionVersion(OWNER, version.id, 'BUILDING');
    registry.transitionVersion(OWNER, version.id, 'READY');
    const set = registry.setActiveVersion(OWNER, server.id, version.id);
    ok('设为活动版本成功', !set.error && set.record.activeVersionId === version.id);
  }

  // ------------------------------------------------------------------
  // 5) provision：argv 验签通过才执行
  // ------------------------------------------------------------------
  let instance;
  let idemKey = null;
  let instId = null;
  let instIdB = null;
  {
    const inst = registry.createInstance(OWNER, server.id, version.id, {});
    ok('创建实例记录成功', !!inst.record);
    ok('实例幂等键符合契约格式', inst.record.idempotencyKey === `prov-${server.id}-${version.id}-0`,
      inst.record.idempotencyKey);
    // 下发给运行面的幂等键必须与控制面记录的一致（同 key → 运行面去重）。
    idemKey = inst.record.idempotencyKey;

    const provision = await client.provision({
      instanceId: inst.record.id,
      serverId: server.id,
      versionId: version.id,
      runtime: 'node18',
      imageRef: version.imageRef,
      command: { argv: version.argv, sig: version.argvSig },
      env: {},
      secrets: [],
      limits: { callTimeoutMs: 10000, startTimeoutMs: 10000, idleRecycleSec: 300, maxConcurrency: 2 },
      egressAllowlist: ['api.example.com'],
      network: { defaultPolicy: 'deny', dnsPolicy: 'revalidate-per-request' },
      metadata: { ownerHash: OWNER }
    }, idemKey);
    ok('provision 成功（201）', provision.ok === true && !!provision.body.runtimeInstanceId,
      JSON.stringify(provision.body || provision.error));
    instance = provision.body ? provision.body.runtimeInstanceId : null;
    instId = inst.record.id;
    registry.touchInstance(OWNER, instId, { runtimeInstanceId: instance });
    ok('实例已绑定 runtimeInstanceId', registry.getInstance(OWNER, inst.record.id).runtimeInstanceId === instance);
  }

  // ------------------------------------------------------------------
  // 6) argv 验签失败 → 403，绝不执行
  // ------------------------------------------------------------------
  {
    const bad = await client.provision({
      instanceId: 'i_bad',
      versionId: version.id,
      runtime: 'node18',
      imageRef: version.imageRef,
      command: { argv: ['node', '/etc/passwd'], sig: 'hmac-sha256:' + '0'.repeat(64) },
      limits: {},
      egressAllowlist: []
    }, 'prov-bad-0');
    ok('argv 验签失败 → 403 FORBIDDEN', bad.ok === false && bad.error.code === 'FORBIDDEN',
      JSON.stringify(bad.error));
    ok('验签失败的请求未创建实例', mockAdapter._instances.size === 1, String(mockAdapter._instances.size));
  }

  // ------------------------------------------------------------------
  // 7) 真正的 JSON-RPC 往返：initialize / tools/list / tools/call
  // ------------------------------------------------------------------
  {
    const init = await client.invoke(instance, {
      jsonrpc: '2.0', id: 1, method: 'initialize',
      params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'e2e', version: '1.0' } }
    }, 10000);
    ok('initialize 成功', init.ok === true && init.body.rpc.result.serverInfo.name === 'echo-mcp',
      JSON.stringify(init.body || init.error));
    ok('initialize 返回协议版本', init.ok === true && init.body.rpc.result.protocolVersion === '2025-06-18');

    const list = await client.invoke(instance, { jsonrpc: '2.0', id: 2, method: 'tools/list' }, 10000);
    ok('tools/list 成功', list.ok === true && list.body.rpc.result.tools.length === 1,
      JSON.stringify(list.body || list.error));
    ok('tools/list 工具名为 echo', list.ok === true && list.body.rpc.result.tools[0].name === 'echo');

    const call = await client.invoke(instance, {
      jsonrpc: '2.0', id: 3, method: 'tools/call',
      params: { name: 'echo', arguments: { text: 'hello-cli2mcp' } }
    }, 10000);
    ok('tools/call 成功', call.ok === true && !!call.body.rpc.result,
      JSON.stringify(call.body || call.error));
    const text = call.ok ? call.body.rpc.result.content[0].text : '{}';
    const payload = JSON.parse(text);
    ok('tools/call 真的调到用户进程（marker 来自子进程）', payload.marker === 'REAL_USER_PROCESS', text);
    ok('tools/call 返回了真实回显', payload.echo === 'hello-cli2mcp', text);
    ok('tools/call 返回的是子进程 pid', Number.isInteger(payload.pid) && payload.pid !== process.pid,
      'pid=' + payload.pid + ' 本进程=' + process.pid);
    ok('invoke 响应带 elapsedMs', call.ok === true && typeof call.body.elapsedMs === 'number');
  }

  // ------------------------------------------------------------------
  // 8) 幂等：同 Idempotency-Key 重复 provision → 同 body，不新建
  // ------------------------------------------------------------------
  {
    const before = mockAdapter._instances.size;
    const again = await client.provision({
      instanceId: 'i_again',
      versionId: version.id,
      runtime: 'node18',
      imageRef: version.imageRef,
      command: { argv: version.argv, sig: version.argvSig },
      limits: {},
      egressAllowlist: version.egressAllowlist
    }, idemKey);
    ok('同幂等键重复 provision 返回相同 runtimeInstanceId',
      again.ok === true && again.body.runtimeInstanceId === instance,
      JSON.stringify(again.body || again.error));
    ok('同幂等键重复 provision 未新建实例', mockAdapter._instances.size === before);
  }

  // ------------------------------------------------------------------
  // 9) status / logs / release
  // ------------------------------------------------------------------
  {
    const st = await client.status({ instanceId: instId, runtimeInstanceId: instance });
    ok('status 返回 ok', st.ok === true && st.body.state === 'RUNNING', JSON.stringify(st.body || st.error));
    ok('status 返回用量（三元）', st.ok === true
      && typeof st.body.usage.calls === 'number'
      && typeof st.body.usage.containerSeconds === 'number'
      && typeof st.body.usage.egressBytes === 'number');
    ok('mock 口径的用量标注为估算', st.ok === true && st.body.usage.estimated === true,
      JSON.stringify(st.body && st.body.usage));

    const rel = await client.release({ serverId: server.id, instanceId: instId, runtimeInstanceId: instance }, 5);
    ok('release 成功', rel.ok === true && rel.body.state === 'STOPPED', JSON.stringify(rel.body || rel.error));
    ok('release 返回停止时刻的精确用量', rel.ok === true && !!rel.body.usage
      && typeof rel.body.usage.containerSeconds === 'number');
    ok('release 后实例已回收', mockAdapter._instances.size === 0);

    const after = await client.status({ runtimeInstanceId: instance });
    ok('已回收实例的 status → 404 NOT_FOUND', after.ok === false && after.error.code === 'NOT_FOUND',
      JSON.stringify(after.error));
  }

  // ------------------------------------------------------------------
  // 10) batch 拒绝（MCP 2025-06-18 已移除 batch）
  // ------------------------------------------------------------------
  {
    const inst = registry.createInstance(OWNER, server.id, version.id, {});
    instIdB = inst.record.id;
    const idemKeyB = inst.record.idempotencyKey;
    const p = await client.provision({
      instanceId: inst.record.id,
      versionId: version.id,
      runtime: 'node18',
      imageRef: version.imageRef,
      command: { argv: version.argv, sig: version.argvSig },
      limits: {},
      egressAllowlist: version.egressAllowlist
    }, idemKeyB);
    const rid = p.body.runtimeInstanceId;
    const batch = await client.invoke(rid, [{ jsonrpc: '2.0', id: 1, method: 'ping' }], 5000);
    ok('batch 数组被拒（INVALID_REQUEST）', batch.ok === false && batch.error.code === 'INVALID_REQUEST',
      JSON.stringify(batch.error));
    await client.release({ serverId: server.id, instanceId: instIdB, runtimeInstanceId: rid }, 2);
  }

  await new Promise(r => { rtServer.close(r); if (rtServer.closeAllConnections) rtServer.closeAllConnections(); });
  mockAdapter.reset();

  console.log('\n=== ' + pass + '/' + (pass + fail) + ' PASS ===');
  process.exit(fail ? 1 : 0);
}

// 发一个不带 / 带自定义头的原始 HTTP 请求（用于测试签名校验）。
function rawRequest(base, method, reqPath, body, headers) {
  return new Promise((resolve) => {
    const u = new URL(base + reqPath);
    const payload = body ? JSON.stringify(body) : '';
    const opts = {
      method,
      hostname: u.hostname,
      port: u.port,
      path: u.pathname + u.search,
      headers: Object.assign({ 'Content-Type': 'application/json' }, headers || {})
    };
    if (payload) opts.headers['Content-Length'] = Buffer.byteLength(payload);
    const req = http.request(opts, (res) => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let parsed = null;
        try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
        resolve({ status: res.statusCode, body: parsed });
      });
    });
    req.on('error', () => resolve({ status: 0, body: null }));
    if (payload) req.write(payload);
    req.end();
  });
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
