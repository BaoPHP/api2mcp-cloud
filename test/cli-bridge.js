// MCP 桥接测试：会话管理、Accept 协商、Origin 校验、202/400/404/405 语义、
// 拒绝 batch、配额超限的 QUOTA_EXCEEDED 包装。
// 沿用仓库自研 runner 形态：node test/cli-bridge.js 直接运行。
//
// 零依赖，仅用 Node 内置模块。

'use strict';

const os = require('os');
const path = require('path');
const fs = require('fs');

const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'a2m-cli-bridge-'));
process.env.A2M_DATA_DIR = path.join(TMP_DIR, 'data');
process.env.A2M_CLI_DIR = path.join(TMP_DIR, 'data', 'cli');
process.env.A2M_CLI_MASTER_KEY = Buffer.alloc(32, 0x44).toString('base64');
process.env.A2M_CLI_COMMAND_SECRET = 'bridge-test-command-secret-0123456789abcdef';

const bridgeMod = require(path.join(__dirname, '..', 'lib', 'cli', 'bridge.js'));
const registry = require(path.join(__dirname, '..', 'lib', 'cli', 'registry.js'));
const cliStore = require(path.join(__dirname, '..', 'lib', 'cli', 'store.js'));
const quota = require(path.join(__dirname, '..', 'lib', 'cli', 'quota.js'));

let pass = 0, fail = 0;
function ok(name, cond, detail) {
  if (cond) { pass++; console.log('PASS ' + name); }
  else { fail++; console.log('FAIL ' + name + (detail !== undefined ? ' | ' + detail : '')); }
}

const OWNER = 'a'.repeat(64);
const IMAGE_REF = 'registry.internal/cli2mcp/npm-node18@sha256:' + 'b'.repeat(64);

// 假的运行面客户端：记录调用，返回可编程的响应。
function fakeRuntime(behaviour) {
  const calls = [];
  return {
    calls,
    async invoke(instanceId, rpc, timeoutMs) {
      calls.push({ instanceId, rpc, timeoutMs });
      if (behaviour && behaviour.invoke) return behaviour.invoke(instanceId, rpc, timeoutMs);
      return {
        ok: true,
        body: {
          rpc: { jsonrpc: '2.0', id: rpc.id, result: { ok: true, method: rpc.method } },
          elapsedMs: 5
        }
      };
    },
    async provision(spec, idempotencyKey) {
      calls.push({ provision: true, spec, idempotencyKey });
      return { ok: true, body: { runtimeInstanceId: 'rt_fake0001' } };
    }
  };
}

async function main() {
  // ------------------------------------------------------------------
  // 1) Accept 头协商（宽容策略，D11）
  // ------------------------------------------------------------------
  {
    ok('两个都带 → json', bridgeMod.negotiate('application/json, text/event-stream') === 'json');
    ok('只带 application/json → json（宽容）', bridgeMod.negotiate('application/json') === 'json');
    ok('只带 text/event-stream → sse', bridgeMod.negotiate('text/event-stream') === 'sse');
    ok('都不带 → json（宽容）', bridgeMod.negotiate('') === 'json');
    ok('都不带（undefined）→ json', bridgeMod.negotiate(undefined) === 'json');
  }

  // ------------------------------------------------------------------
  // 2) Origin 校验（规范 MUST → 403）
  // ------------------------------------------------------------------
  {
    ok('空 Origin 放行（非浏览器请求）', bridgeMod.validateOrigin('', ['https://a.com']).ok === true);
    ok('命中允许列表 → 放行', bridgeMod.validateOrigin('https://a.com', ['https://a.com']).ok === true);
    ok('不命中 → 拒绝', bridgeMod.validateOrigin('https://evil.com', ['https://a.com']).ok === false);
    ok('允许列表含 * → 放行', bridgeMod.validateOrigin('https://evil.com', ['*']).ok === true);
  }

  // ------------------------------------------------------------------
  // 3) sessionId 格式（可见 ASCII 0x21–0x7E）
  // ------------------------------------------------------------------
  {
    const sid = bridgeMod.newSessionId();
    ok('sessionId 前缀为 McSt', sid.startsWith('McSt'), sid);
    ok('sessionId 只含可见 ASCII', /^[\x21-\x7E]+$/.test(sid), sid);
    ok('两次分配不同', bridgeMod.newSessionId() !== bridgeMod.newSessionId());
  }

  // ------------------------------------------------------------------
  // 4) 准备一个可用服务
  // ------------------------------------------------------------------
  let server;
  let version;
  {
    const created = registry.createServer(OWNER, {
      name: '桥接测试服务',
      form: 'npm',
      runtime: 'node18',
      command: { argv: ['npx', '-y', 'pkg@1.0.0', '--stdio'] },
      image: { ref: IMAGE_REF }
    }, { accepted: true });
    server = created.record;
    const v = registry.createVersion(OWNER, server.id, {
      argv: ['npx', '-y', 'pkg@1.0.0', '--stdio'],
      imageRef: IMAGE_REF
    });
    version = v.record;
    registry.transitionVersion(OWNER, version.id, 'BUILDING');
    registry.transitionVersion(OWNER, version.id, 'READY');
    registry.setActiveVersion(OWNER, server.id, version.id);
    ok('测试服务与版本就绪', !!server && !!version);
  }

  // ------------------------------------------------------------------
  // 5) Origin 拒绝 → 403
  // ------------------------------------------------------------------
  {
    const rt = fakeRuntime();
    const bridge = new bridgeMod.Bridge({ runtimeClient: rt, allowedOrigins: ['https://good.example'] });
    const res = await bridge.handlePost(null, null, server.slug, {
      ownerHash: OWNER,
      body: { jsonrpc: '2.0', id: 1, method: 'initialize' },
      origin: 'https://evil.example'
    });
    ok('Origin 不在允许列表 → 403', res.status === 403, JSON.stringify(res.body));
    ok('Origin 被拒时未调用运行面', rt.calls.length === 0);
  }

  // ------------------------------------------------------------------
  // 6) 协议版本校验 → 400
  // ------------------------------------------------------------------
  {
    const bridge = new bridgeMod.Bridge({ runtimeClient: fakeRuntime(), allowedOrigins: ['*'] });
    const res = await bridge.handlePost(null, null, server.slug, {
      ownerHash: OWNER,
      body: { jsonrpc: '2.0', id: 1, method: 'initialize' },
      protocolVersion: '1999-01-01'
    });
    ok('不支持的协议版本 → 400', res.status === 400, JSON.stringify(res.body));
    const okRes = await bridge.handlePost(null, null, server.slug, {
      ownerHash: OWNER,
      body: { jsonrpc: '2.0', id: 1, method: 'initialize' },
      protocolVersion: '2025-03-26'
    });
    ok('2025-03-26 降级兼容 → 不报协议错', okRes.status !== 400 || !/协议版本/.test(JSON.stringify(okRes.body)));
  }

  // ------------------------------------------------------------------
  // 7) batch → 400 + -32600
  // ------------------------------------------------------------------
  {
    const bridge = new bridgeMod.Bridge({ runtimeClient: fakeRuntime(), allowedOrigins: ['*'] });
    const res = await bridge.handlePost(null, null, server.slug, {
      ownerHash: OWNER,
      body: [{ jsonrpc: '2.0', id: 1, method: 'ping' }]
    });
    ok('batch 数组 → 400', res.status === 400, JSON.stringify(res.body));
    ok('batch 错误码为 -32600', res.body.error.code === -32600, JSON.stringify(res.body));
  }

  // ------------------------------------------------------------------
  // 8) initialize → 分配 sessionId + 响应头
  // ------------------------------------------------------------------
  {
    const rt = fakeRuntime();
    const bridge = new bridgeMod.Bridge({ runtimeClient: rt, allowedOrigins: ['*'] });
    const res = await bridge.handlePost(null, null, server.slug, {
      ownerHash: OWNER,
      body: { jsonrpc: '2.0', id: 1, method: 'initialize', params: { clientInfo: { name: 't', version: '1' } } },
      accept: 'application/json, text/event-stream'
    });
    ok('initialize → 200', res.status === 200, JSON.stringify(res.body));
    ok('initialize 分配 Mcp-Session-Id 响应头', !!res.headers && !!res.headers['Mcp-Session-Id']);
    ok('initialize 响应含 MCP-Protocol-Version', !!res.headers && !!res.headers['MCP-Protocol-Version']);
    ok('initialize 已转发到运行面', rt.calls.some(c => c.rpc && c.rpc.method === 'initialize'));
    ok('会话已落盘', cliStore.readSessions().length >= 1, 'count=' + cliStore.readSessions().length);
  }

  // ------------------------------------------------------------------
  // 9) 非 initialize 缺 sessionId → 400
  // ------------------------------------------------------------------
  {
    const bridge = new bridgeMod.Bridge({ runtimeClient: fakeRuntime(), allowedOrigins: ['*'] });
    const res = await bridge.handlePost(null, null, server.slug, {
      ownerHash: OWNER,
      body: { jsonrpc: '2.0', id: 2, method: 'tools/list' }
    });
    ok('缺 Mcp-Session-Id → 400', res.status === 400, JSON.stringify(res.body));
  }

  // ------------------------------------------------------------------
  // 10) 会话失效 → 404
  // ------------------------------------------------------------------
  {
    const bridge = new bridgeMod.Bridge({ runtimeClient: fakeRuntime(), allowedOrigins: ['*'] });
    const res = await bridge.handlePost(null, null, server.slug, {
      ownerHash: OWNER,
      body: { jsonrpc: '2.0', id: 2, method: 'tools/list' },
      sessionId: 'McStNotExistSession'
    });
    ok('不存在的会话 → 404', res.status === 404, JSON.stringify(res.body));
    // P1-7（架构 §4.4.1 D9 权威格式）：404 + -32001 + error.data 四字段
    ok('D9 错误码为 -32001', res.body.error && res.body.error.code === -32001, JSON.stringify(res.body.error));
    ok('D9 error.data.reason = SESSION_STALE',
      res.body.error.data && res.body.error.data.reason === 'SESSION_STALE');
    ok('D9 error.data.reinitializeRequired = true',
      res.body.error.data && res.body.error.data.reinitializeRequired === true);
    ok('D9 error.data.action 有指引',
      res.body.error.data && typeof res.body.error.data.action === 'string' && !!res.body.error.data.action);
    ok('D9 reasonDetail = session_expired（未知 id）',
      res.body.error.data && res.body.error.data.reasonDetail === 'session_expired',
      JSON.stringify(res.body.error.data));
  }

  // ------------------------------------------------------------------
  // 10b) D9 reasonDetail 六值可区分（实例重启 / 回收 / 停止 / 版本切换）
  // ------------------------------------------------------------------
  {
    const bridge = new bridgeMod.Bridge({ runtimeClient: fakeRuntime(), allowedOrigins: ['*'] });
    const init = await bridge.handlePost(null, null, server.slug, {
      ownerHash: OWNER,
      body: { jsonrpc: '2.0', id: 1, method: 'initialize' }
    });
    const sid = init.headers['Mcp-Session-Id'];
    const sessRec = cliStore.readSessions().find(s => s && s.sessionId === sid);
    const instRec = registry.getInstance(OWNER, sessRec.instanceId);

    // ① 实例重启（runtimeInstanceId 变化）→ instance_restarted
    registry.touchInstance(OWNER, instRec.id, { runtimeInstanceId: 'rt_' + '9'.repeat(16) });
    let res = await bridge.handlePost(null, null, server.slug, {
      ownerHash: OWNER,
      body: { jsonrpc: '2.0', id: 2, method: 'tools/list' },
      sessionId: sid
    });
    ok('D9 实例重启 → 404 + instance_restarted',
      res.status === 404 && res.body.error.data.reasonDetail === 'instance_restarted',
      JSON.stringify(res.body.error && res.body.error.data));
    // 恢复句柄，继续用同一会话测其它原因
    registry.touchInstance(OWNER, instRec.id, { runtimeInstanceId: sessRec.runtimeInstanceId });

    // ② 显式停止（release 后实例进入 STOPPED 终态）→ instance_stopped
    registry.transitionInstance(OWNER, instRec.id, 'STOPPING');
    registry.transitionInstance(OWNER, instRec.id, 'STOPPED');
    res = await bridge.handlePost(null, null, server.slug, {
      ownerHash: OWNER,
      body: { jsonrpc: '2.0', id: 3, method: 'tools/list' },
      sessionId: sid
    });
    ok('D9 实例停止 → instance_stopped',
      res.status === 404 && res.body.error.data.reasonDetail === 'instance_stopped',
      JSON.stringify(res.body.error && res.body.error.data));

    // ③ 回收（句柄缺失但未走 STOPPED 终态，PROVISIONING 中的新实例）→ instance_recycled
    {
      const fresh = registry.createInstance(OWNER, server.id, version.id, {});
      const sess2 = {
        sessionId: 'McStRecycleTest', serverId: server.id, versionId: version.id,
        instanceId: fresh.record.id, runtimeInstanceId: null, ownerHash: OWNER,
        expiresAt: new Date(Date.now() + 3600000).toISOString(), state: 'ACTIVE'
      };
      cliStore.mutateSessions(l => { l.push(sess2); return l; });
      res = await bridge.handlePost(null, null, server.slug, {
        ownerHash: OWNER,
        body: { jsonrpc: '2.0', id: 6, method: 'tools/list' },
        sessionId: sess2.sessionId
      });
      ok('D9 实例回收（句柄缺失）→ instance_recycled',
        res.status === 404 && res.body.error.data.reasonDetail === 'instance_recycled',
        JSON.stringify(res.body.error && res.body.error.data));
    }

    // ④ 崩溃（RUNNING → FAILED）→ instance_crashed
    {
      const ci = registry.createInstance(OWNER, server.id, version.id, {});
      registry.touchInstance(OWNER, ci.record.id, { runtimeInstanceId: 'rt_' + 'c'.repeat(16) });
      registry.transitionInstance(OWNER, ci.record.id, 'RUNNING', { runtimeInstanceId: 'rt_' + 'c'.repeat(16) });
      registry.transitionInstance(OWNER, ci.record.id, 'FAILED', { failClass: 'CRASH' });
      const sess3 = {
        sessionId: 'McStCrashTest', serverId: server.id, versionId: version.id,
        instanceId: ci.record.id, runtimeInstanceId: 'rt_' + 'c'.repeat(16), ownerHash: OWNER,
        expiresAt: new Date(Date.now() + 3600000).toISOString(), state: 'ACTIVE'
      };
      cliStore.mutateSessions(l => { l.push(sess3); return l; });
      res = await bridge.handlePost(null, null, server.slug, {
        ownerHash: OWNER,
        body: { jsonrpc: '2.0', id: 7, method: 'tools/list' },
        sessionId: sess3.sessionId
      });
      ok('D9 实例崩溃 → instance_crashed',
        res.status === 404 && res.body.error.data.reasonDetail === 'instance_crashed',
        JSON.stringify(res.body.error && res.body.error.data));
    }

    // ⑤ 版本切换（新建 READY 版本并设为活动）→ version_switched
    {
      const v2 = registry.createVersion(OWNER, server.id, {
        argv: ['npx', '-y', 'pkg@2.0.0', '--stdio'], imageRef: IMAGE_REF
      });
      registry.transitionVersion(OWNER, v2.record.id, 'BUILDING');
      registry.transitionVersion(OWNER, v2.record.id, 'READY');
      const setv = registry.setActiveVersion(OWNER, server.id, v2.record.id);
      res = await bridge.handlePost(null, null, server.slug, {
        ownerHash: OWNER,
        body: { jsonrpc: '2.0', id: 8, method: 'tools/list' },
        sessionId: sid
      });
      ok('D9 版本切换 → version_switched',
        res.status === 404 && res.body.error.data.reasonDetail === 'version_switched',
        JSON.stringify(res.body.error && res.body.error.data));
      registry.setActiveVersion(OWNER, server.id, version.id);
    }

    // ④ reasonDetail 六值枚举完整性（导出常量与架构 §4.4.1 5c 一致）
    const six = ['instance_recycled', 'instance_restarted', 'instance_crashed',
      'instance_stopped', 'session_expired', 'version_switched'];
    ok('D9 reasonDetail 六值枚举完整导出',
      Array.isArray(bridgeMod.SESSION_STALE_REASONS)
      && six.every(r => bridgeMod.SESSION_STALE_REASONS.includes(r)));
    // ⑤ 会话失效不计费（架构 §4.4.1 5d）：404 不得增加 calls
    const usageBefore = (function () {
      const u = require(path.join(__dirname, '..', 'lib', 'cli', 'usage.js'));
      return u.ownerMonthUsage(OWNER, u.currentMonth()).calls;
    })();
    await bridge.handlePost(null, null, server.slug, {
      ownerHash: OWNER,
      body: { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'x' } },
      sessionId: 'McStNotExistSession'
    });
    const usageAfter = (function () {
      const u = require(path.join(__dirname, '..', 'lib', 'cli', 'usage.js'));
      return u.ownerMonthUsage(OWNER, u.currentMonth()).calls;
    })();
    ok('D9 会话失效不计费（calls 不变）', usageAfter === usageBefore,
      'before=' + usageBefore + ' after=' + usageAfter);
  }

  // ------------------------------------------------------------------
  // 11) 正常转发：tools/list
  // ------------------------------------------------------------------
  {
    const rt = fakeRuntime();
    const bridge = new bridgeMod.Bridge({ runtimeClient: rt, allowedOrigins: ['*'] });
    const init = await bridge.handlePost(null, null, server.slug, {
      ownerHash: OWNER,
      body: { jsonrpc: '2.0', id: 1, method: 'initialize' }
    });
    const sid = init.headers['Mcp-Session-Id'];
    const res = await bridge.handlePost(null, null, server.slug, {
      ownerHash: OWNER,
      body: { jsonrpc: '2.0', id: 2, method: 'tools/list' },
      sessionId: sid
    });
    ok('tools/list → 200', res.status === 200, JSON.stringify(res.body));
    ok('tools/list 响应透传 JSON-RPC 结构', res.body.jsonrpc === '2.0' && res.body.id === 2);
    ok('tools/list 已转发到运行面', rt.calls.some(c => c.rpc && c.rpc.method === 'tools/list'));
  }

  // ------------------------------------------------------------------
  // 12) 通知（无 id）→ 202 无 body
  // ------------------------------------------------------------------
  {
    const bridge = new bridgeMod.Bridge({ runtimeClient: fakeRuntime(), allowedOrigins: ['*'] });
    const init = await bridge.handlePost(null, null, server.slug, {
      ownerHash: OWNER,
      body: { jsonrpc: '2.0', id: 1, method: 'initialize' }
    });
    const sid = init.headers['Mcp-Session-Id'];
    const res = await bridge.handlePost(null, null, server.slug, {
      ownerHash: OWNER,
      body: { jsonrpc: '2.0', method: 'notifications/initialized' },
      sessionId: sid
    });
    ok('通知 → 202', res.status === 202, JSON.stringify(res));
    ok('通知响应无 body', res.body === null);
  }

  // ------------------------------------------------------------------
  // 13) GET → 405（规范允许）
  // ------------------------------------------------------------------
  {
    const bridge = new bridgeMod.Bridge({ runtimeClient: fakeRuntime(), allowedOrigins: ['*'] });
    const res = bridge.handleGet(null, null, server.slug, { ownerHash: OWNER });
    ok('GET → 405（无服务端推送）', res.status === 405, JSON.stringify(res.body));
    const strict = new bridgeMod.Bridge({ runtimeClient: fakeRuntime(), allowedOrigins: ['https://good.example'] });
    const bad = strict.handleGet(null, null, server.slug, { ownerHash: OWNER, origin: 'https://evil.example' });
    ok('GET 的 Origin 校验同样生效 → 403', bad.status === 403);
  }

  // ------------------------------------------------------------------
  // 14) DELETE 终止会话
  // ------------------------------------------------------------------
  {
    const bridge = new bridgeMod.Bridge({ runtimeClient: fakeRuntime(), allowedOrigins: ['*'] });
    const init = await bridge.handlePost(null, null, server.slug, {
      ownerHash: OWNER,
      body: { jsonrpc: '2.0', id: 1, method: 'initialize' }
    });
    const sid = init.headers['Mcp-Session-Id'];
    const del = bridge.handleDelete(null, null, server.slug, { ownerHash: OWNER, sessionId: sid });
    ok('DELETE 终止会话 → 200', del.status === 200, JSON.stringify(del.body));
    const after = await bridge.handlePost(null, null, server.slug, {
      ownerHash: OWNER,
      body: { jsonrpc: '2.0', id: 2, method: 'tools/list' },
      sessionId: sid
    });
    ok('终止后再用该会话 → 404', after.status === 404, JSON.stringify(after.body));
  }

  // ------------------------------------------------------------------
  // 15) 配额超限 → 200 + isError + QUOTA_EXCEEDED（与 spec 模式对齐）
  // ------------------------------------------------------------------
  {
    // 把 calls 用量灌到超限。
    for (let i = 0; i < 120; i++) quota.record(OWNER, server.id, 'tool', false, 5);
    const bridge = new bridgeMod.Bridge({ runtimeClient: fakeRuntime(), allowedOrigins: ['*'] });
    const init = await bridge.handlePost(null, null, server.slug, {
      ownerHash: OWNER,
      body: { jsonrpc: '2.0', id: 1, method: 'initialize' }
    });
    const sid = init.headers['Mcp-Session-Id'];
    const res = await bridge.handlePost(null, null, server.slug, {
      ownerHash: OWNER,
      body: { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'x', arguments: {} } },
      sessionId: sid
    });
    ok('配额超限 → HTTP 200（不是 429）', res.status === 200, JSON.stringify(res.body));
    ok('配额超限 → result.isError = true', res.body.result && res.body.result.isError === true);
    const inner = JSON.parse(res.body.result.content[0].text);
    ok('内层 error = QUOTA_EXCEEDED', inner.error === 'QUOTA_EXCEEDED', JSON.stringify(inner));
    ok('内层含 metric/used/limit/resetPolicy',
      inner.metric === 'calls' && typeof inner.used === 'number'
      && typeof inner.limit === 'number' && inner.resetPolicy === '每月 1 日重置',
      JSON.stringify(inner));
  }

  // ------------------------------------------------------------------
  // 16) 运行面调用失败 → 200 + JSON-RPC error（用新 owner：第 15 段已用尽 OWNER 的配额）
  // ------------------------------------------------------------------
  {
    const OWNER2 = 'b'.repeat(64);
    const created2 = registry.createServer(OWNER2, {
      name: '运行面失败测试', form: 'npm', runtime: 'node18',
      command: { argv: ['npx', '-y', 'pkg@1.0.0', '--stdio'] }, image: { ref: IMAGE_REF }
    }, { accepted: true });
    const v2 = registry.createVersion(OWNER2, created2.record.id, {
      argv: ['npx', '-y', 'pkg@1.0.0', '--stdio'], imageRef: IMAGE_REF });
    registry.transitionVersion(OWNER2, v2.record.id, 'BUILDING');
    registry.transitionVersion(OWNER2, v2.record.id, 'READY');
    registry.setActiveVersion(OWNER2, created2.record.id, v2.record.id);
    const rt = fakeRuntime({
      invoke: (id, rpc) => (rpc && rpc.method === 'tools/call')
        ? { ok: false, error: { code: 'INVOKE_FAILED', message: '用户进程崩溃' } }
        : { ok: true, body: { rpc: { jsonrpc: '2.0', id: rpc.id, result: { ok: true } }, elapsedMs: 5 } }
    });
    const bridge = new bridgeMod.Bridge({ runtimeClient: rt, allowedOrigins: ['*'] });
    const init = await bridge.handlePost(null, null, created2.record.slug, {
      ownerHash: OWNER2,
      body: { jsonrpc: '2.0', id: 1, method: 'initialize' }
    });
    const sid = init.headers && init.headers['Mcp-Session-Id'];
    if (!sid) { ok('运行面失败 → 200 + JSON-RPC error', false, 'initialize 未成功：' + JSON.stringify(init.body)); }
    else {
    const res = await bridge.handlePost(null, null, created2.record.slug, {
      ownerHash: OWNER2,
      body: { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'x' } },
      sessionId: sid
    });
    ok('运行面失败 → 200 + JSON-RPC error', res.status === 200 && !!res.body.error, JSON.stringify(res.body));
    }
  }

  console.log('\n=== ' + pass + '/' + (pass + fail) + ' PASS ===');
  process.exit(fail ? 1 : 0);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
