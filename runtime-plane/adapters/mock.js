'use strict';

// mock 适配器：本地直接跑用户进程（不依赖 K8s / Docker）。
//
// 这是 M0 能在无 K8s 笔记本上跑通全链路的**关键**（架构 §0.6、§2.1 标注「优先级最高」）。
//
// ⚠️ 安全边界（必须清楚）：
//   - 本实现**只在运行面进程内** spawn 用户进程；控制面永远不 spawn（架构 §1.2 TB-1/G1）。
//   - 本实现**不提供任何沙箱隔离**（无 namespace / cgroup / seccomp / 只读 rootfs）。
//     它只用于本地开发与端到端演示，**不得用于生产**。
//   - 生产必须换 docker / k8s 实现（gVisor runsc 受限容器，架构 §2.4.1）。
//   - 本实现仍执行**argv 验签**（由 server.js 在调用前完成），保证「不执行未授权命令」这条
//     红线在 mock 下同样成立。
//
// 零依赖，仅用 Node 内置模块。

const crypto = require('node:crypto');
const { Supervisor } = require('../supervisor.js');
const usageCollector = require('../usage-collector.js');

// 内存态实例表：runtimeInstanceId -> { supervisor, spec, usage }。
const instances = new Map();

// 内存态构建任务表。
const builds = new Map();

function nowIso() { return new Date().toISOString(); }

// 生成运行面实例 id（形如 rt-xxxxxxxx）。
function newRuntimeInstanceId() {
  return 'rt-' + crypto.randomBytes(4).toString('hex');
}

// 创建实例：spawn 用户进程。
async function provision(spec, idempotencyKey) {
  const s = spec || {};
  // argv 的权威位置是 `command.argv`（契约 §3.2）；同时兼容顶层 `argv`。
  const argv = (s.command && Array.isArray(s.command.argv)) ? s.command.argv : s.argv;
  if (!Array.isArray(argv) || !argv.length) {
    const e = new Error('argv 为空');
    e.code = 'INVALID_REQUEST';
    throw e;
  }
  // 幂等：同 key 返回同一实例。
  if (idempotencyKey) {
    for (const [id, rec] of instances) {
      if (rec.idempotencyKey === idempotencyKey) {
        return { runtimeInstanceId: id, state: rec.supervisor.status().state, idempotent: true };
      }
    }
  }

  const runtimeInstanceId = newRuntimeInstanceId();
  const supervisor = new Supervisor({
    argv: argv.map(String),
    env: s.env || {},
    callTimeoutMs: (s.limits && s.limits.callTimeoutMs) || undefined,
    graceSec: (s.limits && s.limits.idleRecycleSec) ? 10 : 10,
    maxBytes: s.maxBytes
  });
  supervisor.start();
  const meter = usageCollector.createMeter(runtimeInstanceId, {
    calls: 0,
    containerSeconds: 0,
    egressBytes: 0
  });
  instances.set(runtimeInstanceId, {
    runtimeInstanceId,
    idempotencyKey: idempotencyKey || null,
    spec: s,
    supervisor,
    meter,
    createdAt: nowIso(),
    startedAt: nowIso()
  });
  return { runtimeInstanceId, state: 'PROVISIONING', createdAt: nowIso() };
}

// 释放实例：优雅停机（SIGTERM → 等待 → SIGKILL）。
async function release(runtimeInstanceId, graceSec) {
  const rec = instances.get(runtimeInstanceId);
  if (!rec) {
    const e = new Error('实例不存在');
    e.code = 'NOT_FOUND';
    throw e;
  }
  const stopped = await rec.supervisor.stop(graceSec);
  // 停止时刻的**精确用量**（消除轮询采样误差）。
  const finalUsage = rec.meter.finalize();
  rec.supervisor.on('exit', () => { /* 已在 stop 内处理 */ });
  instances.delete(runtimeInstanceId);
  return {
    ok: true,
    runtimeInstanceId,
    state: 'STOPPED',
    usage: finalUsage,
    stoppedAt: nowIso(),
    exitCode: stopped.exitCode
  };
}

// 重启实例：重建进程。
async function restart(runtimeInstanceId, reason) {
  const rec = instances.get(runtimeInstanceId);
  if (!rec) {
    const e = new Error('实例不存在');
    e.code = 'NOT_FOUND';
    throw e;
  }
  const previousInstanceId = runtimeInstanceId;
  await rec.supervisor.stop(5);
  const fresh = await provision(rec.spec, null);
  // 把新实例挂在旧 id 下（控制面按 runtimeInstanceId 追踪，restart 后 id 变化 → 会话失效）。
  instances.delete(previousInstanceId);
  return {
    ok: true,
    runtimeInstanceId,
    previousInstanceId,
    newRuntimeInstanceId: fresh.runtimeInstanceId,
    state: 'STARTING',
    reason: reason || 'manual'
  };
}

// 查询状态。
async function status(runtimeInstanceId) {
  const rec = instances.get(runtimeInstanceId);
  if (!rec) {
    const e = new Error('实例不存在');
    e.code = 'NOT_FOUND';
    throw e;
  }
  const st = rec.supervisor.status();
  return {
    runtimeInstanceId,
    state: st.state,
    startedAt: st.startedAt,
    lastActiveAt: st.lastActiveAt,
    uptimeMs: st.uptimeMs,
    concurrency: st.concurrency,
    maxConcurrency: (rec.spec.limits && rec.spec.limits.maxConcurrency) || 2,
    health: { ready: st.state === 'RUNNING', lastProbeAt: st.lastActiveAt, toolsCount: null },
    usage: rec.meter.snapshot(),
    stderrTail: st.stderrTail,
    failClass: st.failClass,
    exitCode: st.exitCode
  };
}

// 转发一次 JSON-RPC。
async function invoke(runtimeInstanceId, rpc, timeoutMs) {
  const rec = instances.get(runtimeInstanceId);
  if (!rec) {
    const e = new Error('实例不存在');
    e.code = 'NOT_FOUND';
    throw e;
  }
  const started = Date.now();
  rec.meter.countCall();
  try {
    const response = await rec.supervisor.invoke(rpc, timeoutMs);
    const elapsedMs = Date.now() - started;
    rec.meter.addElapsed(elapsedMs);
    return { rpc: response, elapsedMs, usage: rec.meter.delta() };
  } catch (e) {
    const elapsedMs = Date.now() - started;
    rec.meter.addElapsed(elapsedMs);
    // 超时也计入用量（架构 §4.5 决策：进程确实在消耗算力）。
    if (e && e.code === 'INVOKE_TIMEOUT') {
      const err = new Error(e.message);
      err.code = 'INVOKE_TIMEOUT';
      err.stderrTail = rec.supervisor.stderrTail();
      err.elapsedMs = elapsedMs;
      throw err;
    }
    const err = new Error(e && e.message ? e.message : '调用失败');
    err.code = 'INVOKE_FAILED';
    err.stderrTail = rec.supervisor.stderrTail();
    err.elapsedMs = elapsedMs;
    throw err;
  }
}

// 增量拉取日志（stderr 尾部）。mock 实现没有游标语义，返回尾部快照。
async function logs(runtimeInstanceId, cursor, limit) {
  const rec = instances.get(runtimeInstanceId);
  if (!rec) {
    const e = new Error('实例不存在');
    e.code = 'NOT_FOUND';
    throw e;
  }
  const text = rec.supervisor.stderrTail();
  const max = Number(limit) > 0 ? Number(limit) : 200;
  const lines = text.split('\n').filter(l => l.length).slice(-max)
    .map(t => ({ ts: rec.createdAt, stream: 'stderr', text: t.slice(0, 4096) }));
  return { cursor: String(text.length), eof: true, lines };
}

// 构建：mock 直接标记 READY（真实构建在 docker/k8s 实现里跑镜像构建）。
async function build(spec) {
  const buildId = 'bld-' + crypto.randomBytes(8).toString('hex');
  const record = {
    buildId,
    versionId: spec && spec.versionId,
    state: 'BUILDING',
    startedAt: nowIso(),
    log: []
  };
  builds.set(buildId, record);
  // mock 构建瞬时完成（真实构建耗时由 provider 决定）。
  record.state = 'READY';
  record.finishedAt = nowIso();
  record.imageRef = (spec && spec.imageRef) || '';
  return { buildId, state: 'READY', imageRef: record.imageRef };
}

// 构建日志。
async function buildLog(buildId) {
  const rec = builds.get(buildId);
  if (!rec) {
    const e = new Error('构建任务不存在');
    e.code = 'NOT_FOUND';
    throw e;
  }
  return { buildId, state: rec.state, log: rec.log, imageRef: rec.imageRef };
}

// 清空所有实例（测试用）。
function reset() {
  for (const [, rec] of instances) {
    try { rec.supervisor.stop(0); } catch { /* 忽略 */ }
  }
  instances.clear();
  builds.clear();
}

module.exports = {
  name: 'mock',
  // 明确标注：本实现无沙箱隔离，仅供本地开发与端到端演示。
  sandboxed: false,
  productionReady: false,
  provision,
  release,
  restart,
  status,
  invoke,
  logs,
  build,
  buildLog,
  reset,
  // 供测试 introspect
  _instances: instances,
  _builds: builds
};
