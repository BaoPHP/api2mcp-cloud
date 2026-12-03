'use strict';

// RuntimeAdapter 接口定义 + 三实现（mock / docker / k8s）。
//
// 依据架构 §2.4.1：控制面**不需要 K8s API 细节**，只需要 5 个动作。
// 换编排引擎只改运行面，不改控制面一行代码 —— 这是「运行面可替换」的技术落地。
//
// 接口（每个实现都必须提供）：
//   provision(spec, idempotencyKey) -> { runtimeInstanceId, state }
//   release(runtimeInstanceId, graceSec) -> { ok: true }
//   restart(runtimeInstanceId, reason) -> { ok: true }
//   status(runtimeInstanceId) -> InstanceStatus
//   invoke(runtimeInstanceId, rpc, timeoutMs) -> { rpc, elapsedMs }
//   logs(runtimeInstanceId, cursor, limit) -> { cursor, eof, lines }
//   build(spec) -> { buildId, state }
//
// 零依赖，仅用 Node 内置模块。

const mock = require('./mock.js');
const docker = require('./docker.js');
const k8s = require('./k8s.js');

const IMPLEMENTATIONS = {
  mock,
  docker,
  k8s
};

// 按环境变量选择实现（A2M_RUNTIME_PROVIDER=mock|docker|k8s，默认 mock）。
// **默认 mock** 是有意的：M0 里程碑必须能在没有 K8s 的笔记本上跑通全链路（架构 §0.6）。
//
// ⚠️ P1-6（安全级）：**已设置但未识别 → 抛错，绝不静默回落 mock**。
// mock 用 child_process.spawn 在**进程内**跑用户代码，**无 gVisor/cgroup/seccomp 隔离**。
// 生产配置拼错（如 `k8` / `kubernets` / `production`）若静默落 mock = 用户代码无沙箱执行。
// 仅在**未设置**时回落 mock（M0 文档化默认），并打 stderr 警告提示「无沙箱」。
let _unsetWarned = false;
function getProvider(name) {
  const raw = name !== undefined && name !== null
    ? name
    : process.env.A2M_RUNTIME_PROVIDER;
  // 未设置（或空白）→ 文档化默认 mock + 一次性警告（避免每请求刷屏）。
  if (raw === undefined || raw === null || String(raw).trim() === '') {
    if (!_unsetWarned) {
      _unsetWarned = true;
      if (process.stderr && process.stderr.write) {
        process.stderr.write(
          '[runtime-plane] A2M_RUNTIME_PROVIDER 未设置：回落 mock 适配器。\n' +
          '                 ⚠️ mock 无沙箱隔离（无 gVisor/cgroup/seccomp），仅限本地开发与端到端演示，不得用于生产。\n'
        );
      }
    }
    return mock;
  }
  const key = String(raw).trim().toLowerCase();
  const impl = IMPLEMENTATIONS[key];
  if (!impl) {
    // fail fast：配置错误必须在启动/首个请求时炸掉，而不是静默跑无沙箱的 mock。
    throw new Error(
      `A2M_RUNTIME_PROVIDER="${raw}" 未识别（合法值：mock / docker / k8s）。` +
      '拒绝静默回落 mock —— mock 无沙箱隔离，生产配置拼错会导致用户代码无隔离执行。'
    );
  }
  return impl;
}

module.exports = {
  IMPLEMENTATIONS,
  getProvider,
  mock,
  docker,
  k8s
};
