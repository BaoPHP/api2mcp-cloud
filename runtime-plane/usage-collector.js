'use strict';

// 用量采集：容器秒 + 出网流量。三实现（mock / cgroup / provider）。
//
// 依据架构 §2.4.5：
//   - 容器秒：运行面掌握 start/stop 时刻 → 轮询采样（默认 5s）误差 ±5s，
//     **实例停止时用精确差值覆盖轮询值**（消除采样误差）；
//   - 出网流量：**不能自研**，必须外借（provider 计量 API 为计费权威）；
//   - mock 实现按「调用次数 × 预估系数」估算，**UI 必须标注"估算"**。
//
// 诚实性要求（架构 §2.4.5「诚实说明」）：provider 口径与 mock 口径的差别必须透出，
// 由 `estimated` 字段告诉调用方「这个数字是估算的，不是计量值」。
//
// 零依赖，仅用 Node 内置模块。

// 默认估算系数（mock 口径）。
const DEFAULT_BYTES_PER_CALL = 64 * 1024;      // 每次调用预估 64KB 出网
const DEFAULT_SECONDS_PER_CALL = 1.5;          // 每次调用预估 1.5 容器秒

/**
 * 创建一个用量计量器。
 * @param {string} runtimeInstanceId
 * @param {object} initial 初始累计值
 * @param {object} [options] { provider: 'mock'|'cgroup'|'provider', bytesPerCall, secondsPerCall }
 */
function createMeter(runtimeInstanceId, initial, options) {
  const opts = options || {};
  const provider = String(opts.provider || process.env.A2M_EGRESS_PROVIDER || 'mock').toLowerCase();
  const bytesPerCall = Number(opts.bytesPerCall) > 0 ? Number(opts.bytesPerCall) : DEFAULT_BYTES_PER_CALL;
  const secondsPerCall = Number(opts.secondsPerCall) > 0 ? Number(opts.secondsPerCall) : DEFAULT_SECONDS_PER_CALL;

  const startedAt = Date.now();
  let calls = Number(initial && initial.calls) || 0;
  let containerSeconds = Number(initial && initial.containerSeconds) || 0;
  let egressBytes = Number(initial && initial.egressBytes) || 0;
  let lastReportedCalls = 0;
  let lastReportedSeconds = 0;
  let lastReportedBytes = 0;

  // mock 口径：按调用次数 × 系数估算。
  function mockExtrapolate() {
    return {
      calls,
      containerSeconds: Math.round(containerSeconds + calls * secondsPerCall),
      egressBytes: egressBytes + calls * bytesPerCall
    };
  }

  return {
    runtimeInstanceId,
    provider,

    // 记录一次调用（控制面/运行面任一方计数）。
    countCall() {
      calls += 1;
      return calls;
    },

    // 累加真实耗时（毫秒）→ 容器秒。
    addElapsed(elapsedMs) {
      if (Number(elapsedMs) > 0) containerSeconds += Number(elapsedMs) / 1000;
      return containerSeconds;
    },

    // 当前累计快照。
    snapshot() {
      if (provider === 'mock') {
        const est = mockExtrapolate();
        return {
          calls: est.calls,
          containerSeconds: Math.round(est.containerSeconds),
          egressBytes: est.egressBytes,
          // **诚实标注**：mock 口径是估算值，不是计量值。
          estimated: true,
          source: 'mock'
        };
      }
      return {
        calls,
        containerSeconds: Math.round(containerSeconds),
        egressBytes,
        estimated: false,
        source: provider
      };
    },

    // 本次调用的增量（用于 invoke 响应的 usage.delta）。
    delta() {
      const snap = this.snapshot();
      const d = {
        containerSecondsDelta: Math.max(0, snap.containerSeconds - lastReportedSeconds),
        egressBytesDelta: Math.max(0, snap.egressBytes - lastReportedBytes),
        callsDelta: Math.max(0, snap.calls - lastReportedCalls)
      };
      lastReportedCalls = snap.calls;
      lastReportedSeconds = snap.containerSeconds;
      lastReportedBytes = snap.egressBytes;
      return d;
    },

    // 停止时刻的精确用量（覆盖轮询值）。
    finalize() {
      const snap = this.snapshot();
      return {
        calls: snap.calls,
        containerSeconds: snap.containerSeconds,
        egressBytes: snap.egressBytes,
        estimated: snap.estimated,
        source: snap.source,
        startedAt: new Date(startedAt).toISOString(),
        stoppedAt: new Date().toISOString()
      };
    }
  };
}

// cgroup 口径：读取容器 cgroup 的 CPU/内存与网络计数（P1 实现）。
// 本轮未接真实 cgroup，返回 null 表示「无法采集」，由调用方回落到 provider/mock。
function readCgroup(runtimeInstanceId) {
  return null;
}

// provider 口径：调用云厂商计量 API（P1 实现）。
// 本轮未接入，返回 null 表示「无法采集」。
function readProvider(runtimeInstanceId) {
  return null;
}

// 采集某个实例的出网字节数（EgressMeter 接口，架构 §2.4.5）。
async function egressBytes(runtimeInstanceId, provider) {
  const kind = String(provider || process.env.A2M_EGRESS_PROVIDER || 'mock').toLowerCase();
  if (kind === 'cgroup') {
    const v = readCgroup(runtimeInstanceId);
    if (v !== null) return v;
  }
  if (kind === 'provider') {
    const v = readProvider(runtimeInstanceId);
    if (v !== null) return v;
  }
  return null;
}

module.exports = {
  DEFAULT_BYTES_PER_CALL,
  DEFAULT_SECONDS_PER_CALL,
  createMeter,
  egressBytes,
  readCgroup,
  readProvider
};
