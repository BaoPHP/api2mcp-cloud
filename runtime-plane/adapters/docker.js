'use strict';

// docker 适配器：以受限容器（gVisor runsc）承载用户进程。
//
// 依据架构 §2.4.1 / §2.4.2：
//   - 容器运行时**不能自研** —— 首版用 gVisor（runsc），与 runc 兼容、无需改镜像格式、
//     启动快（~100ms 级，适合冷启动 SLA）、支持 K8s RuntimeClass 声明；
//   - 换编排引擎只改运行面，不改控制面一行代码。
//
// ⚠️ 本轮实现状态：**接口骨架 + 参数映射**，不实际拉起容器。
//   原因：M0 验收要求是「mock 适配器跑通全链路」（无 K8s 笔记本可演示），
//   docker / k8s 的真实编排需要 Docker daemon / K8s 集群，不在 M0 环境内。
//   本文件提供：完整的命令白名单校验 + 容器参数映射（供 P1 接真实引擎时直接用），
//   调用 docker/k8s 实现时返回 `UPSTREAM_UNAVAILABLE`（明确报错，不假装可用）。
//
// 零依赖，仅用 Node 内置模块。

// 允许的运行时（与控制面 registry.RUNTIMES 对齐）。
const RUNTIMES = ['node18', 'node20', 'python311', 'binary'];

// argv[0] 白名单（G2「枚举化命令」：argv[0] 必须在此列表内）。
const ENTRY_BINARIES = ['npx', 'node', 'python', 'python3', 'uvx', '/entrypoint'];

// 容器参数上限（G4 / G5）。
const MAX_ARGV_LEN = 32;
const MAX_ARGV_ITEM_LEN = 256;
const FORBIDDEN_CHARS = /[;|&$`\n\r\0()]/;
const IMAGE_REF_RE = /^[a-z0-9./:@_-]+@sha256:[0-9a-f]{64}$/;

// 默认资源限额（对应控制面 limits 结构）。
const DEFAULT_LIMITS = {
  cpuCores: 1,
  memoryMb: 512,
  pids: 128,
  diskMb: 1024,
  callTimeoutMs: 30000,
  startTimeoutMs: 60000,
  idleRecycleSec: 300,
  maxConcurrency: 2
};

// 校验 argv（白名单化，架构 §3.8 G2/G4）。
function validateArgv(argv) {
  if (!Array.isArray(argv) || !argv.length) {
    return { ok: false, reason: 'argv 必须是非空数组' };
  }
  if (argv.length > MAX_ARGV_LEN) {
    return { ok: false, reason: `argv 长度不得超过 ${MAX_ARGV_LEN}` };
  }
  for (const item of argv) {
    if (typeof item !== 'string' || !item) return { ok: false, reason: 'argv 每项必须是非空字符串' };
    if (item.length > MAX_ARGV_ITEM_LEN) return { ok: false, reason: `argv 每项长度不得超过 ${MAX_ARGV_ITEM_LEN}` };
    if (FORBIDDEN_CHARS.test(item)) return { ok: false, reason: 'argv 含非法字符' };
    if (item.includes('..')) return { ok: false, reason: 'argv 不允许路径穿越' };
  }
  const entry = argv[0];
  if (!ENTRY_BINARIES.includes(entry)) {
    return { ok: false, reason: `argv[0] 不在白名单内：${entry}` };
  }
  return { ok: true };
}

// 校验镜像引用（必须带 digest，架构 §3.8 G4）。
function validateImageRef(ref) {
  if (typeof ref !== 'string' || !ref) return { ok: false, reason: 'imageRef 不能为空' };
  if (!IMAGE_REF_RE.test(ref)) return { ok: false, reason: 'imageRef 必须带 @sha256:<64位hex>' };
  return { ok: true };
}

// 把控制面 spec 映射为容器运行参数。
// 这层映射是**纯函数**，可单测 —— P1 接真实 docker 时直接复用。
function mapToContainerSpec(spec) {
  const s = spec || {};
  const argvCheck = validateArgv(s.argv);
  if (!argvCheck.ok) return { ok: false, reason: argvCheck.reason };
  const imgCheck = validateImageRef(s.imageRef);
  if (!imgCheck.ok) return { ok: false, reason: imgCheck.reason };
  const runtime = String(s.runtime || 'node18');
  if (!RUNTIMES.includes(runtime)) return { ok: false, reason: `不支持的运行时：${runtime}` };

  const limits = Object.assign({}, DEFAULT_LIMITS, s.limits || {});
  return {
    ok: true,
    container: {
      image: s.imageRef,
      runtime,
      command: s.argv,
      env: s.env || {},
      secrets: s.secrets || [],
      network: {
        defaultPolicy: 'deny',
        dnsPolicy: 'revalidate-per-request',
        egressAllowlist: s.egressAllowlist || []
      },
      resources: {
        cpu: limits.cpuCores,
        memoryMb: limits.memoryMb,
        pids: limits.pids,
        diskMb: limits.diskMb
      },
      limits: {
        callTimeoutMs: limits.callTimeoutMs,
        startTimeoutMs: limits.startTimeoutMs,
        idleRecycleSec: limits.idleRecycleSec,
        maxConcurrency: limits.maxConcurrency
      },
      // 沙箱硬要求（架构 §5.1 / TB-3）。
      sandbox: {
        runtimeClass: 'gvisor',
        runAsNonRoot: true,
        readonlyRootfs: true,
        noNewPrivileges: true,
        dropCapabilities: ['ALL'],
        seccomp: 'RuntimeDefault',
        apparmor: 'runtime-default'
      }
    }
  };
}

// 未接真实引擎时的统一报错。
function notImplemented(providerName) {
  const e = new Error(`${providerName} 适配器尚未接入真实编排引擎（P1）；本轮请用 A2M_RUNTIME_PROVIDER=mock`);
  e.code = 'UPSTREAM_UNAVAILABLE';
  e.httpStatus = 503;
  return e;
}

async function provision(spec, idempotencyKey) {
  const mapped = mapToContainerSpec(spec);
  if (!mapped.ok) {
    const e = new Error(mapped.reason);
    e.code = 'INVALID_REQUEST';
    e.httpStatus = 400;
    throw e;
  }
  throw notImplemented('docker');
}

async function release(runtimeInstanceId, graceSec) { throw notImplemented('docker'); }
async function restart(runtimeInstanceId, reason) { throw notImplemented('docker'); }
async function status(runtimeInstanceId) { throw notImplemented('docker'); }
async function invoke(runtimeInstanceId, rpc, timeoutMs) { throw notImplemented('docker'); }
async function logs(runtimeInstanceId, cursor, limit) { throw notImplemented('docker'); }
async function build(spec) { throw notImplemented('docker'); }

module.exports = {
  name: 'docker',
  sandboxed: true,
  productionReady: false,   // P1 接真实引擎后置 true
  RUNTIMES,
  ENTRY_BINARIES,
  DEFAULT_LIMITS,
  validateArgv,
  validateImageRef,
  mapToContainerSpec,
  provision,
  release,
  restart,
  status,
  invoke,
  logs,
  build
};
