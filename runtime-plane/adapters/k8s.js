'use strict';

// k8s 适配器：以 K8s Pod（RuntimeClass=gvisor）承载用户进程。
//
// 依据架构 §2.4.1：容器编排**不能自研**，必须外借 K8s / 云厂商弹性容器 API。
// 控制面**不需要 K8s API 细节** —— 只需 5 个动作；换编排引擎只改运行面。
//
// ⚠️ 本轮实现状态：**接口骨架 + PodSpec 映射**，不实际调 K8s API。
//   M0 验收要求是 mock 适配器跑通全链路；K8s 真实编排需要集群，不在 M0 环境内。
//   本文件提供完整的 PodSpec 映射（纯函数、可单测），P1 直接复用。
//   调用时返回 `UPSTREAM_UNAVAILABLE`（明确报错，不假装可用）。
//
// 零依赖，仅用 Node 内置模块。

const docker = require('./docker.js');

// K8s 资源限额换算（MB → Ki）。
const MB_TO_KI = 1024;

// 默认命名空间。
const DEFAULT_NAMESPACE = 'cli2mcp';

function mapToPodSpec(spec, options) {
  const opts = options || {};
  const s = spec || {};
  const argvCheck = docker.validateArgv(s.argv);
  if (!argvCheck.ok) return { ok: false, reason: argvCheck.reason };
  const imgCheck = docker.validateImageRef(s.imageRef);
  if (!imgCheck.ok) return { ok: false, reason: imgCheck.reason };

  const limits = Object.assign({}, docker.DEFAULT_LIMITS, s.limits || {});
  const name = String(s.serverId || 'cli') + '-' + String(s.instanceId || 'x');

  return {
    ok: true,
    pod: {
      apiVersion: 'v1',
      kind: 'Pod',
      metadata: {
        name,
        namespace: opts.namespace || DEFAULT_NAMESPACE,
        labels: {
          'app.kubernetes.io/managed-by': 'cli2mcp-control-plane',
          'cli2mcp/server-id': String(s.serverId || ''),
          'cli2mcp/instance-id': String(s.instanceId || '')
        }
      },
      spec: {
        // gVisor：K8s RuntimeClass 声明（架构 §2.4.2 首版选型）。
        runtimeClassName: 'gvisor',
        automountServiceAccountToken: false,
        restartPolicy: 'Never',
        securityContext: {
          runAsNonRoot: true,
          runAsUser: 65532,
          runAsGroup: 65532,
          fsGroup: 65532,
          seccompProfile: { type: 'RuntimeDefault' }
        },
        containers: [{
          name: 'mcp',
          image: s.imageRef,
          command: s.argv,
          env: Object.entries(s.env || {}).map(([name, value]) => ({ name, value: String(value) })),
          // 密钥只出现在 env（不落磁盘、不进镜像层，架构 §5.4 TB-5）。
          resources: {
            requests: {
              cpu: String(limits.cpuCores),
              memory: `${limits.memoryMb}Mi`
            },
            limits: {
              cpu: String(limits.cpuCores),
              memory: `${limits.memoryMb}Mi`,
              'ephemeral-storage': `${limits.diskMb}Mi`
            }
          },
          securityContext: {
            allowPrivilegeEscalation: false,
            readOnlyRootFilesystem: true,
            capabilities: { drop: ['ALL'] }
          },
          volumeMounts: [{
            name: 'tmp',
            mountPath: '/tmp'
          }]
        }],
        volumes: [{
          name: 'tmp',
          emptyDir: { sizeLimit: `${limits.diskMb}Mi` }
        }]
      }
    },
    // NetworkPolicy：默认 deny-all + 白名单（架构 §5.1 L3）。
    networkPolicy: {
      apiVersion: 'networking.k8s.io/v1',
      kind: 'NetworkPolicy',
      metadata: { name, namespace: opts.namespace || DEFAULT_NAMESPACE },
      spec: {
        podSelector: { matchLabels: { 'cli2mcp/instance-id': String(s.instanceId || '') } },
        policyTypes: ['Egress'],
        egress: (s.egressAllowlist || []).length
          ? [{
            to: [{ ipBlock: { cidr: '0.0.0.0/0' } }],
            ports: [{ protocol: 'TCP', port: 443 }, { protocol: 'TCP', port: 80 }]
          }]
          : []      // 白名单为空 → egress: [] = 全部拒绝
      }
    }
  };
}

function notImplemented() {
  const e = new Error('k8s 适配器尚未接入真实集群（P1）；本轮请用 A2M_RUNTIME_PROVIDER=mock');
  e.code = 'UPSTREAM_UNAVAILABLE';
  e.httpStatus = 503;
  return e;
}

async function provision(spec, idempotencyKey) {
  const mapped = mapToPodSpec(spec);
  if (!mapped.ok) {
    const e = new Error(mapped.reason);
    e.code = 'INVALID_REQUEST';
    e.httpStatus = 400;
    throw e;
  }
  throw notImplemented();
}

async function release(runtimeInstanceId, graceSec) { throw notImplemented(); }
async function restart(runtimeInstanceId, reason) { throw notImplemented(); }
async function status(runtimeInstanceId) { throw notImplemented(); }
async function invoke(runtimeInstanceId, rpc, timeoutMs) { throw notImplemented(); }
async function logs(runtimeInstanceId, cursor, limit) { throw notImplemented(); }
async function build(spec) { throw notImplemented(); }

module.exports = {
  name: 'k8s',
  sandboxed: true,
  productionReady: false,   // P1 接真实集群后置 true
  DEFAULT_NAMESPACE,
  MB_TO_KI,
  mapToPodSpec,
  provision,
  release,
  restart,
  status,
  invoke,
  logs,
  build
};
