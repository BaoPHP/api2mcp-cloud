# cli2mcp-cloud 运行面契约（Runtime Plane API）

> 版本：v1.0（契约稿）　｜　日期：2026-12
> 上游设计：[CLI2MCP 架构设计](./../../docs/CLI2MCP_ARCHITECTURE.md) §3
> 面向对象：**运行面（runtime-plane）实现团队**。控制面已按本契约实现 `lib/cli/runtime-client.js`。

---

## 0. TL;DR（给运行面团队的 7 条硬约束）

1. **控制面永不执行用户代码**：运行面负责 spawn 用户进程、控制面只做 JSON-RPC 转发。你们是唯一能执行用户代码的地方。
2. **只执行验签通过的 argv**：控制面用 HMAC-SHA256 对 `argv` 签名，签名密钥只有控制面与你们两侧有。验签失败一律 `FORBIDDEN`，**绝不尝试执行**。
3. **每个写操作必须带 `Idempotency-Key`**：你们按 `(key, path)` 去重 **24 小时**；重复请求返回 **200 + 与首次完全相同的 body**。
4. **每个请求必须带 HMAC 签名头**：缺签名/签名错/时间戳偏差超 ±300s / nonce 在 600s 窗口内重复 → `401 UNAUTHORIZED`。
5. **响应包络只有两种**：`{"ok":true, ...}` 或 `{"ok":false,"error":{"code":"...","message":"..."}}`。不要发明第三种。
6. **绝不回传环境变量值**：日志、stderr 尾部、诊断信息中不得出现 secret 明文；出口统一过一次脱敏。
7. **只暴露白名单域名出网**：默认 deny-all；用户进程的实际出网由 CNI + 容器内 egress sidecar 双重执行，控制面只下发白名单。

---

## 1. 通用约定

| 项 | 约定 |
|---|---|
| 协议 | HTTP/1.1，**仅内网**（VPC 内可达） |
| 传输安全 | TLS 1.2+，**双向 TLS**：客户端证书 CN=`cli2mcp-control-plane`，CA 独立于公网 CA |
| 监听端口 | `:9443`（内部 API） |
| 认证 | mTLS（连接层）+ **每请求 HMAC 签名**（应用层，双保险） |
| 时钟 | 允许偏差 **±300s** |
| nonce 去重 | 窗口 **600s** |
| 幂等去重 | `(Idempotency-Key, path)`，保留 **24h** |
| 响应包络 | 成功 `{"ok":true, ...}`；失败 `{"ok":false,"error":{"code":"...","message":"..."}}` |
| 请求体上限 | 4MB |
| 响应体上限 | 4MB |
| 日志脱敏 | 所有 `text` / `stderrTail` 在**出口处**脱敏一次（控制面入口还会再脱敏一次，双保险） |

> **响应体超限**：运行面响应超过 4MB 时，控制面归一为 `RESPONSE_TOO_LARGE`（HTTP 502 语义）并中断连接，**不会静默截断**。
>
> **超时口径（重要）**：控制面对运行面的请求有**整体截止时间**（wall-clock deadline，从发起请求起计），
> 而非仅 socket 空闲超时 —— 服务端持续吐数据时 socket 永不 idle，只有整体截止能保证请求必定返回。
> 默认整体截止 30s；单次 invoke 为 `limits.callTimeoutMs` + 5s。

### 1.1 签名算法（必须逐字一致）

```
X-A2M-Timestamp: 2026-12-01T03:40:00.000Z     // ISO8601
X-A2M-Nonce:     9f3c1a7be40d2c85               // 16 字节 hex（32 字符）
X-A2M-Signature: <hex>

canonical = METHOD + "\n" + PATH + "\n" + TIMESTAMP + "\n" + NONCE + "\n" + sha256hex(body)
X-A2M-Signature = HMAC-SHA256(sharedSecret, canonical)   // hex 小写
```

要点：
- `METHOD` 大写。
- `PATH` 取**完整的 request-target**（path + query，如 `/rt/instances/i_abc/logs?cursor=1200&limit=200`）。
  控制面实现把 query 一并计入 `reqPath` 并参与签名 → **运行面必须按收到的完整 request-target 计算**，
  否则签名校验必然失败。两侧口径必须一致。
- `sha256hex(body)`：body 为空时是空串的 sha256（`e3b0c442...`）。
- 校验失败一律返回 `401 UNAUTHORIZED`，**不要**在 message 中回显期望签名。

### 1.2 幂等语义

| 情形 | 行为 |
|---|---|
| 同 `Idempotency-Key` + 同 path 重复 | 返回 **200** + **与首次完全相同的 body**（不新建、不重复执行副作用） |
| 不同 key，但 body 中的 `instanceId` 已存在 | `409 INSTANCE_EXISTS` |
| 写操作缺 `Idempotency-Key` | `400 INVALID_REQUEST` |

---

## 2. 错误码全表

| 错误码 | HTTP | 含义 | 是否可重试 |
|---|---|---|---|
| `INVALID_REQUEST` | 400 | 参数不合法 | 否 |
| `UNAUTHORIZED` | 401 | mTLS / 签名 / 时间戳 / nonce 失败 | 否（连续 5 次应告警） |
| `FORBIDDEN` | 403 | 命令签名不匹配 / 参数越权 | **否，立即告警** |
| `NOT_FOUND` | 404 | 实例不存在 | 否（控制面视为已回收） |
| `INSTANCE_EXISTS` | 409 | 幂等冲突 | 否 |
| `CONCURRENCY_LIMITED` | 429 | 超出实例并发上限 | 是（排队 ≤20） |
| `QUOTA_EXCEEDED` | 429 | 配额耗尽（运行面加固用） | 否 |
| `RATE_LIMITED` | 429 | 速率限制 | 是（退避） |
| `TIMEOUT` | 504 | 操作超时 | 是 |
| `INVOKE_TIMEOUT` | 200 + `ok:false` | 单次工具调用超时 | 否 |
| `INVOKE_FAILED` | 200 + `ok:false` | 进程崩溃 / 协议错误 | 否 |
| `SANDBOX_VIOLATION` | 403 | 沙箱策略违规 | **否，立即停实例 + 封禁** |
| `BUILD_FAILED` | 200 + `ok:false` | 构建失败 | 否 |
| `UPSTREAM_UNAVAILABLE` | 503 | 运行面整体不可用 | 是 |
| `RESPONSE_TOO_LARGE` | 502 | **控制面本地错误**：运行面响应体超过 4MB 上限 | 否 |

### 2.1 `QUOTA_EXCEEDED` 的结构（P2-1）

控制面向客户端返回配额超限时，**错误体形状**为（与既有 spec 模式同构）：

```json
{
  "error": "QUOTA_EXCEEDED",
  "message": "本月运行时长额度（600 容器秒）已用完。升级计划以解锁更多额度。",
  "metric": "containerSeconds",
  "used": 612,
  "limit": 600,
  "resetPolicy": "每月 1 日重置",
  "plan": "free"
}
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `error` | string | 恒为 `"QUOTA_EXCEEDED"` |
| `message` | string | 面向用户的中文提示 |
| `metric` | string | 超限口径：`calls` / `containerSeconds` / `egressBytes` / `instances` |
| `used` | number | 本月已用量 |
| `limit` | number | 当前套餐该口径的限额 |
| `resetPolicy` | string | 恒为 `"每月 1 日重置"` |
| `plan` | string | **当前套餐 id**：`free` / `pro` / `team` / `enterprise` |

> `metric` 与 `plan` 是 CLI 模式在 spec 模式同构结构上的**新增字段**（spec 模式无套餐概念）。
> `plan` 让前端能直接渲染「升级到 Pro 可解锁更多额度」这类引导，而不必再查一次套餐表。

---

## 3. 端点

### 3.1 `GET /rt/health`

```json
{ "ok": true, "capacity": { "maxInstances": 100, "usedInstances": 12 }, "provider": "k8s" }
```

### 3.2 `POST /rt/instances` — provision

请求头：`Idempotency-Key: prov-<serverId>-<versionId>-<n>`

```json
{
  "instanceId": "i0f1e2d3c4b5a697",
  "serverId": "a1b2c3d4e5f6a7b8",
  "versionId": "v1a2b3c4d5e6f7a8",
  "runtime": "node18",
  "imageRef": "registry.internal/cli2mcp/npm-node18@sha256:ab12...",
  "command": {
    "argv": ["npx", "-y", "@acme/ticket-mcp@1.4.2", "--stdio"],
    "sig": "hmac-sha256:9a2b..."
  },
  "env": { "LOG_LEVEL": "info" },
  "secrets": [
    { "name": "TICKET_API_TOKEN", "value": "<明文，仅 mTLS 密文传输>", "scope": "service" }
  ],
  "limits": {
    "cpuCores": 1, "memoryMb": 512, "pids": 128, "diskMb": 1024,
    "callTimeoutMs": 30000, "startTimeoutMs": 60000,
    "idleRecycleSec": 300, "maxConcurrency": 2
  },
  "egressAllowlist": ["api.internal.acme.com"],
  "network": { "defaultPolicy": "deny", "dnsPolicy": "revalidate-per-request" },
  "metadata": { "ownerHash": "9f2c...", "month": "2026-12" }
}
```

响应 `201`：

```json
{
  "ok": true,
  "instanceId": "i0f1e2d3c4b5a697",
  "runtimeInstanceId": "rt-7f3a91c2",
  "state": "PROVISIONING",
  "createdAt": "2026-12-01T03:40:00.120Z",
  "estimatedReadyMs": 4200
}
```

要求：
- `command.sig` 必须是控制面用共享密钥算出的 HMAC-SHA256（签名口径见架构文档 §3.8 G3：`HMAC-SHA256(controlPlaneSecret, versionId + "\n" + argv.join("\u0000"))`，控制面同时会以 `X-A2M-Signature` 的形式在请求头上签名，二者密钥可不同但都必须验）。
- `imageRef` 必须带 `@sha256:` digest；`latest` 一律拒绝。
- `secrets[].value` **明文仅在此请求体内出现**（mTLS 保护）。你们注入容器 env 后**不得**回显。

### 3.3 `DELETE /rt/instances/:id` — release

`DELETE /rt/instances/i0f1e2d3c4b5a697?graceSec=10`，需带 `Idempotency-Key`。

响应 `200`：

```json
{
  "ok": true,
  "instanceId": "i0f1e2d3c4b5a697",
  "state": "STOPPING",
  "usage": { "containerSeconds": 1934, "egressBytes": 2411724, "calls": 37 },
  "stoppedAt": "2026-12-01T04:12:19.400Z"
}
```

> `usage` 是**停止时刻的精确用量**，控制面用它覆盖轮询值以消除采样误差。`graceSec` 默认 10（SIGTERM → 等待 → SIGKILL）。

### 3.4 `POST /rt/instances/:id/restart`

请求体 `{ "reason": "secret_rotated" }`（reason 取值：`manual` / `secret_rotated` / `quota` / `healthcheck_failed`）。

响应 `202`：

```json
{
  "ok": true,
  "instanceId": "i0f1e2d3c4b5a697",
  "state": "STARTING",
  "previousInstanceId": "rt-7f3a91c2",
  "newRuntimeInstanceId": "rt-91bc02de"
}
```

> 重启后 `runtimeInstanceId` 变化 → 控制面把该实例上的所有 MCP 会话标记 `STALE` → 客户端下一次带旧 `Mcp-Session-Id` 的请求会拿到 **404**（这是规范行为，不是 bug）。

### 3.5 `GET /rt/instances/:id/status`

```json
{
  "ok": true,
  "instanceId": "i0f1e2d3c4b5a697",
  "runtimeInstanceId": "rt-7f3a91c2",
  "state": "RUNNING",
  "startedAt": "2026-12-01T03:40:03.010Z",
  "lastActiveAt": "2026-12-01T04:12:19.000Z",
  "uptimeMs": 1934390,
  "concurrency": 1,
  "maxConcurrency": 2,
  "health": { "ready": true, "lastProbeAt": "2026-12-01T04:12:00.000Z", "toolsCount": 12 },
  "usage": { "containerSeconds": 1934, "egressBytes": 2411724, "calls": 37 },
  "stderrTail": ""
}
```

`state` 枚举：`PROVISIONING | STARTING | RUNNING | IDLE | STOPPING | STOPPED | FAILED`。

### 3.6 `GET /rt/instances/:id/logs`

`GET /rt/instances/i0f1e2d3c4b5a697/logs?cursor=1200&limit=200&stream=stderr`

```json
{
  "ok": true,
  "cursor": 1480,
  "eof": false,
  "lines": [
    { "ts": "2026-12-01T04:11:58.001Z", "stream": "stderr", "text": "[ticket-mcp] listening on stdio" },
    { "ts": "2026-12-01T04:12:19.004Z", "stream": "stderr", "text": "Error: upstream timeout after 30000ms" }
  ]
}
```

- `cursor` 是**字节偏移游标**（单调递增）；控制面存 `lastCursor` 下次带上。
- 单条 `text` 截断 **4KB**；单次行数上限 **200**。
- **所有 `text` 必须已脱敏**。

### 3.7 `POST /rt/instances/:id/invoke` — JSON-RPC 透传

```json
{
  "rpc": {
    "jsonrpc": "2.0",
    "id": 17,
    "method": "tools/call",
    "params": { "name": "create_ticket", "arguments": { "title": "网络抖动" } }
  },
  "timeoutMs": 30000,
  "maxBytes": 4194304
}
```

响应 `200`：

```json
{
  "ok": true,
  "rpc": {
    "jsonrpc": "2.0",
    "id": 17,
    "result": {
      "content": [{ "type": "text", "text": "{\"ticketId\":\"T-10241\",\"status\":\"open\"}" }],
      "isError": false
    }
  },
  "elapsedMs": 812,
  "usage": { "containerSecondsDelta": 1, "egressBytesDelta": 4096 }
}
```

失败示例（超时，HTTP 仍是 200，`ok:false`）：

```json
{
  "ok": false,
  "error": { "code": "INVOKE_TIMEOUT", "message": "工具调用超时（30000ms）" },
  "stderrTail": "Error: upstream timeout after 30000ms\n  at ...",
  "elapsedMs": 30002
}
```

要求：
- `rpc` 是**单个** JSON-RPC 消息（request / notification / response）。**不支持 batch**。
- `usage` 是**增量**（delta），不是累计值；累计值在 `status` 与 `release` 中给出。
- **JSON-RPC 语义由用户进程决定**：控制面不解析 `tools/call` 的业务含义，只透传。工具业务失败（`result.isError = true`）**不是** JSON-RPC error，原样透传。

### 3.8 `POST /rt/builds`

```json
{
  "buildId": "b000000000000001",
  "versionId": "v1a2b3c4d5e6f7a8",
  "form": "npm",
  "runtime": "node18",
  "package": { "name": "@acme/ticket-mcp", "version": "1.4.2" },
  "argv": ["npx", "-y", "@acme/ticket-mcp@1.4.2", "--stdio"],
  "imageRef": "registry.internal/cli2mcp/npm-node18@sha256:ab12..."
}
```

响应 `202`：`{ "ok": true, "buildId": "b000000000000001", "state": "BUILDING" }`

构建要求：
- 构建在**独立构建节点**执行，与运行节点物理分离；构建期默认 deny-all 出网，只放行 npm / PyPI 官方源。
- 构建超时 **5 分钟**硬超时；构建日志上限 **2MB**。
- 构建产物镜像**必须带 digest**。

---

## 4. 上报通道（运行面 → 控制面）

> 方向说明：事件上报是**运行面 → 控制面**，控制面提供接收端点。
> 首版推荐**控制面轮询**（`GET /rt/events?cursor=`），避免运行面持有控制面凭据。

### 4.1 `POST /internal/rt/events`（控制面暴露）

```json
{
  "events": [
    {
      "type": "InstanceStatus",
      "at": "2026-12-01T03:40:03.010Z",
      "instanceId": "i0f1e2d3c4b5a697",
      "serverId": "a1b2c3d4e5f6a7b8",
      "versionId": "v1a2b3c4d5e6f7a8",
      "ownerHash": "9f2c...",
      "state": "RUNNING",
      "failClass": null,
      "stderrTail": ""
    },
    {
      "type": "Usage",
      "at": "2026-12-01T04:12:19.400Z",
      "instanceId": "i0f1e2d3c4b5a697",
      "ownerHash": "9f2c...",
      "month": "2026-12",
      "containerSeconds": 1934,
      "egressBytes": 2411724,
      "calls": 37
    },
    {
      "type": "Logs",
      "at": "2026-12-01T04:12:19.410Z",
      "instanceId": "i0f1e2d3c4b5a697",
      "ownerHash": "9f2c...",
      "cursor": 1480,
      "lines": [{ "ts": "...", "stream": "stderr", "text": "..." }]
    }
  ]
}
```

控制面响应 `202`：`{ "ok": true, "accepted": 3, "cursor": "1480" }`

事件类型：`InstanceStatus` / `Usage` / `Logs` / `BuildCompleted` / `BuildFailed`。

**关键：Usage 事件的 `containerSeconds` / `egressBytes` / `calls` 是累计值（非增量）**，控制面按 `instanceId` 取 max 覆盖，重复上报不会重复计费。

---

## 5. stdio 分帧协议（容器内 supervisor 实现）

分帧编解码器是**唯一一份源码**：`lib/cli/frame.js`（约 200 行，纯函数、零 IO、无依赖）。运行面请**逐字 vendor** 到 `runtime-plane/frames.js`，不要重写。

### 5.1 规则

| 规则 | 值 |
|---|---|
| 分隔符 | `\n`（LF）；不使用 `\r\n`，但对行尾单个 `\r` 宽容剥离 |
| 编码 | UTF-8，**逐字节**缓冲，不做字符串拼接 |
| 空行 | 忽略 |
| 单条上限 | **4MB**（`MAX_MESSAGE_BYTES`）；超限丢弃该条 + 记 `FRAME_TOO_LARGE` |
| stdout 纯净性 | stdout 只允许合法 MCP 消息；出现非 JSON 行 → 记 `PROTOCOL_VIOLATION` 并丢弃该行 |
| 写入完整性 | 写入 stdin 时用**单次 `write()`** 写入 `json + "\n"`，保证一次原子写入 |
| 背压 | stdin 写入队列上限 64 条；超出 → `INVOKE_BUSY` |

### 5.2 API

```js
const { createFrameDecoder, encodeFrame } = require('./frames.js');

const decoder = createFrameDecoder({ maxBytes: 4 * 1024 * 1024 });
decoder.push(chunkBuffer);   // → { frames: string[], errors: [{code, raw?, reason?}], error? }
decoder.flush();             // → 同上；残留不完整帧记 FRAME_INCOMPLETE
decoder.pendingBytes;        // 当前缓冲字节数

encodeFrame(obj);            // → Buffer：JSON.stringify(obj) + '\n'（UTF-8）
```

### 5.3 JSON-RPC 校验

decoder 会校验消息是合法 JSON-RPC 2.0（`jsonrpc === "2.0"`；要么有 `method`（request/notification），要么有 `result`/`error`（response）；request 不能同时带 `result`/`error`；`id` 只能是字符串 / 数字 / null）。不合法的行被丢弃并记录 `PROTOCOL_VIOLATION`，**不影响其他请求**。

### 5.4 金标准向量（两侧必须一致）

| 输入 | 期望 |
|---|---|
| `{"jsonrpc":"2.0","id":1,"method":"ping"}\n` | 1 帧 |
| 半包 `{"jsonrpc":"2.0",` + `"id":1,"method":"ping"}\n` | 1 帧 |
| 一包两帧 | 2 帧 |
| 含多字节 UTF-8 字符被切断成两个 chunk | 1 帧，字符不损坏 |
| 空行 `\n\n` | 0 帧 |
| 行尾 `\r\n` | 1 帧（`\r` 被剥离） |
| 非 JSON 行 `hello\n` | 0 帧 + `INVALID_JSON` |
| JSON 但非 JSON-RPC `{"a":1}\n` | 0 帧 + `PROTOCOL_VIOLATION` |
| > 4MB 单帧 | 0 帧 + `FRAME_TOO_LARGE` |

---

## 6. 沙箱要求（运行面必须实现）

| 层 | 要求 |
|---|---|
| L1 计算隔离 | gVisor（runsc）受限容器；每服务独立 Pod；非 root；只读 rootfs + tmpfs；无特权；无 `docker.sock`；seccomp/AppArmor；rlimit |
| L2 资源隔离 | cgroup v2：`cpu.max` / `memory.max` / `pids.max`；rootfs 只读 + tmpfs 配额；`RLIMIT_NOFILE` / `RLIMIT_NPROC` / `RLIMIT_FSIZE` |
| L3 网络隔离 | 默认 deny-all 出网（CNI `egress: []`）+ 用户白名单 + **每请求 DNS 重解析** + 私网/回环/链路本地拒绝 |
| L4 密钥隔离 | 明文只在进程环境变量；不写磁盘 / 镜像层 / 日志 / 账单 / 诊断包 |

### 6.1 出网白名单执行

- 白名单格式：**精确域名** 或 **前缀 `*.example.com`**，**不支持正则**。
- 默认 deny-all：白名单为空 → 一切出网被拒。
- 允许端口：**80 / 443**（其他端口拒绝）。
- 每次连接前 `dns.lookup(host, {all:true})`，对**每一个** A/AAAA 记录做私网判定；命中任一私网地址即拒绝（防 DNS rebinding）。
- 私网判定至少覆盖：IPv4 `0/8`、`10/8`、`127/8`、`169.254/16`、`172.16/12`、`192.168/16`、`100.64/10`、`≥224`；IPv6 `::`、`::1`、`fc00::/7`、`fe80::/10`、IPv4-mapped。

---

## 7. 用量计量

| 口径 | 采集方 | 精度 |
|---|---|---|
| 调用次数 | **控制面**（权威） | 精确 |
| 容器秒 | **运行面**（`startedAt` → `stoppedAt`，monotonic 时钟） | ±5s（轮询期），停止时用精确差值覆盖 |
| 出网流量 | **运行面**（`EgressMeter`） | 依后端；**计费权威 = provider 计量** |

`EgressMeter` 接口：

```js
interface EgressMeter {
  egressBytes(runtimeInstanceId: string): Promise<number>;
}
```

三种实现：`provider`（P0 生产必选，计费权威）/ `cgroup-net`（P1 校验用）/ `mock`（仅本地开发与单测，UI 必须标注"估算"）。

---

## 8. 幂等键约定（控制面生成）

| 操作 | Idempotency-Key 格式 |
|---|---|
| provision | `prov-<serverId>-<versionId>-<n>` |
| release | `rel-<serverId>-<instanceId>` |
| restart | `rst-<instanceId>-<reason>` |
| build | `bld-<versionId>-<n>` |

> **实现口径说明（P2-2）**：控制面 `lib/cli/registry.js` 的 `createInstance()` 缺省生成
> `prov-<serverId>-<versionId>-<n>`，其中 `n` = 该 `(serverId, versionId)` 下**已有实例数**
> （即下一个可用序号），因此同一服务同一版本可并存多个实例，且键不撞。
> `lib/cli/runtime-client.js` 的 `release()` 生成 `rel-<serverId>-<instanceId>`；
> 未传 `serverId` 时退化为 `rel-<runtimeInstanceId>`（此时 path 里已含实例 id，
> 仍满足运行面「按 `(key, path)` 去重 24h」的语义）。

---

## 9. 联调自检清单（运行面交付前请逐条自测）

1. 无 `X-A2M-Signature` 的请求 → `401 UNAUTHORIZED`。
2. 签名正确但时间戳偏差 > 300s → `401 UNAUTHORIZED`。
3. **600s** 内重复同一 nonce → `401 UNAUTHORIZED`（nonce 去重窗口 = §1.1 的 600s，与签名时间戳偏差窗口 ±300s 配套）。
4. 同 `Idempotency-Key` 重复 provision → 返回 **200 + 相同 body**，且**只创建了一个实例**。
5. `command.sig` 被篡改 → `403 FORBIDDEN`，且**没有执行任何东西**。
6. `imageRef` 使用 `latest` 或无 digest → `400 INVALID_REQUEST`。
7. `invoke` 传一个 batch 数组 → `400 INVALID_REQUEST`。
8. `invoke` 超时 → HTTP 200 + `ok:false` + `error.code = "INVOKE_TIMEOUT"` + `stderrTail`（≤4KB，已脱敏）。
9. `logs` 的 `text` 中不含任何 secret 明文。
10. `status.usage` 在实例停止后与 `release` 返回的 `usage` 一致。
11. 白名单为空 → 用户进程出网被拒（连接失败）。
12. 白名单域名解析到 `127.0.0.1` / `10.0.0.1` / `169.254.169.254` / `::1` → 被拒。
13. `frames.js` 与 `lib/cli/frame.js` 对 §5.4 的 9 个金标准向量输出**完全一致**。

---

## 10. 版本与变更

本契约由控制面 `lib/cli/runtime-client.js` 实现，**变更必须双方同步**：

| 变更类型 | 要求 |
|---|---|
| 新增端点 | 追加小节 + 更新控制面客户端 + 更新本清单 |
| 修改错误码 | **禁止**（客户端已按 §2 归一，改码会破坏控制面的重试与降级逻辑） |
| 修改签名算法 | **禁止**（会同时打断两侧鉴权） |
| 修改请求/响应字段 | 只能**新增可选字段**（老字段语义不得变） |

控制面侧对应实现位置：

| 契约小节 | 控制面实现 |
|---|---|
| §1.1 签名 | `lib/cli/runtime-client.js` → `sign()` / `buildHeaders()` |
| §3.2 provision | `lib/cli/runtime-client.js` → `provision()` |
| §3.3 release | `release()` |
| §3.4 restart | `restart()` |
| §3.5 status | `status()` |
| §3.6 logs | `logs()` |
| §3.7 invoke | `invoke()` |
| §3.8 builds | `createBuild()` |
| §5 分帧 | `lib/cli/frame.js`（唯一源码） |
| §6 出网策略 | `lib/cli/policy.js`（控制面侧下发白名单 + 私网判定副本） |
