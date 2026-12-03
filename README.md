# api2mcp Cloud

把任意 OpenAPI 3.x 服务变成**可被 AI 智能体远程调用**的 MCP Server。

这是 [api2mcp](https://github.com/BaoPHP/api2mcp) 的在线版：本地版生成独立 `server.js`，Cloud 版直接给你一个托管 endpoint，无需安装 Node.js。

## 核心能力

- **在线生成**：粘贴 OpenAPI JSON，或**从 URL 直接拉取**（服务端抓取 + 校验，内置 SSRF 防护），→ 得到 `/mcp/:slug` 端点
- **标准协议**：MCP Streamable HTTP（`initialize` / `tools/list` / `tools/call`），主流 AI 客户端可直连
- **默认只读**：只暴露 GET/HEAD/OPTIONS，写操作需显式开启
- **密钥安全**：每个端点独立 API Key，服务端只存 SHA-256 哈希，明文仅创建/重置时展示一次；上游鉴权头支持 `$ENV` 占位符，运行时解析、明文不落盘
- **账号系统（跨设备）**：邮箱+密码注册登录，身份由服务端 session 决定，换浏览器/清缓存都不丢服务与额度。密码 scrypt 加盐哈希、会话 token 只存哈希；注册时用当前浏览器匿名身份认领已有工作区，历史数据不丢
- **用户隔离**：匿名模式下 owner key 存浏览器本地，管理 API 按 owner 哈希隔离；登录后改用账号身份
- **真实调用能力**：上游鉴权头、超时、5xx/429 指数退避、结构化错误解析
- **在线测试**：浏览器里直接对生成的端点逻辑发起真实调用，附最近调用记录
- **三步接入引导**：生成成功后页面给出「复制 Key → 配置 AI 客户端 → 在线验证」三步操作，照着点即可跑通第一笔调用
- **即时反馈**：生成失败等操作错误以浮层 toast 提示，任意滚动位置都能看到，不会因按钮在长表单底部而漏看
- **MCP 市场**：把自己的 Server 发布到公开市场，其他人一键安装到自己的工作区（新 API Key、上游密钥不复制）；支持按分类筛选与关键词检索
- **官方示例**：市场预置 JSONPlaceholder / httpbin / DummyJSON 三个免鉴权公开 API 示例，开箱即可安装并真实调用（首次启动幂等写入）
- **运维看板**：`/admin` 口令保护页，运维者可查看扩容登记（upgrade_intent）明细、服务/调用/安装/配额触顶总览（ownerHash 脱敏为 8 位前缀）
- **导出独立 server**：把 Cloud 构建好的服务一键下载为自包含 stdio MCP server（内联 spec + 配置 + 生成器，零依赖）
- **零依赖**：仅用 Node 内置模块，单进程提供管理界面 + API + MCP 端点

## 免费额度

- 每个工作区 3 个 MCP Server
- 每个工作区每月 500 次真实调用（超限返回结构化 `QUOTA_EXCEEDED`，被阻断的调用不计入用量，跨月自动重置）

这是为后续付费订阅预留的商业化边界，两个数值都可用环境变量调整（见下）。

## 本地运行

```bash
node server.js
# 默认监听 3000，可用 PORT 环境变量覆盖
```

打开 `http://localhost:3000`。

## 环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `PORT` | 3000 | 监听端口 |
| `FREE_SERVER_QUOTA` | 3 | 每工作区免费 Server 数 |
| `FREE_CALLS_PER_MONTH` | 500 | 每工作区每月调用额度，0 = 不限 |
| `A2M_DATA_DIR` | `./data` | 数据目录 |
| `A2M_ALLOW_PRIVATE` | 关 | 设为 1 允许 URL 拉取内网地址（仅自托管，默认拒绝回环/私有/链路本地等全部内网段并校验 DNS 解析结果与每一跳重定向） |

## 测试

```bash
npm test              # 86 项核心端到端测试
npm run test:parsing  # 25 项 OpenAPI 解析准确性（5 个复杂 spec）
npm run test:protocol # 23 项 MCP 协议握手 + 在线测试台 30 秒可用性
npm run test:market   # 25 项市场发布/目录/一键安装 + 密钥不泄露安全红线
npm run test:kpi      # 46 项 KPI 埋点与事件白名单
npm run test:billing  # 29 项影子计费聚合与脱敏
npm run test:frontend # 20 项前端反馈层与 onboarding（DOM stub 真执行）
npm run test:ratelimit # 12 项事件限流器（窗口限流/过期清理/硬上限淘汰）
npm run test:auth     # 27 项账号系统（注册/登录/跨会话身份/认领工作区/密钥安全）
npm run test:frontend-auth # 18 项账号前端接线
npm run test:seeds    # 19 项官方示例（市场非空/可安装/幂等/密钥安全）
npm run test:admin    # 26 项运维看板（口令/会话/聚合/脱敏）
```

全部 12 套共 **352/352 PASS**。

覆盖：生成、鉴权隔离、MCP 握手、tools/list、真实 HTTP 调用、**在线测试 API**、**调用统计与最近调用记录**、**月度配额（阻断/不计用量/跨月重置）**、**URL 拉取 SSRF 防护**、**导出独立 server 并真实 stdio 握手调用**、**市场发布/目录/一键安装（密钥不泄露）**、密钥不落盘、密钥轮换、删除、额度、UTF-8 校验。

## 调用统计

每个服务记录累计调用次数、成功/失败、平均耗时、最近调用时间，以及按来源（MCP 端点 / 在线测试）和按工具分布的明细，用于支撑按量付费与额度升级。

- `GET /api/services/:id/stats` — 查询统计（owner key 鉴权）
- `GET /api/services/:id/calls` — 最近 50 条调用记录（时间/工具/来源/状态/耗时）
- 详情接口 `GET /api/services/:id` 也会附带 `stats`
- 统计存储在 `data/stats.json`，删除服务时一并清理
- 只统计真正发起的上游调用；未知工具 / 鉴权失败 / 配额阻断等不计数

## AI 客户端配置

生成后在结果页复制配置：

```json
{
  "mcpServers": {
    "my-api": {
      "url": "https://<your-domain>/api/mcp/my-api",
      "headers": { "X-Mcp-Key": "<API_KEY>" },
      "transport": "streamable-http"
    }
  }
}
```

端点同时挂在 `/mcp/:slug` 与 `/api/mcp/:slug`（等价）。鉴权头支持三种写法，任一通过即可：

1. `Authorization: Bearer <API_KEY>` — 标准写法，自托管首选
2. `X-Api-Key: <API_KEY>` — 通用备用
3. `X-Mcp-Key: <API_KEY>` — 托管平台逃生门：实测部分平台网关会注入自身 `Authorization` 并按名单剥离 `X-Api-Key`，此类环境请用 `/api/mcp/:slug` + `X-Mcp-Key`

## 存储

数据保存在应用内 `data/` 目录（平台原生支持），不涉及任何外部数据库：

- `data/services.json` — 服务元数据（含 owner 哈希、API Key 哈希）
- `data/stats.json` — 调用统计与记录（独立文件，不与密钥数据混写）
- `data/specs/<id>.json` — OpenAPI 定义原文

## License

MIT
