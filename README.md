# api2mcp Cloud

把任意 OpenAPI 3.x 服务变成**可被 AI 智能体远程调用**的 MCP Server。

这是 [api2mcp](https://github.com/BaoPHP/api2mcp) 的在线版：本地版生成独立 `server.js`，Cloud 版直接给你一个托管 endpoint，无需安装 Node.js。

## 核心能力

- **在线生成**：粘贴 OpenAPI JSON → 得到 `/mcp/:slug` 端点
- **标准协议**：MCP Streamable HTTP（`initialize` / `tools/list` / `tools/call`），主流 AI 客户端可直连
- **默认只读**：只暴露 GET/HEAD/OPTIONS，写操作需显式开启
- **密钥安全**：每个端点独立 API Key，服务端只存 SHA-256 哈希，明文仅创建/重置时展示一次
- **用户隔离**：owner key 存浏览器本地，管理 API 按 owner 哈希隔离
- **真实调用能力**：上游鉴权头、超时、5xx/429 指数退避、结构化错误解析
- **零依赖**：仅用 Node 内置模块，单进程提供管理界面 + API + MCP 端点

## 免费额度

每个工作区 3 个 MCP Server。这是为后续付费订阅预留的商业化边界。

## 本地运行

```bash
node server.js
# 默认监听 3000，可用 PORT 环境变量覆盖
```

打开 `http://localhost:3000`。

## 测试

```bash
node test/smoke.js   # 53 项端到端测试
```

覆盖：生成、鉴权隔离、MCP 握手、tools/list、真实 HTTP 调用、**在线测试 API**、**调用统计**、密钥不落盘、密钥轮换、删除、额度、UTF-8 校验。

## 调用统计

每个服务记录累计调用次数、成功/失败、平均耗时、最近调用时间，以及按来源（MCP 端点 / 在线测试）和按工具分布的明细，用于支撑按量付费与额度升级。

- `GET /api/services/:id/stats` — 查询统计（owner key 鉴权）
- 详情接口 `GET /api/services/:id` 也会附带 `stats`
- 统计存储在 `data/stats.json`，删除服务时一并清理
- 只统计真正发起的上游调用；未知工具 / 鉴权失败等不计数

## AI 客户端配置

生成后在结果页复制配置：

```json
{
  "mcpServers": {
    "my-api": {
      "url": "https://<your-domain>/mcp/my-api",
      "headers": { "Authorization": "Bearer <API_KEY>" },
      "transport": "streamable-http"
    }
  }
}
```

## 存储

数据保存在应用内 `data/` 目录（平台原生支持），不涉及任何外部数据库：

- `data/services.json` — 服务元数据（含 owner 哈希、API Key 哈希）
- `data/specs/<id>.json` — OpenAPI 定义原文

## License

MIT
