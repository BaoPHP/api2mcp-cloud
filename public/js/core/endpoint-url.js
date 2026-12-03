// MCP 端点 URL 单一构造处。
// 关键：WorkBuddy Sites 网关有 sharecode 门禁，不带 ?sharecode= 的请求会被 403 拦截。
// 所有对外展示/复制的配置 URL 都必须带上当前页面的 sharecode（若存在）。

let cachedSharecode;

export function getSharecode() {
  if (cachedSharecode !== undefined) return cachedSharecode;
  try {
    cachedSharecode = new URLSearchParams(location.search).get('sharecode') || '';
  } catch {
    cachedSharecode = '';
  }
  return cachedSharecode;
}

// 生成带门禁参数的 MCP 端点 URL（仅相对同源部署有意义）。
export function mcpEndpointUrl(slug) {
  const base = location.origin + '/api/mcp/' + encodeURIComponent(slug);
  const sc = getSharecode();
  return sc ? base + '?sharecode=' + encodeURIComponent(sc) : base;
}
