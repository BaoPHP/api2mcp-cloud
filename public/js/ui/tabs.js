// Tab 导航：ARIA 属性由 router.js 的 renderRoute 激活；这里提供结构常量。

export const TAB_ITEMS = [
  { id: 'generate', label: '生成服务' },
  { id: 'mine', label: '我的 MCP 服务', countId: 'mineCount' },
  { id: 'market', label: 'MCP 市场', countId: 'marketCount' }
];

// 更新 tab 计数（count 是纯数字，经 String 转换即可）。
export function updateTabCount(id, count) {
  const node = document.getElementById(id);
  if (node) node.textContent = count == null ? '' : `(${count})`;
}
