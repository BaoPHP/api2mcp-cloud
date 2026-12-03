// 工具列表组件：生成结果与详情共用。所有插值经 escapeHtml，method 走白名单。

import { escapeHtml, $$ } from '../core/dom.js';

const HTTP_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options'];
export const methodClass = (m) => {
  const v = String(m == null ? '' : m).toLowerCase();
  return HTTP_METHODS.includes(v) ? v : 'get';
};

export function renderToolList(tools, { emptyText = '暂无工具', onPick = false } = {}) {
  const list = Array.isArray(tools) ? tools : [];
  if (!list.length) return `<p class="state__desc">${escapeHtml(emptyText)}</p>`;
  return `<ul class="tool-list">${list.map((t) => {
    const name = escapeHtml(t.name);
    const cls = methodClass(t.method);
    return `<li class="tool-item">
      <span class="tool-item__method tool-item__method--${cls}">${escapeHtml(t.method)}</span>
      <span class="tool-item__name${onPick ? ' is-selectable' : ''}"${onPick
        ? ` data-action="pick-tool" data-tool="${name}" title="点击装入测试器" tabindex="0" role="button"`
        : ''}>${name}</span>
      <span class="tool-item__desc">${escapeHtml(t.path)}</span>
    </li>`;
  }).join('')}</ul>`;
}

// 键盘可达：Enter/Space 触发 pick-tool（点击由全局委托处理）。
export function initToolListKeyboard(root) {
  if (!root) return;
  root.addEventListener('keydown', (e) => {
    const node = e.target.closest('[data-action="pick-tool"]');
    if (!node || (e.key !== 'Enter' && e.key !== ' ')) return;
    e.preventDefault();
    node.click();
  });
}

// 从 data-tool 读取工具名（值已转义在属性里，dataset 读取时浏览器已解码）。
export function findToolByName(tools, name) {
  return (tools || []).find((t) => t.name === name) || null;
}

export function allToolPickers(root) {
  return $$('[data-action="pick-tool"]', root);
}
