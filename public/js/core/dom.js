// DOM 工具：$ / $$ / el / escapeHtml / withButtonLoading

export const $ = (id) => document.getElementById(id);
export const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

// 创建元素并设置属性 / 文本；children 可为节点或节点数组。
export function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') node.className = v;
    else if (k === 'text') node.textContent = v;
    else if (k === 'html') node.innerHTML = v; // 仅调用方保证内容安全时使用
    else if (k === 'hidden') node.hidden = !!v;
    else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? '' : String(v));
  }
  const list = Array.isArray(children) ? children : [children];
  for (const c of list) {
    if (c == null || c === false) continue;
    node.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
  }
  return node;
}

// 所有进入 innerHTML 的插值都必须经过这里。
export function escapeHtml(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  })[c]);
}

// 统一按钮 loading：进入时禁用并显示 spinner，离开时恢复原状。
export async function withButtonLoading(btn, label, task) {
  if (!btn) return task();
  const html = btn.innerHTML;
  const wasDisabled = btn.disabled;
  btn.disabled = true;
  btn.innerHTML = `<span class="spinner" aria-hidden="true"></span> ${escapeHtml(label)}`;
  try {
    return await task();
  } finally {
    btn.disabled = wasDisabled;
    btn.innerHTML = html;
  }
}
