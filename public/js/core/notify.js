// 反馈层：toast 浮层 / 全局内联消息。密钥对话框在 ui/secret-dialog.js，由 app.js 直接引入。

import { $, el } from './dom.js';

let toastTimer = null;

// 停留时长按语义分级：错误需要更长阅读时间（长表单底部点击时尤其重要）。
const TOAST_MS = { ok: 2000, warn: 4500, err: 6500 };

export function notify(message, type = 'ok') {
  const t = $('toast');
  if (!t) return;
  // 优先写入专用文本节点（支持独立的关闭按钮）；旧 DOM 无该节点时回退到整节点文本。
  const textNode = $('toastText');
  if (textNode) textNode.textContent = message;
  else t.textContent = message;
  t.dataset.type = type;
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), TOAST_MS[type] || TOAST_MS.ok);
}

// 关闭按钮与点击浮层本身都可关闭，避免长消息遮挡内容。只在首次调用时绑定。
let toastCloseBound = false;
function bindToastClose() {
  if (toastCloseBound) return;
  const t = $('toast');
  const close = $('toastClose');
  if (!t) return;
  toastCloseBound = true;
  t.addEventListener('click', () => t.classList.remove('show'));
  if (close) close.addEventListener('click', (e) => { e.stopPropagation(); t.classList.remove('show'); });
}

// 全局消息条：顶部内联保留完整上下文，同时弹 toast 保证任何滚动位置都即时可见。
export function showMsg(message, type = 'err') {
  const m = $('msg');
  if (m) {
    m.textContent = message;
    m.className = 'msg';
    m.classList.add(type);
    m.hidden = false;
  }
  bindToastClose();
  notify(message, type);
}

export function clearMsg() {
  const m = $('msg');
  if (!m) return;
  m.hidden = true;
  m.textContent = '';
  m.className = 'msg';
}

// 在指定容器内渲染错误态（列表级错误，不再静默吞掉）。
export function showInlineError(container, message, retryLabel, onRetry) {
  if (!container) return;
  container.replaceChildren(
    el('div', { class: 'state state--error', role: 'alert' }, [
      el('p', { class: 'state__desc', text: message }),
      retryLabel && onRetry
        ? el('button', {
            class: 'btn btn--sm', type: 'button', text: retryLabel,
            onclick: onRetry
          })
        : null
    ])
  );
}
