// 反馈层：toast / 全局内联消息。密钥对话框在 ui/secret-dialog.js，由 app.js 直接引入。

import { $, el } from './dom.js';

let toastTimer = null;

export function notify(message, type = 'ok') {
  const t = $('toast');
  if (!t) return;
  t.textContent = message;
  t.dataset.type = type;
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), 2000);
}

// 全局消息条：取代旧版 .msg.show 的双机制，统一用 hidden 属性。
export function showMsg(message, type = 'err') {
  const m = $('msg');
  if (!m) return;
  m.textContent = message;
  m.className = 'msg';
  m.classList.add(type);
  m.hidden = false;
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
