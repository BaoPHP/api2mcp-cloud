// 一次性密钥展示对话框：替代 alert / prompt。
// 安全红线：key 只在对话框文本节点出现；不进 store、不进 localStorage、不进 data-*。
// 关闭时清空文本节点并移除 DOM 节点。

import { el } from '../core/dom.js';
import { copyWithToast } from '../core/clipboard.js';

const SECRET_NOTE = 'API Key 仅显示这一次，请立即保存。丢失后可在「我的 MCP 服务」中重置；服务端只保存哈希，不保存明文。';
const UPSTREAM_NOTE = '上游鉴权头未复制，需自行配置后再调用。';

let activeDialog = null;

export function showSecret({ title = '新的 API Key', key, note = '', onClose } = {}) {
  closeSecret(); // 同时只存在一个对话框

  const keyNode = el('div', { class: 'secret-dialog__key' });
  keyNode.textContent = String(key == null ? '' : key); // 纯文本，不进任何属性

  const noteNode = el('p', { class: 'secret-dialog__note' });
  noteNode.textContent = SECRET_NOTE + (note ? ' ' + note : '');

  const dialog = el('div', {
    class: 'secret-dialog',
    role: 'dialog',
    'aria-modal': 'true',
    'aria-labelledby': 'secretDialogTitle'
  }, [
    el('h3', { id: 'secretDialogTitle', text: title }),
    keyNode,
    noteNode,
    el('div', { class: 'secret-dialog__actions' }, [
      el('button', {
        class: 'btn btn--sm', type: 'button',
        'aria-label': '复制 API Key',
        onclick: () => copyWithToast(keyNode.textContent)
      }, ['复制']),
      el('button', {
        class: 'btn btn--sm btn--primary', type: 'button',
        onclick: () => closeSecret()
      }, ['我已保存，关闭'])
    ])
  ]);

  const backdrop = el('div', { class: 'secret-backdrop', role: 'presentation' }, [dialog]);
  backdrop.addEventListener('click', (e) => {
    if (e.target === backdrop) closeSecret(); // 点遮罩也能关闭
  });
  document.body.appendChild(backdrop);
  activeDialog = { backdrop, keyNode, onClose };

  dialog.querySelector('.btn--primary').focus();
  const onKey = (e) => {
    if (e.key === 'Escape' && activeDialog && activeDialog.backdrop === backdrop) closeSecret();
  };
  document.addEventListener('keydown', onKey, { once: false });
  activeDialog.onKey = onKey;
  return backdrop;
}

export function closeSecret() {
  if (!activeDialog) return;
  const { backdrop, keyNode, onClose, onKey } = activeDialog;
  activeDialog = null;
  if (onKey) document.removeEventListener('keydown', onKey);
  keyNode.textContent = ''; // 清除明文
  backdrop.remove();
  if (typeof onClose === 'function') onClose();
}

export const SECRET_NOTES = { UPSTREAM_NOTE };
