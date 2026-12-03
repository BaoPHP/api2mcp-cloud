// 自定义确认对话框：替代原生 confirm()。Promise 风格，resolve(true=确认 / false=取消)。
// 复用 .secret-backdrop 遮罩；ESC / 点遮罩 / 取消按钮均 resolve(false)。

import { el } from '../core/dom.js';

let active = null;

export function confirmDialog({ title = '请确认', message = '', confirmText = '确定', cancelText = '取消', danger = false } = {}) {
  closeConfirm(); // 同时只存在一个
  return new Promise((resolve) => {
    const done = (val) => {
      cleanup();
      resolve(val);
    };

    const dialog = el('div', { class: 'confirm-dialog', role: 'alertdialog', 'aria-modal': 'true', 'aria-labelledby': 'confirmDialogTitle' }, [
      el('h3', { id: 'confirmDialogTitle', text: title }),
      el('p', { class: 'confirm-dialog__msg', text: message }),
      el('div', { class: 'confirm-dialog__actions' }, [
        el('button', { class: 'btn btn--sm', type: 'button', text: cancelText, onclick: () => done(false) }),
        el('button', {
          class: 'btn btn--sm ' + (danger ? 'btn--danger' : 'btn--primary'),
          type: 'button', text: confirmText,
          onclick: () => done(true)
        })
      ])
    ]);

    const backdrop = el('div', { class: 'secret-backdrop', role: 'presentation' }, [dialog]);
    backdrop.addEventListener('click', (e) => { if (e.target === backdrop) done(false); });

    const onKey = (e) => { if (e.key === 'Escape') done(false); };
    document.addEventListener('keydown', onKey);

    function cleanup() {
      document.removeEventListener('keydown', onKey);
      backdrop.remove();
      if (active && active.backdrop === backdrop) active = null;
    }

    document.body.appendChild(backdrop);
    active = { backdrop, cleanup };
    // 聚焦取消按钮：危险操作默认落在"不做"上，回车误触更安全。
    setTimeout(() => dialog.querySelector('.btn').focus(), 0);
  });
}

export function closeConfirm() {
  if (!active) return;
  active.cleanup();
  active = null;
}
