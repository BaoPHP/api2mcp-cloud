// 复制层：原样迁移 writeClipboard 的 isSecureContext 判断 + execCommand 降级。
// 明文 HTTP 非安全上下文下 navigator.clipboard 不可用，降级必须永久保留。

import { notify } from './notify.js';

export function writeClipboard(text) {
  return new Promise((resolve) => {
    try {
      if (window.isSecureContext && navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(
          () => resolve(true),
          () => fallback()
        );
        return;
      }
    } catch (e) { /* 落入降级 */ }
    fallback();

    function fallback() {
      try {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.top = '0';
        ta.style.left = '0';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.focus();
        ta.select();
        ta.setSelectionRange(0, ta.value.length);
        const ok = document.execCommand('copy');
        document.body.removeChild(ta);
        resolve(!!ok);
      } catch (e) { resolve(false); }
    }
  });
}

export async function copyWithToast(text) {
  const ok = await writeClipboard(text);
  notify(ok ? '已复制' : '复制失败，请手动选中', ok ? 'ok' : 'warn');
  return ok;
}
