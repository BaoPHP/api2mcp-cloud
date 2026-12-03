// 三态统一模板：loading / empty / error。所有插值经 escapeHtml。

import { escapeHtml } from '../core/dom.js';

export const stateBox = {
  loading(label = '加载中…') {
    return `<div class="state state--loading" role="status"><span class="spinner" aria-hidden="true"></span>${escapeHtml(label)}</div>`;
  },
  empty(title, desc, action = '') {
    return `<div class="state state--empty">
      <p class="state__title">${escapeHtml(title)}</p>
      <p class="state__desc">${escapeHtml(desc)}</p>
      ${action}
    </div>`;
  },
  error(message, retry = '') {
    return `<div class="state state--error" role="alert"><p class="state__desc">${escapeHtml(message)}</p>${retry}</div>`;
  },
  retryButton(action, label = '重试') {
    return `<button class="btn btn--sm" type="button" data-action="${escapeHtml(action)}">${escapeHtml(label)}</button>`;
  }
};
