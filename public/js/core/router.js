// Hash 路由：URL hash 是唯一真源；tab 用 [data-tab] + ARIA，视图用 [data-view] + hidden。

import { $$ } from './dom.js';
import { getState, setState } from './store.js';

export const TABS = ['generate', 'mine', 'market'];

let onTabChange = () => {};

export function initRouter(handler) {
  if (typeof handler === 'function') onTabChange = handler;
  window.addEventListener('hashchange', renderRoute);

  // 统一事件委托：tab 点击只改 hash，由 hashchange 驱动渲染（不直接切视图）。
  document.addEventListener('click', (e) => {
    const tab = e.target.closest('[data-tab]');
    if (!tab) return;
    e.preventDefault();
    location.hash = '#/' + tab.dataset.tab;
  });

  renderRoute();
}

export function renderRoute() {
  const name = (location.hash.match(/^#\/(\w+)/) || [])[1];
  const tab = TABS.includes(name) ? name : 'generate';
  const previous = getState().activeTab;
  setState({ activeTab: tab });

  $$('[data-tab]').forEach((node) => {
    const active = node.dataset.tab === tab;
    node.classList.toggle('is-active', active);
    node.setAttribute('aria-selected', String(active));
    node.tabIndex = active ? 0 : -1;
  });

  $$('[data-view]').forEach((node) => {
    node.hidden = node.dataset.view !== tab;
  });

  // 数据加载由 app.js 编排；首次进入或切换 tab 时触发。
  onTabChange(tab, previous);
}
