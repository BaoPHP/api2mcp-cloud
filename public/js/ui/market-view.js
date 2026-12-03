// 市场视图：筛选栏（搜索 + 分类）+ 网格卡片。所有插值经 escapeHtml，id/slug 只放 opaque 值。

import { $, escapeHtml } from '../core/dom.js';
import { api } from '../core/api.js';
import { getState, setState } from '../core/store.js';
import { stateBox } from './states.js';
import { updateTabCount } from './tabs.js';

// 分类 key -> 展示名（与 lib/store.js 的 MARKET_CATEGORIES 白名单对应）。
const CATEGORY_LABELS = {
  data: '数据',
  dev: '开发工具',
  ecommerce: '电商',
  finance: '金融',
  other: '其他'
};
const labelOf = (key) => CATEGORY_LABELS[key] || '其他';

export async function loadMarket() {
  const s = getState();
  if (s.loading.market) return;
  setState({ loading: { ...s.loading, market: true }, errors: { ...s.errors, market: null } });
  const host = $('marketList');
  if (host) host.innerHTML = stateBox.loading('加载市场目录…');

  try {
    const data = await api('/api/market', 'GET');
    const list = data.services || [];
    setState({ market: list, loading: { ...getState().loading, market: false } });
    updateTabCount('marketCount', list.length);
    renderMarketView(list);
  } catch (e) {
    setState({ loading: { ...getState().loading, market: false }, errors: { ...getState().errors, market: e.message } });
    if (host) host.innerHTML = stateBox.error('加载市场失败：' + e.message, stateBox.retryButton('reload-market', '重试'));
  }
}

// ---- 筛选状态（视图局部：输入不进全局 store，避免高频 setState）----
let filter = { q: '', category: 'all' };

function applyFilter(list) {
  const q = filter.q.trim().toLowerCase();
  return list.filter((s) => {
    if (filter.category !== 'all' && (s.category || 'other') !== filter.category) return false;
    if (!q) return true;
    const hay = [s.name, s.description, (s.toolNames || []).join(' '), s.slug].join(' ').toLowerCase();
    return hay.includes(q);
  });
}

function renderMarketView(list) {
  const host = $('marketList');
  if (!host) return;
  if (!list.length) {
    host.innerHTML = stateBox.empty('市场还是空的', '在「我的 MCP 服务」里把自己的 Server 发布到市场，让其他人一键安装。',
      '<button class="btn btn--sm" type="button" data-tab="mine">去我的服务</button>');
    return;
  }

  const cats = ['all'].concat(Array.from(new Set(list.map((s) => s.category || 'other'))));
  const chips = cats.map((c) => `<button class="cat-chip${filter.category === c ? ' is-active' : ''}" type="button"
    data-cat="${escapeHtml(c)}" aria-pressed="${filter.category === c}">${c === 'all' ? '全部' : labelOf(c)}</button>`).join('');

  const shown = applyFilter(list);

  host.innerHTML = `
    <div class="market-toolbar">
      <div class="market-search">
        <input type="search" id="marketSearch" placeholder="搜索名称、描述或工具…" value="${escapeHtml(filter.q)}" aria-label="搜索市场">
      </div>
      <div class="cat-chips" role="group" aria-label="按分类筛选">${chips}</div>
    </div>
    <p class="market-count">共 ${escapeHtml(String(shown.length))} 个${filter.category !== 'all' ? ' · ' + escapeHtml(labelOf(filter.category)) : ''}</p>
    ${shown.length
      ? `<div class="market-grid">${shown.map((s) => renderMarketCard(s)).join('')}</div>`
      : stateBox.empty('没有匹配的结果', '换个关键词或分类试试。')}
  `;

  bindToolbar(host, list);
}

// 输入时只重渲染网格与计数（保留输入框焦点），分类切换整体重渲染。
function bindToolbar(host, list) {
  const search = $('marketSearch');
  if (search) {
    search.addEventListener('input', () => {
      filter.q = search.value;
      const shown = applyFilter(list);
      const count = host.querySelector('.market-count');
      if (count) count.textContent = '共 ' + shown.length + ' 个' + (filter.category !== 'all' ? ' · ' + labelOf(filter.category) : '');
      const grid = host.querySelector('.market-grid');
      if (shown.length) {
        if (grid) grid.innerHTML = shown.map((s) => renderMarketCard(s)).join('');
        else renderMarketView(list); // 从空态恢复
      } else if (grid) {
        grid.outerHTML = stateBox.empty('没有匹配的结果', '换个关键词或分类试试。');
      }
    });
    search.addEventListener('keydown', (e) => { if (e.key === 'Enter') e.preventDefault(); });
  }
  host.querySelectorAll('.cat-chip').forEach((chip) => {
    chip.addEventListener('click', () => {
      filter.category = chip.dataset.cat || 'all';
      renderMarketView(list);
    });
  });
}

export function renderMarketCard(s) {
  const toolNames = s.toolNames && s.toolNames.length
    ? s.toolNames.slice(0, 6).map((n) => '<code>' + String(n).replace(/[&<>"']/g, (c) => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
      })[c]) + '</code>').join('')
    : '';
  const more = s.toolCount > 6 ? '<span class="market-more">+' + (s.toolCount - 6) + '</span>' : '';
  const published = String(s.publishedAt || '').slice(0, 10);
  const initial = String(s.name || 'A').trim().charAt(0).toUpperCase();
  return `<div class="card market-card">
    <div class="market-card__head">
      <span class="market-card__logo" aria-hidden="true">${escapeHtml(initial)}</span>
      <div class="market-card__body">
        <div class="market-card__name">${escapeHtml(s.name)}<span class="badge">${escapeHtml(labelOf(s.category))}</span><span class="badge badge--warn">只读</span></div>
        ${s.description ? `<p class="market-card__desc">${escapeHtml(s.description)}</p>` : ''}
        <div class="market-card__tools">${toolNames ? toolNames + more : '暂无只读工具'}</div>
        <div class="market-card__meta">发布于 ${escapeHtml(published)} · ${escapeHtml(String(s.toolCount))} 个工具 · <code>${escapeHtml(s.endpointPath)}</code></div>
      </div>
      <button class="btn btn--primary btn--sm" type="button" data-action="install"
              data-slug="${escapeHtml(s.slug)}" aria-label="安装 ${escapeHtml(s.name)}">一键安装</button>
    </div>
  </div>`;
}
