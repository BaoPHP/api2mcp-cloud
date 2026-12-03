// 市场视图：目录卡片 + 安装入口。所有插值经 escapeHtml，id/slug 只放 opaque 值。

import { $, escapeHtml } from '../core/dom.js';
import { api } from '../core/api.js';
import { getState, setState } from '../core/store.js';
import { stateBox } from './states.js';
import { updateTabCount } from './tabs.js';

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
    renderMarketList(list);
  } catch (e) {
    setState({ loading: { ...getState().loading, market: false }, errors: { ...getState().errors, market: e.message } });
    if (host) host.innerHTML = stateBox.error('加载市场失败：' + e.message, stateBox.retryButton('reload-market', '重试'));
  }
}

function renderMarketList(list) {
  const host = $('marketList');
  if (!host) return;
  if (!list.length) {
    host.innerHTML = stateBox.empty('市场还是空的', '在「我的 MCP 服务」里把自己的 Server 发布到市场，让其他人一键安装。',
      '<button class="btn btn--sm" type="button" data-tab="mine">去我的服务</button>');
    return;
  }
  host.innerHTML = list.map((s) => renderMarketCard(s)).join('');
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
        <div class="market-card__name">${escapeHtml(s.name)}<span class="badge badge--warn">只读</span></div>
        ${s.description ? `<p class="market-card__desc">${escapeHtml(s.description)}</p>` : ''}
        <div class="market-card__tools">${toolNames ? '工具：' + toolNames + more : '暂无只读工具'}</div>
        <div class="market-card__meta">发布于 ${escapeHtml(published)} · ${escapeHtml(String(s.toolCount))} 个只读工具 · <code>${escapeHtml(s.endpointPath)}</code></div>
      </div>
      <button class="btn btn--primary btn--sm" type="button" data-action="install"
              data-slug="${escapeHtml(s.slug)}" aria-label="安装 ${escapeHtml(s.name)}">一键安装</button>
    </div>
  </div>`;
}
