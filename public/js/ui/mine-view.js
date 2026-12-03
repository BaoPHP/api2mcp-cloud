// 我的服务视图：额度概览 + 服务卡列表。详情由 detail-panel.js 单例承载。

import { $, escapeHtml } from '../core/dom.js';
import { api } from '../core/api.js';
import { getState, setState } from '../core/store.js';
import { stateBox } from './states.js';
import { mcpEndpointUrl } from '../core/endpoint-url.js';
import { updateTabCount } from './tabs.js';

export async function loadServices() {
  const s = getState();
  if (s.loading.services) return;
  setState({ loading: { ...s.loading, services: true }, errors: { ...s.errors, services: null } });
  const host = $('svcList');
  if (host) host.innerHTML = stateBox.loading('加载服务列表…');

  try {
    const data = await api('/api/services', 'GET');
    const list = data.services || [];
    const quota = data.quota || {};
    setState({
      services: list,
      quota,
      loading: { ...getState().loading, services: false }
    });
    renderQuota(quota, list.length);
    updateTabCount('mineCount', list.length);
    renderServiceList(list);
  } catch (e) {
    setState({ loading: { ...getState().loading, services: false }, errors: { ...getState().errors, services: e.message } });
    if (host) host.innerHTML = stateBox.error('加载服务失败：' + e.message, stateBox.retryButton('reload-services', '重试'));
  }
}

function renderQuota(quota, fallbackCount) {
  const sq = quota.servers || 3;
  const used = quota.serversUsed != null ? quota.serversUsed : fallbackCount;
  $('quotaText').textContent = used + ' / ' + sq;
  $('quotaFill').style.width = Math.min(100, used / sq * 100) + '%';

  const cpm = quota.callsPerMonth;
  const cu = quota.callsUsed || 0;
  const fill = $('callFill');
  if (cpm > 0) {
    $('callText').textContent = cu + ' / ' + cpm;
    fill.style.width = Math.min(100, cu / cpm * 100) + '%';
    fill.classList.toggle('quota-fill--danger', cu >= cpm);
  } else {
    $('callText').textContent = cu + ' / 不限';
    fill.style.width = '0%';
    fill.classList.remove('quota-fill--danger');
  }
}

function renderServiceList(list) {
  const host = $('svcList');
  if (!host) return;
  if (!list.length) {
    host.innerHTML = stateBox.empty('还没有 MCP 服务', '切到「生成服务」，粘贴一份 OpenAPI spec 开始。',
      '<button class="btn btn--sm" type="button" data-tab="generate">去生成服务</button>');
    return;
  }
  const newId = getState().newServiceId;

  host.innerHTML = list.map((s) => {
    const url = mcpEndpointUrl(s.slug);
    const meths = s.config && s.config.allowWrite ? '读写' : '只读';
    const isNew = s.id === newId;
    return `<div class="svc${isNew ? ' is-new' : ''}" data-svc-card="${escapeHtml(s.id)}">
      <div class="svc-head">
        <div>
          <p class="svc-name">${escapeHtml(s.name)}</p>
          <div class="svc-meta">
            <span class="badge${meths === '读写' ? ' badge--warn' : ''}">${meths}</span>
            创建于 ${escapeHtml(String(s.createdAt).slice(0, 10))} · ${escapeHtml(s.slug)}
          </div>
        </div>
        <div class="svc-actions">
          <button class="btn btn--sm" type="button" data-action="detail" data-id="${escapeHtml(s.id)}">详情</button>
          <button class="btn btn--sm" type="button" data-action="publish"
                  data-id="${escapeHtml(s.id)}" data-published="${s.published ? '1' : '0'}"
                  aria-label="${s.published ? '取消发布到市场' : '发布到市场'}">${s.published ? '取消发布' : '发布到市场'}</button>
          <button class="btn btn--sm" type="button" data-action="rotate" data-id="${escapeHtml(s.id)}">重置 Key</button>
          <button class="btn btn--sm btn--danger" type="button" data-action="delete" data-id="${escapeHtml(s.id)}">删除</button>
        </div>
      </div>
      <div class="svc-url">
        <span class="val">${escapeHtml(url)}</span>
        <button class="btn btn--sm" type="button" data-action="copy" data-copy-value="${escapeHtml(url)}" aria-label="复制 MCP URL">复制</button>
      </div>
    </div>`;
  }).join('');
}
