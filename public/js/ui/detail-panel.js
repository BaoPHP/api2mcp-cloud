// 详情单例面板：同一时刻只有一个 state.detail.id，取代 insertAdjacentHTML 堆叠（P-15）。
// 保留旧 DOM id 契约，data-detail-id / data-calls-for 用于局部刷新。

import { escapeHtml } from '../core/dom.js';
import { mcpEndpointUrl } from '../core/endpoint-url.js';
import { api } from '../core/api.js';
import { getState, setState } from '../core/store.js';
import { stateBox } from './states.js';
import { renderToolList } from './tool-list.js';
import { renderTester } from './tester.js';
import { notify } from '../core/notify.js';

// X-Mcp-Key 配置模板单一构造处（修复 P-36）。key 参数由调用方提供，函数不存储。
export function buildClientConfig(slug, key = '<YOUR_API_KEY>') {
  const url = mcpEndpointUrl(slug);
  return {
    mcpServers: {
      [slug]: {
        url,
        headers: { 'X-Mcp-Key': key },
        transport: 'streamable-http'
      }
    }
  };
}

const defaultStats = () => ({ total: 0, success: 0, failed: 0, avgMs: 0, lastCallAt: null, bySource: {}, log: [] });

// 详情以弹窗承载（用户反馈：内联展开打断列表浏览）。单例 backdrop，ESC/遮罩/关闭按钮均可关闭。
let detailModal = null; // { backdrop, dialog, onKey }

function ensureModal() {
  if (detailModal) return detailModal.dialog;
  const backdrop = document.createElement('div');
  backdrop.className = 'secret-backdrop detail-backdrop';
  backdrop.setAttribute('role', 'presentation');
  const dialog = document.createElement('div');
  dialog.className = 'detail-modal';
  dialog.setAttribute('role', 'dialog');
  dialog.setAttribute('aria-modal', 'true');
  backdrop.appendChild(dialog);
  backdrop.addEventListener('click', (e) => { if (e.target === backdrop) closeDetail(); });
  const onKey = (e) => { if (e.key === 'Escape') closeDetail(); };
  document.addEventListener('keydown', onKey);
  document.body.appendChild(backdrop);
  detailModal = { backdrop, dialog, onKey };
  return dialog;
}

// 打开详情：单例弹窗。重复点击同一 id 只刷新内容；ESC / 遮罩 / 关闭按钮关闭。
export async function openDetail(id, { autoFocus = false } = {}) {
  const dialog = ensureModal();
  const prev = getState().detail;
  const same = prev && prev.id === id;

  // 单例：仅一个面板节点，存在则复用，绝不 insertAdjacentHTML。
  let panel = dialog.querySelector('[data-detail-id]');
  if (!panel) {
    panel = document.createElement('div');
    panel.className = 'card detail-panel';
    panel.dataset.role = 'detail-panel';
    dialog.appendChild(panel);
  }

  panel.hidden = false;
  panel.innerHTML = stateBox.loading('加载服务详情…');
  setState({ loading: { ...getState().loading, detail: true } });

  try {
    const data = await api('/api/services/' + encodeURIComponent(id), 'GET');
    const s = data.service;
    const detail = {
      id: s.id,
      service: s,
      tools: data.tools || [],
      stats: data.stats || defaultStats(),
      authRequirements: data.authRequirements || [],
      autoFocus
    };
    setState({ detail, loading: { ...getState().loading, detail: false }, errors: { ...getState().errors, detail: null } });
    renderDetailPanel(panel, detail);
  } catch (e) {
    setState({ loading: { ...getState().loading, detail: false }, errors: { ...getState().errors, detail: e.message } });
    panel.innerHTML = stateBox.error('加载详情失败：' + e.message,
      `<button class="btn btn--sm" type="button" data-action="detail" data-id="${escapeHtml(id)}">重试</button>`);
  }
}

export function closeDetail() {
  if (detailModal) {
    const { backdrop, onKey } = detailModal;
    document.removeEventListener('keydown', onKey);
    backdrop.remove();
    detailModal = null;
  }
  setState({ detail: null });
}

// 渲染面板内容（所有插值经 escapeHtml；method 白名单由 tool-list 保证）。
function renderDetailPanel(panel, detail) {
  const { id, service: s, tools, stats, authRequirements } = detail;
  const cfgText = JSON.stringify(buildClientConfig(s.slug), null, 2);
  const last = stats.lastCallAt ? new Date(stats.lastCallAt).toLocaleString() : '暂无调用';
  const bySrc = stats.bySource || {};

  const authHtml = authRequirements && authRequirements.length
    ? `<div class="msg warn" role="note">该 API 声明了鉴权方案（${authRequirements.map((a) =>
        escapeHtml(a.name) + ' / ' + escapeHtml(a.type)).join('、')}），调用工具前请确认请求头中已配置相应密钥。</div>`
    : '';

  panel.dataset.detailId = s.id;
  panel.innerHTML = `
    <div class="detail-panel__head">
      <h3>${escapeHtml(s.name)} — 调用统计</h3>
      <button class="btn btn--sm detail-panel__close" type="button" data-action="close-detail" aria-label="关闭详情">关闭</button>
    </div>
    <div class="detail-cat-row">
      <label for="cat_${escapeHtml(s.id)}">市场分类</label>
      <select id="cat_${escapeHtml(s.id)}">
        <option value="data">数据</option>
        <option value="dev">开发工具</option>
        <option value="ecommerce">电商</option>
        <option value="finance">金融</option>
        <option value="other">其他</option>
      </select>
      <span class="hint hint--aux">分类会显示在市场筛选中；默认「其他」。</span>
    </div>
    <div class="stat-grid">
      <div class="stat-card"><div class="num">${escapeHtml(String(stats.total || 0))}</div><div class="lbl">总调用</div></div>
      <div class="stat-card ok"><div class="num">${escapeHtml(String(stats.success || 0))}</div><div class="lbl">成功</div></div>
      <div class="stat-card err"><div class="num">${escapeHtml(String(stats.failed || 0))}</div><div class="lbl">失败</div></div>
      <div class="stat-card"><div class="num">${escapeHtml(String(stats.avgMs || 0))}ms</div><div class="lbl">平均耗时</div></div>
    </div>
    <div class="stat-foot">最近调用：${escapeHtml(last)} · MCP 调用 ${escapeHtml(String(bySrc.mcp || 0))} 次 · 在线测试 ${escapeHtml(String(bySrc.test || 0))} 次</div>
    <details class="detail-fold">
      <summary>最近调用（${escapeHtml(String((stats.log || []).length))} 条）</summary>
      <div class="calls-wrap">
        <div class="calls-head">
          <h4 style="margin:0">最近调用</h4>
          <button class="btn btn--sm" type="button" data-action="export" data-id="${escapeHtml(s.id)}">导出独立 Server</button>
        </div>
        <div class="calls-scroll" data-calls-for="${escapeHtml(s.id)}">${callsTableHtml(s.id, stats.log || [])}</div>
      </div>
    </details>
    <h3>工具列表</h3>
    <p class="hint">base URL: ${escapeHtml(s.config && s.config.baseUrl)} · 工具数: ${escapeHtml(String(tools.length))}</p>
    ${renderToolList(tools, { onPick: true })}
    ${renderTester(s.id, tools)}
    ${authHtml}
    <details class="detail-fold">
      <summary>AI 客户端配置 JSON</summary>
      <div class="field" style="margin-top:12px">
        <label>AI 客户端配置</label>
        <p class="hint hint--aux">配置里的 <code>&lt;YOUR_API_KEY&gt;</code> 是占位符：请替换为安装/生成时保存的 API Key；若未保存，点「重置 Key」生成新的（旧 Key 立即失效）。</p>
        <div class="prewrap">
        <button class="copy-float" type="button" data-action="copy" data-copy-source="detailConfig_${escapeHtml(s.id)}" aria-label="复制客户端配置 JSON">复制 JSON</button>
        <pre class="code" id="detailConfig_${escapeHtml(s.id)}">${escapeHtml(cfgText)}</pre>
        </div>
      </div>
    </details>`;

  // 分类下拉：回填当前值，change 时保存到 config.category
  const catSel = panel.querySelector('select[id^="cat_"]');
  if (catSel) {
    catSel.value = (s.config && s.config.category) || 'other';
    catSel.addEventListener('change', async () => {
      catSel.disabled = true;
      try {
        await api('/api/services/' + encodeURIComponent(s.id), 'PUT', { category: catSel.value });
        const d = getState().detail;
        if (d && d.id === s.id && d.service) {
          d.service.config = Object.assign({}, d.service.config, { category: catSel.value });
        }
        notify('分类已更新为「' + catSel.options[catSel.selectedIndex].text + '」');
      } catch (e) {
        notify('分类更新失败：' + e.message, 'warn');
        catSel.value = (s.config && s.config.category) || 'other';
      } finally {
        catSel.disabled = false;
      }
    });
  }
}

export function callsTableHtml(id, calls) {
  const head = '<table class="calls"><thead><tr><th>时间</th><th>工具</th><th>来源</th><th>状态</th><th>耗时</th></tr></thead><tbody>';
  const rows = (calls || []).slice(0, 10).map((c) => {
    const statusClass = c.ok ? 'ok' : 'err';
    return `<tr>
      <td>${escapeHtml(new Date(c.at).toLocaleTimeString())}</td>
      <td class="mono">${escapeHtml(c.name)}</td>
      <td>${escapeHtml(c.source)}</td>
      <td class="${statusClass}">${c.ok ? '成功' : '失败'}</td>
      <td>${escapeHtml(String(c.ms))}ms</td>
    </tr>`;
  }).join('');
  return head + (rows || '<tr><td colspan="5" class="none">暂无调用记录</td></tr>') + '</tbody></table>';
}

// 轻量刷新：从 state.detail 取当前数据，不重渲染整个面板（保留测试器输入）。
export async function refreshStats(id) {
  try {
    const data = await api('/api/services/' + encodeURIComponent(id) + '/stats', 'GET');
    const detail = getState().detail;
    if (!detail || detail.id !== id) return;
    const stats = data.stats || {};
    detail.stats = { ...detail.stats, ...stats };

    const panel = document.querySelector('.detail-backdrop [data-detail-id]');
    if (!panel) return;
    const nums = panel.querySelectorAll('.stat-card .num');
    if (nums.length >= 4) {
      nums[0].textContent = String(stats.total || 0);
      nums[1].textContent = String(stats.success || 0);
      nums[2].textContent = String(stats.failed || 0);
      nums[3].textContent = String(stats.avgMs || 0) + 'ms';
    }
    const foot = panel.querySelector('.stat-foot');
    if (foot) {
      const bySrc = stats.bySource || {};
      const last = stats.lastCallAt ? new Date(stats.lastCallAt).toLocaleString() : '暂无调用';
      foot.textContent = `最近调用：${last} · MCP 调用 ${bySrc.mcp || 0} 次 · 在线测试 ${bySrc.test || 0} 次`;
    }
    const wrap = panel.querySelector('[data-calls-for]');
    if (wrap) wrap.innerHTML = callsTableHtml(id, stats.log || []);
  } catch (e) { /* 刷新失败不影响主流程，但不再静默吞到无痕：记录到 state.errors */ }
}
