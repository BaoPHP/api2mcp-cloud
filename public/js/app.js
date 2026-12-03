// 组装：初始化 store、ownerKey、路由、视图、统一事件委托与 action 表。

import { $, withButtonLoading } from './core/dom.js';
import { getState, setState } from './core/store.js';
import { api, apiBlob } from './core/api.js';
import { notify, showMsg, clearMsg } from './core/notify.js';
import { showSecret } from './ui/secret-dialog.js';
import { initRouter } from './core/router.js';
import { copyWithToast } from './core/clipboard.js';
import { initGenerateView } from './ui/generate-view.js';
import { loadServices } from './ui/mine-view.js';
import { loadMarket } from './ui/market-view.js';
import { openDetail, closeDetail, refreshStats } from './ui/detail-panel.js';
import { runTest, pickTool, copyFrom } from './ui/tester.js';
import { SECRET_NOTES } from './ui/secret-dialog.js';
import { confirmDialog } from './ui/confirm-dialog.js';
import { getChannel } from './core/channel.js';
import { restoreSessionToken, refreshAccount, renderAccountArea } from './ui/account-dialog.js';

const OWNER_KEY_STORAGE = 'api2mcp_cloud_owner_key';

function getOwnerKey() {
  try {
    let k = localStorage.getItem(OWNER_KEY_STORAGE);
    if (!k) {
      k = 'own_' + Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
      localStorage.setItem(OWNER_KEY_STORAGE, k);
    }
    return k;
  } catch (e) {
    return 'own_ephemeral_' + Math.random().toString(36).slice(2);
  }
}

// 路由切换后的数据加载编排（不放在 router.js 内）。
function onTabChange(tab) {
  clearMsg();
  if (tab === 'mine') loadServices();
  if (tab === 'market') loadMarket();
}

// ---- 业务动作 ----
let publishingNoteShown = false;

// G6：升级意愿登记。同一工作区只上报一次，状态仅在内存中，服务端限流兜底。
async function registerUpgradeIntent(btn) {
  const st = getState().upgradeIntent;
  if (st.status === 'loading' || st.registered) return;
  const original = btn ? btn.textContent : '';
  setState({ upgradeIntent: { status: 'loading', registered: false } });
  if (btn) { btn.disabled = true; btn.textContent = '提交中…'; }
  try {
    await api('/api/events', 'POST', { type: 'upgrade_intent', src: getChannel() });
    setState({ upgradeIntent: { status: 'registered', registered: true } });
    if (btn) {
      btn.disabled = true;
      btn.textContent = '已登记';
      btn.setAttribute('aria-label', '升级需求已登记');
    }
    notify('已登记你的扩容需求，额度提升通道开放后会优先通知');
  } catch (e) {
    setState({ upgradeIntent: { status: 'idle', registered: false } });
    if (btn) { btn.disabled = false; btn.textContent = original; }
    showMsg('登记失败：' + e.message, 'err');
  }
}

async function togglePublish(id, el) {
  const willPublish = el.dataset.published !== '1';
  if (!willPublish && !(await confirmDialog({
    title: '取消发布',
    message: '取消后其他人将无法再从市场安装此 Server（已安装的不受影响）。',
    confirmText: '取消发布'
  }))) return;

  await withButtonLoading(el, willPublish ? '发布中…' : '处理中…', async () => {
    try {
      await api('/api/services/' + encodeURIComponent(id) + '/publish', 'POST', { published: willPublish });
      notify(willPublish ? '已发布到市场' : '已取消发布');
      loadServices();
    } catch (e) {
      showMsg(e.message, 'err');
    }
  });
}

async function removeService(id) {
  if (!(await confirmDialog({
    title: '删除 MCP Server',
    message: '此操作不可恢复，调用统计与配置将一并删除。',
    confirmText: '删除', danger: true
  }))) return;
  try {
    await api('/api/services/' + encodeURIComponent(id), 'DELETE');
    closeDetail();
    notify('已删除');
    loadServices();
  } catch (e) {
    showMsg(e.message, 'err');
  }
}

async function rotateKey(id) {
  if (!(await confirmDialog({
    title: '重置 API Key',
    message: '旧 Key 将立即失效，使用旧 Key 的客户端需要更新配置。',
    confirmText: '重置'
  }))) return;
  try {
    const data = await api('/api/services/' + encodeURIComponent(id) + '/rotate-key', 'POST');
    // 修复 P-25/P-26：不再手写 execCommand / prompt，统一走 copyWithToast + showSecret。
    copyWithToast(data.apiKey);
    showSecret({ title: '新 API Key 已生成', key: data.apiKey });
  } catch (e) {
    showMsg(e.message, 'err');
  }
}

async function exportServer(id) {
  try {
    const blob = await apiBlob('/api/services/' + encodeURIComponent(id) + '/export');
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'api2mcp-export.mcp.js';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 30000);
    notify('已导出独立 server');
  } catch (e) {
    showMsg(e.message, 'err');
  }
}

async function installMarket(slug, el) {
  await withButtonLoading(el, '安装中…', async () => {
    try {
      const data = await api('/api/market/' + encodeURIComponent(slug) + '/install', 'POST', {});
      // 修复断点 C + P-25：统一密钥对话框；关闭后跳 mine 并高亮/展开新服务。
      showSecret({
        title: '安装成功 · 新的 API Key',
        key: data.apiKey,
        note: SECRET_NOTES.UPSTREAM_NOTE,
        onClose: () => {
          setState({ newServiceId: data.service.id });
          location.hash = '#/mine';
          // 视图切换后异步加载完成再展开详情：loadServices 是 Promise，这里用微任务队列等待列表渲染。
          queueMicrotask(() => {
            requestAnimationFrame(() => openDetail(data.service.id, { autoFocus: true }));
          });
        }
      });
    } catch (e) {
      showMsg(e.message + (/额度|上限|QUOTA_EXCEEDED/.test(e.message) ? ' 额度不够可在「我的 MCP 服务」顶部登记申请更多。' : ''), 'err');
    }
  });
}

// 生成结果页「在线测试此服务」：跳 mine 并展开新服务详情（旅程断点 A）。
function testGeneratedService() {
  const result = getState().generate.result;
  if (!result || !result.id) {
    showMsg('请先生成服务。', 'err');
    return;
  }
  setState({ newServiceId: result.id });
  location.hash = '#/mine';
  queueMicrotask(() => requestAnimationFrame(() => openDetail(result.id, { autoFocus: true })));
}

// 发布按钮首次点击时的语义说明（断点 B）。
function showPublishHint(el) {
  if (publishingNoteShown || el.dataset.published === '1') return;
  publishingNoteShown = true;
  const card = el.closest('.svc');
  if (!card || card.querySelector('.svc-publish-note')) return;
  const note = document.createElement('p');
  note.className = 'svc-publish-note';
  note.textContent = '发布后所有人可在市场看到并一键安装，不会暴露你的密钥。';
  card.appendChild(note);
}

// ---- 统一事件委托：一个 handler + ACTIONS 表，取代四层 if/else ----
const ACTIONS = {
  detail: (id) => openDetail(id),
  'close-detail': () => closeDetail(),
  'run-test': (id) => runTest(id, refreshStats),
  'pick-tool': (_, el) => pickTool(el),
  export: (id) => exportServer(id),
  publish: (id, el) => { showPublishHint(el); togglePublish(id, el); },
  rotate: (id) => rotateKey(id),
  delete: (id) => removeService(id),
  install: (_, el) => installMarket(el.dataset.slug, el),
  copy: (_, el) => copyFrom(el),
  'test-generated': () => testGeneratedService(),
  'reload-services': () => loadServices(),
  'reload-market': () => loadMarket(),
  'upgrade-intent': (_, el) => registerUpgradeIntent(el)
};

function initDelegation() {
  document.addEventListener('click', (e) => {
    const el = e.target.closest('[data-action]');
    if (!el) return;
    const fn = ACTIONS[el.dataset.action];
    if (fn) fn(el.dataset.id, el);
  });
  // 键盘可达：Enter/Space 触发带 role=button 的动作节点。
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter' && e.key !== ' ') return;
    const el = e.target.closest('[data-action][role="button"], [data-action="pick-tool"]');
    if (!el) return;
    e.preventDefault();
    el.click();
  });
}

function init() {
  setState({ ownerKey: getOwnerKey() });
  const label = $('ownerLabel');
  if (label) label.textContent = '本机工作区已就绪';

  // 账号：恢复兜底 token → 拉取当前账号态 → 渲染账号区。
  // 登录态下身份由服务端 session 决定，localStorage owner key 仅作匿名兜底。
  restoreSessionToken();
  renderAccountArea();
  refreshAccount().then(renderAccountArea);

  initGenerateView();
  initDelegation();
  initRouter(onTabChange);
}

init();
