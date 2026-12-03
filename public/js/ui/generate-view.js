// 生成视图：表单校验、三来源互斥、URL 拉取、生成结果区。

import { $, $$, escapeHtml } from '../core/dom.js';
import { api } from '../core/api.js';
import { getState, setState } from '../core/store.js';
import { notify, showMsg, clearMsg } from '../core/notify.js';
import { withButtonLoading } from '../core/dom.js';
import { renderToolList } from './tool-list.js';
import { buildClientConfig } from './detail-panel.js';
import { mcpEndpointUrl } from '../core/endpoint-url.js';
import { getChannel } from '../core/channel.js';

const DEFAULT_TIMEOUT_MS = 15000;
const DEFAULT_RETRY = 0;
const DEFAULT_RETRY_DELAY_MS = 500;

function parseHeaders(text) {
  const out = [];
  for (const line of String(text || '').split(/\r?\n/)) {
    const lineTrim = line.trim();
    if (!lineTrim || lineTrim.startsWith('#')) continue;
    const idx = lineTrim.indexOf(':');
    if (idx < 1) continue;
    out.push({ name: lineTrim.slice(0, idx).trim(), value: lineTrim.slice(idx + 1).trim() });
  }
  return out;
}

// spec 三来源互斥：选文件后清空 URL 与粘贴框并置灰其他入口。
export function initGenerateView() {
  $('btnChoose')?.addEventListener('click', () => $('fileInput').click());

  $('fileInput')?.addEventListener('change', (e) => {
    const f = e.target.files && e.target.files[0];
    if (!f) return;
    const reader = new FileReader();
    reader.onload = (ev) => {
      $('specText').value = ev.target.result;
      $('specFile').value = f.name;
      $('specUrl').value = '';
      setSpecSource('file');
      clearMsg();
      notify('已载入 spec 文件：' + f.name);
    };
    reader.readAsText(f, 'utf-8');
  });

  $('specUrl')?.addEventListener('input', () => {
    if ($('specUrl').value.trim()) setSpecSource('url');
  });
  $('specText')?.addEventListener('input', () => {
    if ($('specText').value.trim()) setSpecSource('paste');
  });

  $('btnFetchUrl')?.addEventListener('click', onFetchUrl);
  $('btnGenerate')?.addEventListener('click', onGenerate);
  $('btnFormatSpec')?.addEventListener('click', onFormatSpec);
}

// 格式化：把压缩成一行的 JSON 美化为缩进 2 空格的多行文本；失败如实提示。
function onFormatSpec() {
  const box = $('specText');
  const text = box.value.trim();
  if (!text) return notify('请先粘贴或载入 OpenAPI JSON。', 'warn');
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (e) {
    notify('JSON 解析失败，无法格式化：' + e.message, 'warn');
    return;
  }
  box.value = JSON.stringify(parsed, null, 2);
  setSpecSource('paste');
  notify('已格式化 JSON');
}

function setSpecSource(source) {
  const isFile = source === 'file';
  $('specUrl').disabled = isFile;
  $('specText').disabled = isFile;
  $('btnFetchUrl').disabled = isFile;
}

// URL 拉取：按钮 loading 统一走 withButtonLoading。
async function onFetchUrl() {
  clearMsg();
  const u = $('specUrl').value.trim();
  if (!u) return showMsg('请先填写 spec URL。', 'err');
  await withButtonLoading($('btnFetchUrl'), '拉取中…', async () => {
    try {
      const data = await api('/api/fetch-spec', 'POST', { url: u, src: getChannel() });
      $('specText').value = data.specText;
      $('specFile').value = '';
      if (data.serverUrl && !$('cfgBaseUrl').value.trim()) $('cfgBaseUrl').value = data.serverUrl;
      if (data.title && !$('cfgName').value.trim()) $('cfgName').value = data.title;
      setSpecSource('paste');
      clearMsg();
      notify('已拉取「' + data.title + '」· ' + data.pathCount + ' 个路径');
    } catch (e) {
      showMsg(e.message, 'err');
    }
  });
}

// 生成：校验前置、字段级错误提示、统一按钮 loading。
async function onGenerate() {
  clearMsg();
  const specText = $('specText').value.trim();
  if (!specText) return showMsg('请先粘贴 OpenAPI JSON 或上传 spec 文件。', 'err');
  let spec;
  try { spec = JSON.parse(specText); }
  catch (e) { return showMsg('spec 不是合法 JSON：' + e.message, 'err'); }

  const payload = {
    spec,
    name: $('cfgName').value.trim(),
    slug: $('cfgSlug').value.trim(),
    baseUrl: $('cfgBaseUrl').value.trim(),
    allowWrite: $('cfgAllowWrite').checked,
    headers: parseHeaders($('cfgHeaders').value),
    timeoutMs: parseInt($('cfgTimeout').value, 10) || DEFAULT_TIMEOUT_MS,
    retry: parseInt($('cfgRetry').value, 10) || DEFAULT_RETRY,
    retryDelayMs: parseInt($('cfgRetryDelay').value, 10) || DEFAULT_RETRY_DELAY_MS,
    src: getChannel()
  };
  if (!payload.name) delete payload.name;
  if (!payload.slug) delete payload.slug;
  if (!payload.baseUrl) delete payload.baseUrl;

  setState({ generate: { status: 'loading', result: null, auth: [] }, errors: { ...getState().errors, generate: null } });

  await withButtonLoading($('btnGenerate'), '正在生成…', async () => {
    try {
      const data = await api('/api/generate', 'POST', payload);
      renderGenerateResult(data);
      // 同步服务列表快照，避免生成后立刻切到「我的服务」时短暂显示空态。
      setState({
        generate: { status: 'success', result: data.service, auth: data.authRequirements || [] },
        services: [data.service, ...getState().services.filter((s) => s.id !== data.service.id)]
      });
      notify('生成成功');
    } catch (e) {
      setState({ generate: { status: 'error', result: null, auth: [] }, errors: { ...getState().errors, generate: e.message } });
      showMsg(e.message + (/额度|上限|QUOTA_EXCEEDED/.test(e.message) ? ' 额度不够可在「我的 MCP 服务」顶部登记申请更多。' : ''), 'err');
    }
  });
}

// 结果区：保留全部旧 DOM id；X-Mcp-Key 配置模板复用 buildClientConfig。
function renderGenerateResult(data) {
  const s = data.service;
  const url = mcpEndpointUrl(s.slug);
  const cfg = buildClientConfig(s.slug, data.apiKey);

  $('outKey').textContent = data.apiKey;
  $('outUrl').textContent = url;
  $('outConfig').textContent = JSON.stringify(cfg, null, 2);
  $('outToolCount').textContent = '(' + data.toolCount + ')';
  $('outTools').innerHTML = renderToolList(data.tools, { emptyText: '该 spec 没有可用的只读工具（可尝试开启写操作）。' });

  const auth = data.authRequirements || [];
  const authBox = $('outAuth');
  if (auth.length) {
    authBox.textContent = '该 API 声明了鉴权：' + auth.map((a) => a.name + ' (' + a.type + ')').join('、') +
      '。如需调用受保护接口，请在高级设置中配置相应请求头。';
    authBox.hidden = false;
  } else {
    authBox.hidden = true;
    authBox.textContent = '';
  }

  const result = $('result');
  result.hidden = false;
  result.scrollIntoView({ behavior: 'smooth', block: 'start' });
}
