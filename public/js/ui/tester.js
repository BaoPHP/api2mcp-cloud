// 在线测试器组件：详情面板使用；生成结果页通过「在线测试此服务」跳详情复用同一组件。
// 保留旧 DOM id 契约：testToolSel_<id> / testArgs_<id> / testResult_<id> 等。

import { escapeHtml, $, $$ } from '../core/dom.js';
import { api } from '../core/api.js';
import { notify, showMsg } from '../core/notify.js';
import { copyWithToast } from '../core/clipboard.js';

// 渲染测试器 HTML（注入详情面板）。
export function renderTester(serviceId, tools) {
  const options = (tools || []).map((t) => {
    const name = escapeHtml(t.name);
    const label = `${t.name} — ${t.method} ${t.path}`;
    return `<option value="${name}">${escapeHtml(label)}</option>`;
  }).join('');

  return `<div class="tester" data-svc-id="${escapeHtml(serviceId)}">
    <h4>在线测试工具</h4>
    <p class="hint2">选择一个工具、填入参数（JSON 对象），直接在服务端发起真实调用。点击上方工具名可快速装入。</p>
    <div class="trow">
      <select id="testToolSel_${escapeHtml(serviceId)}" aria-label="选择测试工具">${options}</select>
      <button class="btn btn--primary btn--sm" type="button" data-action="run-test" data-id="${escapeHtml(serviceId)}">发起调用</button>
    </div>
    <div class="field" style="margin-bottom:0">
      <label for="testArgs_${escapeHtml(serviceId)}">参数 arguments <span class="desc">JSON 对象，如 {"petId": 1}</span></label>
      <textarea id="testArgs_${escapeHtml(serviceId)}" placeholder="{}"></textarea>
    </div>
    <p class="tester__error" id="testError_${escapeHtml(serviceId)}" hidden role="alert"></p>
    <div class="result-box" id="testResultBox_${escapeHtml(serviceId)}" hidden>
      <div class="test-meta" id="testMeta_${escapeHtml(serviceId)}"></div>
      <div class="prewrap">
        <button class="copy-float" type="button" data-action="copy" data-copy-source="testResult_${escapeHtml(serviceId)}" aria-label="复制测试结果">复制结果</button>
        <pre class="code" id="testResult_${escapeHtml(serviceId)}"></pre>
      </div>
    </div>
  </div>`;
}

// 装入工具名到测试器：参数框重置为 {}，焦点留在参数框。
export function pickTool(el) {
  const svcId = el.closest('.tester') ? el.closest('.tester').dataset.svcId : null;
  const toolName = el.dataset.tool;
  if (!svcId || !toolName) return;
  const sel = $('testToolSel_' + svcId);
  const args = $('testArgs_' + svcId);
  if (sel) sel.value = toolName;
  if (args) { args.value = '{}'; args.focus(); }
  notify('已装入工具：' + toolName);
}

// 发起调用：参数错误仅内联提示，不污染全局 msg；按钮 loading 统一；成功后轻量刷新统计。
export async function runTest(serviceId, refreshStats) {
  const sel = $('testToolSel_' + serviceId);
  const argsBox = $('testArgs_' + serviceId);
  const errorBox = $('testError_' + serviceId);
  const btn = $$('[data-action="run-test"]').find((b) => b.dataset.id === serviceId);
  if (!sel || !argsBox) return;

  const name = sel.value;
  if (!name) return showTestError(errorBox, '请先选择一个工具。');

  const argsText = argsBox.value.trim() || '{}';
  let args;
  try { args = JSON.parse(argsText); }
  catch (e) { return showTestError(errorBox, '参数不是合法 JSON：' + e.message); }
  if (!args || typeof args !== 'object' || Array.isArray(args)) {
    return showTestError(errorBox, '参数必须是 JSON 对象。');
  }
  if (errorBox) { errorBox.hidden = true; errorBox.textContent = ''; }

  const prevDisabled = btn ? btn.disabled : false;
  const prevHtml = btn ? btn.innerHTML : '';
  if (btn) { btn.disabled = true; btn.innerHTML = '<span class="spinner" aria-hidden="true"></span> 调用中…'; }

  try {
    const data = await api('/api/services/' + encodeURIComponent(serviceId) + '/test', 'POST', {
      name, arguments: args
    });
    const box = $('testResultBox_' + serviceId);
    const meta = $('testMeta_' + serviceId);
    const pre = $('testResult_' + serviceId);
    if (!box || !meta || !pre) return;

    // 修复 P-11：状态与时间用 textContent / 独立 span，不经 innerHTML 拼接未转义数值。
    meta.replaceChildren();
    const status = document.createElement('span');
    status.className = data.isError ? 'err' : 'ok';
    status.textContent = data.isError ? '调用失败' : '调用成功';
    meta.appendChild(status);
    meta.appendChild(document.createTextNode(
      ` · 耗时 ${escapeHtml(String(data.elapsedMs))}ms · 工具 ${String(data.name == null ? '' : data.name)}`
    ));

    let out = { isError: data.isError, content: data.content };
    try {
      if (data.content && data.content[0] && data.content[0].text) {
        out = JSON.parse(data.content[0].text);
      }
    } catch (e) { /* 保持原样 */ }
    pre.textContent = JSON.stringify(out, null, 2);
    box.hidden = false;
    box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    if (typeof refreshStats === 'function') refreshStats(serviceId);
  } catch (e) {
    showTestError(errorBox, e.message || '调用失败');
  } finally {
    if (btn) { btn.disabled = prevDisabled; btn.innerHTML = prevHtml; }
  }
}

function showTestError(box, message) {
  if (box) { box.textContent = message; box.hidden = false; }
  else showMsg(message, 'err');
}

// 复制来源解析：data-copy-source 指向元素 id，取 textContent / value。
export function copyFrom(el) {
  const sourceId = el.dataset.copySource;
  const value = el.dataset.copyValue;
  let text = '';
  if (sourceId) {
    const node = $(sourceId);
    if (node) text = node.value != null && node.tagName === 'TEXTAREA' ? node.value : node.textContent;
  } else if (value != null) {
    text = value;
  }
  copyWithToast(text);
}
