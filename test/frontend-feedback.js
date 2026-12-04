// 反馈层前端行为测试：用最小 DOM stub 真正执行 core/notify.js，验证
// 错误提示同时弹 toast、按语义分级停留、关闭按钮可关闭、顶部内联消息保留。
// 零依赖，node test/frontend-feedback.js 直接运行。

'use strict';

const path = require('node:path');
const { pathToFileURL } = require('node:url');

let pass = 0, fail = 0;
function ok(name, cond, detail) {
  if (cond) { pass++; console.log('PASS ' + name); }
  else { fail++; console.log('FAIL ' + name + (detail !== undefined ? ' | ' + detail : '')); }
}

// ---- 最小 DOM stub ----
function makeEl(id) {
  const classes = new Set();
  return {
    id,
    textContent: '',
    hidden: false,
    dataset: {},
    className: '',
    classList: {
      add(...c) { c.forEach((x) => classes.add(x)); },
      remove(...c) { c.forEach((x) => classes.delete(x)); },
      contains(c) { return classes.has(c); }
    },
    _classes: classes,
    _listeners: {},
    addEventListener(type, fn) { (this._listeners[type] ||= []).push(fn); },
    click() { (this._listeners.click || []).forEach((fn) => fn({ stopPropagation() {} })); }
  };
}

const nodes = {
  toast: makeEl('toast'),
  toastText: makeEl('toastText'),
  toastClose: makeEl('toastClose'),
  msg: makeEl('msg')
};
global.document = {
  getElementById(id) { return nodes[id] || null; },
  createElement() { return makeEl('created'); },
  createTextNode(t) { return { textContent: t }; }
};

// 捕获 setTimeout 延时，避免真实等待 6.5 秒。
const timers = [];
const realSetTimeout = global.setTimeout;
const realClearTimeout = global.clearTimeout;
global.setTimeout = (fn, ms) => { timers.push({ fn, ms }); return timers.length; };
global.clearTimeout = () => {};

async function main() {
  const url = pathToFileURL(path.join(__dirname, '..', 'public', 'js', 'core', 'notify.js')).href;
  const mod = await import(url);

  // 1) 错误提示：顶部内联 + toast 双通道
  mod.showMsg('上游返回 500，请稍后重试', 'err');
  ok('showMsg 保留顶部内联消息', nodes.msg.hidden === false && nodes.msg.textContent === '上游返回 500，请稍后重试');
  ok('showMsg 顶部带 err 语义类', nodes.msg.classList.contains('err'));
  ok('showMsg 同时显示 toast', nodes.toast.classList.contains('show'));
  ok('toast 写入独立文本节点', nodes.toastText.textContent === '上游返回 500，请稍后重试');
  ok('toast 带 err 类型标记', nodes.toast.dataset.type === 'err');

  // 2) 停留时长分级：err 6500ms > warn 4500ms > ok 2000ms
  const errMs = timers.length ? timers[timers.length - 1].ms : -1;
  mod.notify('注意', 'warn');
  const warnMs = timers.length ? timers[timers.length - 1].ms : -1;
  mod.notify('已复制', 'ok');
  const okMs = timers.length ? timers[timers.length - 1].ms : -1;
  ok('错误停留时长 6500ms', errMs === 6500, errMs);
  ok('警告停留时长 4500ms', warnMs === 4500, warnMs);
  ok('成功停留时长 2000ms', okMs === 2000, okMs);
  ok('错误停留长于成功', errMs > okMs);

  // 3) 关闭按钮生效
  mod.showMsg('可关闭的错误', 'err');
  ok('关闭前 toast 可见', nodes.toast.classList.contains('show'));
  nodes.toastClose.click();
  ok('点击关闭按钮后 toast 隐藏', !nodes.toast.classList.contains('show'));

  // 4) 再次 showMsg 可重新显示（关闭状态不粘滞）
  mod.showMsg('再次错误', 'err');
  ok('关闭后可再次弹出', nodes.toast.classList.contains('show'));
  ok('最新消息覆盖旧文本', nodes.toastText.textContent === '再次错误');

  // 5) onboarding 三步引导：结构 / 动作 / 样式齐全
  const fs = require('node:fs');
  const root = path.join(__dirname, '..');
  const html = fs.readFileSync(path.join(root, 'public', 'index.html'), 'utf8');
  const viewsCss = fs.readFileSync(path.join(root, 'public', 'css', 'views.css'), 'utf8');
  const respCss = fs.readFileSync(path.join(root, 'public', 'css', 'responsive.css'), 'utf8');
  ok('引导条存在', html.indexOf('class="onboard"') !== -1);
  ok('引导三步齐全', ['复制 API Key', '配置 AI 客户端', '在线验证'].every((t) => html.indexOf(t) !== -1));
  ok('复制 Key 动作复用', html.indexOf('data-copy-source="outKey"') !== -1);
  ok('复制配置动作复用', html.indexOf('data-copy-source="outConfig"') !== -1);
  ok('在线测试动作复用', html.indexOf('data-action="test-generated"') !== -1);
  ok('引导条样式存在', viewsCss.indexOf('.onboard {') !== -1);
  ok('引导条移动端单列', /\.onboard \{ grid-template-columns: 1fr; \}/.test(respCss));

  // 6) 详情弹窗 + 自定义确认框（替代内联展开与原生 confirm）
  const detailJs = fs.readFileSync(path.join(root, 'public', 'js', 'ui', 'detail-panel.js'), 'utf8');
  const appJs = fs.readFileSync(path.join(root, 'public', 'js', 'app.js'), 'utf8');
  const confirmJs = fs.readFileSync(path.join(root, 'public', 'js', 'ui', 'confirm-dialog.js'), 'utf8');
  ok('详情改为弹窗承载', detailJs.indexOf('detail-modal') !== -1 && detailJs.indexOf('document.body.appendChild(backdrop)') !== -1);
  ok('详情支持 ESC/遮罩关闭', detailJs.indexOf("'Escape'") !== -1 && detailJs.indexOf('e.target === backdrop') !== -1);
  // 业务代码不得调用原生 confirm/prompt/alert（confirm-dialog.js 注释中的文字除外）
  ok('无原生 confirm/prompt/alert 残留',
    !/\b(confirm|prompt|alert)\(/.test(appJs) &&
    !/\b(confirm|prompt|alert)\(/.test(detailJs) &&
    !/^\s*(?![/*]).*\b(confirm|prompt|alert)\(/m.test(confirmJs));
  ok('确认框 Promise 化且可取消', confirmJs.indexOf('new Promise') !== -1 && confirmJs.indexOf('resolve(false)') !== -1);
  ok('确认框危险样式可配', confirmJs.indexOf('danger') !== -1 &&
    fs.readFileSync(path.join(root, 'public', 'css', 'components.css'), 'utf8').indexOf('.btn--danger') !== -1);
  ok('app.js 接入 confirmDialog', appJs.indexOf("from './ui/confirm-dialog.js'") !== -1);
  ok('确认框样式存在', viewsCss.indexOf('.confirm-dialog') !== -1 && viewsCss.indexOf('.detail-modal') !== -1);

  // 7) sharecode 门禁修复 + 折叠 + 市场排版
  const endpointJs = fs.readFileSync(path.join(root, 'public', 'js', 'core', 'endpoint-url.js'), 'utf8');
  const marketJs = fs.readFileSync(path.join(root, 'public', 'js', 'ui', 'market-view.js'), 'utf8');
  const mineJs = fs.readFileSync(path.join(root, 'public', 'js', 'ui', 'mine-view.js'), 'utf8');
  const genJs = fs.readFileSync(path.join(root, 'public', 'js', 'ui', 'generate-view.js'), 'utf8');
  ok('endpoint-url 存在 sharecode 注入', endpointJs.indexOf('sharecode') !== -1 && endpointJs.indexOf('mcpEndpointUrl') !== -1);
  ok('详情配置走带门禁 URL', detailJs.indexOf('mcpEndpointUrl(slug)') !== -1);
  ok('生成结果 URL 带门禁', genJs.indexOf('mcpEndpointUrl(s.slug)') !== -1);
  ok('服务列表 URL 带门禁', mineJs.indexOf('mcpEndpointUrl(s.slug)') !== -1);
  ok('详情次要区块折叠', detailJs.indexOf('detail-fold') !== -1 && (detailJs.match(/<details class="detail-fold"/g) || []).length === 2);
  ok('弹窗隐藏滚动条', viewsCss.indexOf('scrollbar-width: none') !== -1);
  ok('市场卡片含图标徽章', marketJs.indexOf('market-card__logo') !== -1);
  ok('市场描述两行截断', viewsCss.indexOf('-webkit-line-clamp: 2') !== -1);

  // 8) 市场分类检索 + 运维端
  ok('市场含搜索框', marketJs.indexOf('id="marketSearch"') !== -1);
  ok('市场含分类 chips', marketJs.indexOf('cat-chip') !== -1 && marketJs.indexOf('CATEGORY_LABELS') !== -1);
  ok('市场网格布局', viewsCss.indexOf('.market-grid') !== -1 && viewsCss.indexOf('repeat(2, 1fr)') !== -1);
  ok('我的服务网格化', viewsCss.indexOf('#svcList') !== -1);
  ok('详情含分类下拉', detailJs.indexOf('detail-cat-row') !== -1 && detailJs.indexOf('category: catSel.value') !== -1);
  const adminHtml = fs.readFileSync(path.join(root, 'public', 'admin.html'), 'utf8');
  const serverJs2 = fs.readFileSync(path.join(root, 'server.js'), 'utf8');
  ok('运维页存在', /运维(看板|管理台)/.test(adminHtml) && adminHtml.indexOf('/api/admin/overview') !== -1);
  // 视觉重构：侧边栏导航 + 空态图标引导（state-box 含图标与文案）
  ok('管理台侧边栏导航', /sidebar|admin-nav/i.test(adminHtml));
  ok('管理台空态图标引导', adminHtml.indexOf('state-box') !== -1 && adminHtml.indexOf('state-icon') !== -1);
  ok('服务端注册运维路由', serverJs2.indexOf("p === '/admin'") !== -1 && serverJs2.indexOf('/api/admin/setup') !== -1);
  // 回归：admin.html 的 req 必须对 body 做 JSON.stringify（曾漏掉导致 setup 报"口令长度"误错）
  ok('运维页请求体序列化', adminHtml.indexOf('fetchOpts.body = JSON.stringify(fetchOpts.body)') !== -1);
  // 回归：confirmModal/formModal 必须取消 overlay 的 hidden（曾漏掉导致行操作按钮"点击无反应"，弹窗永不显示）
  const modalOpenCount = (adminHtml.match(/overlay\.hidden = false;/g) || []).length;
  ok('运维页模态打开取消 hidden', modalOpenCount >= 2
    && adminHtml.indexOf('overlay.hidden = true') !== -1
    && /function confirmModal[\s\S]{0,400}overlay\.hidden = false;/.test(adminHtml)
    && /function formModal[\s\S]{0,400}overlay\.hidden = false;/.test(adminHtml));

  // 9) 管理台交互深度打磨：防重复提交 / KPI 跳转 / 排序 / 时间过滤 / 口令强度 / tab 持久化
  ok('管理台防重复提交 withBusy 包装', adminHtml.indexOf('async function withBusy') !== -1 &&
    adminHtml.indexOf("btn.classList.add('is-busy')") !== -1 && adminHtml.indexOf('finally { btn.disabled = false') !== -1);
  ok('管理台 modal mOk 提交禁用', (adminHtml.match(/\$\('mOk'\)\.disabled = true;/g) || []).length >= 2);
  ok('管理台 busy 视觉样式存在', adminHtml.indexOf('.btn.is-busy') !== -1 && adminHtml.indexOf('#btnRefresh.is-busy') !== -1);
  ok('管理台 KPI 卡可跳转', adminHtml.indexOf('KPI_NAV') !== -1 && adminHtml.indexOf('.kpi[data-nav]') !== -1 &&
    adminHtml.indexOf("$('kpiGrid').addEventListener('click'") !== -1);
  ok('管理台用户表可排序', adminHtml.indexOf('data-sort="services"') !== -1 &&
    adminHtml.indexOf('state.users.sortKey === key') !== -1);
  ok('管理台表格计数徽章', adminHtml.indexOf('id="acctBadge"') !== -1 && adminHtml.indexOf('id="anonBadge"') !== -1);
  ok('管理台事件流时间过滤', adminHtml.indexOf('id="evRange"') !== -1 && adminHtml.indexOf('function evInRange') !== -1);
  ok('管理台口令强度提示', adminHtml.indexOf('id="pwStrength"') !== -1 && adminHtml.indexOf('function pwStrengthOf') !== -1);
  ok('管理台 tab 状态持久化', adminHtml.indexOf("a2m_admin_tab") !== -1 &&
    adminHtml.indexOf("sessionStorage.setItem('a2m_admin_tab', tab)") !== -1);
  ok('管理台顶栏数据摘要', adminHtml.indexOf('id="pageSummary"') !== -1 && adminHtml.indexOf("ps.textContent") !== -1);
  ok('管理台行操作包 busy', (adminHtml.match(/withBusy\(btn, /g) || []).length >= 7);

  // 10) 管理台视觉修正：KPI 铺满 / 商业信号 4+3 / 趋势柱 / 数字列宽
  ok('KPI 行 auto-fit 铺满整行', adminHtml.indexOf('repeat(auto-fit, minmax(150px, 1fr))') !== -1 &&
    adminHtml.indexOf('repeat(auto-fill') === -1);
  ok('商业信号组固定 4 列（4+3 防孤行）', adminHtml.indexOf('.kpi-row--4') !== -1 &&
    adminHtml.indexOf("fixed4 ? ' kpi-row--4' : ''") !== -1);
  ok('趋势柱 150px 高且 0 值画基线柱', adminHtml.indexOf('height: 150px') !== -1 &&
    adminHtml.indexOf("total === 0") !== -1 && adminHtml.indexOf('/ max * 150') !== -1);
  ok('表格数字列最小宽 72px', adminHtml.indexOf('min-width: 72px') !== -1);

  console.log('\n=== ' + pass + '/' + (pass + fail) + ' PASS ===');
  global.setTimeout = realSetTimeout;
  global.clearTimeout = realClearTimeout;
  process.exit(fail ? 1 : 0);
}

main().catch((e) => {
  global.setTimeout = realSetTimeout;
  global.clearTimeout = realClearTimeout;
  console.error('测试异常：', e);
  process.exit(1);
});
