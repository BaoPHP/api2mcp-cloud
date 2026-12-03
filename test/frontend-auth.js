// 账号前端接线测试：验证登录/注册界面、兜底 token、服务端身份优先的接线齐全。
// 静态结构断言（ES Module 依赖 DOM，运行时行为由 test/auth.js 后端端到端覆盖）。
'use strict';

const fs = require('fs');
const path = require('path');

let pass = 0, fail = 0;
function ok(name, cond, detail) {
  if (cond) { pass++; console.log('PASS ' + name); }
  else { fail++; console.log('FAIL ' + name + (detail ? ' | ' + detail : '')); }
}

const root = path.join(__dirname, '..');
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');
const html = read('public/index.html');
const appJs = read('public/js/app.js');
const accountJs = read('public/js/ui/account-dialog.js');
const apiJs = read('public/js/core/api.js');
const storeJs = read('public/js/core/store.js');
const viewsCss = read('public/css/views.css');
const responsiveCss = read('public/css/responsive.css');
const serverJs = read('server.js');

function main() {
  // header 账号区
  ok('header 有账号区挂载点', html.indexOf('id="accountArea"') !== -1);

  // app.js 接线
  ok('app.js 导入账号模块', appJs.indexOf('account-dialog.js') !== -1);
  ok('app.js 恢复会话 token', appJs.indexOf('restoreSessionToken') !== -1);
  ok('app.js 刷新账号态', appJs.indexOf('refreshAccount') !== -1);
  ok('app.js 渲染账号区', appJs.indexOf('renderAccountArea') !== -1);

  // 账号模块关键能力
  ok('账号模块有登录注册接口调用', accountJs.indexOf('/api/auth/login') !== -1 && accountJs.indexOf('/api/auth/register') !== -1);
  ok('账号模块保存 sessionToken', accountJs.indexOf('storeSessionToken') !== -1);
  ok('账号模块有退出登录', accountJs.indexOf('export async function logout') !== -1);
  ok('密码不写入 localStorage', !/localStorage\.setItem\([^)]*password/i.test(accountJs));

  // 网络层兜底 token 注入
  ok('api.js 注入 X-Session-Token', apiJs.indexOf("X-Session-Token") !== -1);
  ok('api.js 带 credentials', apiJs.indexOf("credentials: 'same-origin'") !== -1);
  ok('store 有 account 状态', storeJs.indexOf('account: null') !== -1);
  ok('store 有 sessionToken 状态', storeJs.indexOf('sessionToken: null') !== -1);

  // 样式
  ok('账号区样式存在', viewsCss.indexOf('.account-area') !== -1);
  ok('登录对话框样式存在', viewsCss.indexOf('.auth-dialog') !== -1);
  ok('账号区移动端适配', responsiveCss.indexOf('.account-email') !== -1);

  // 后端身份优先 + 双通道
  ok('服务端登录态优先解析身份', serverJs.indexOf('const session = auth.resolveSession(req);') !== -1);
  ok('服务端 account 路由齐全',
    ['/api/auth/register', '/api/auth/login', '/api/auth/logout', '/api/auth/me'].every(p => serverJs.indexOf(`'${p}'`) !== -1));

  console.log('\n=== ' + pass + '/' + (pass + fail) + ' PASS ===');
  process.exit(fail ? 1 : 0);
}

main();
