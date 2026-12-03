// 账号对话框：登录 / 注册 / 账号菜单。登录态由服务端 session 决定，
// 前端保存 sessionToken 作为 cookie 被剥离时的兜底通道。密码只通过 API 传输，不落地任何 DOM 属性/localStorage。

import { el } from '../core/dom.js';
import { api } from '../core/api.js';
import { getState, setState } from '../core/store.js';
import { notify, showMsg } from '../core/notify.js';

const SESSION_TOKEN_KEY = 'api2mcp_cloud_session';
let activeAuth = null;

// 从 localStorage 恢复兜底 token（明文 token 存本地等同于 cookie，但仅作兜底）。
export function restoreSessionToken() {
  try {
    const t = localStorage.getItem(SESSION_TOKEN_KEY);
    if (t) setState({ sessionToken: t });
  } catch {}
}

function storeSessionToken(token) {
  try {
    if (token) localStorage.setItem(SESSION_TOKEN_KEY, token);
    else localStorage.removeItem(SESSION_TOKEN_KEY);
  } catch {}
  setState({ sessionToken: token || null });
}

// 刷新当前账号态：优先用 cookie（api 自动带），失败则兜底 token 已在 header。
export async function refreshAccount() {
  try {
    const data = await api('/api/auth/me', 'GET');
    setState({ account: data.authenticated ? data.account : null });
    return data.authenticated ? data.account : null;
  } catch {
    setState({ account: null });
    return null;
  }
}

function field(labelText, input) {
  return el('label', { class: 'field' }, [el('span', { class: 'field__label', text: labelText }), input]);
}

export function openAuthDialog(mode = 'login', onSuccess) {
  closeAuthDialog();
  const isLogin = mode === 'login';
  const emailInput = el('input', { type: 'email', autocomplete: 'email', placeholder: 'you@example.com', id: 'authEmail' });
  const pwInput = el('input', { type: 'password', autocomplete: isLogin ? 'current-password' : 'new-password', placeholder: '至少 8 位', id: 'authPassword' });
  const submitBtn = el('button', { class: 'btn btn--primary btn--block', type: 'submit', text: isLogin ? '登录' : '注册' });
  const switchBtn = el('button', { class: 'btn btn--quiet btn--sm', type: 'button' });

  const titleNode = el('h3', { text: isLogin ? '登录账号' : '注册账号' });
  const hintNode = el('p', { class: 'hint', text: isLogin
    ? '登录后身份跨浏览器保持，服务与额度不再依赖本机浏览器。'
    : '注册会自动认领当前浏览器已有的服务与额度，历史数据不丢失。' });

  const form = el('form', { class: 'auth-form' }, [
    field('邮箱', emailInput),
    field('密码', pwInput),
    el('p', { class: 'hint hint--aux', text: '密码服务端以 scrypt 加盐哈希保存，明文不落盘。' }),
    submitBtn
  ]);

  function setSwitchText() {
    switchBtn.textContent = isLogin ? '还没有账号？去注册' : '已有账号？去登录';
  }
  setSwitchText();
  switchBtn.addEventListener('click', () => {
    const next = isLogin ? 'register' : 'login';
    closeAuthDialog();
    openAuthDialog(next, onSuccess);
  });

  const dialog = el('div', { class: 'auth-dialog', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'authDialogTitle' }, [
    titleNode, hintNode, form,
    el('div', { class: 'auth-dialog__switch' }, [switchBtn]),
    el('button', { class: 'auth-dialog__close', type: 'button', 'aria-label': '关闭', text: '×' })
  ]);
  titleNode.id = 'authDialogTitle';

  const backdrop = el('div', { class: 'secret-backdrop', role: 'presentation' }, [dialog]);
  backdrop.addEventListener('click', (e) => { if (e.target === backdrop) closeAuthDialog(); });
  dialog.querySelector('.auth-dialog__close').addEventListener('click', closeAuthDialog);

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const email = emailInput.value.trim();
    const password = pwInput.value;
    submitBtn.disabled = true;
    submitBtn.textContent = '请稍候…';
    try {
      const data = await api(isLogin ? '/api/auth/login' : '/api/auth/register', 'POST', { email, password });
      storeSessionToken(data.sessionToken);
      setState({ account: data.account });
      closeAuthDialog();
      notify(isLogin ? '已登录：' + data.account.email : '已注册并认领现有工作区');
      if (typeof onSuccess === 'function') onSuccess();
    } catch (err) {
      showMsg(err.message, 'err');
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = isLogin ? '登录' : '注册';
    }
  });

  document.body.appendChild(backdrop);
  activeAuth = { backdrop };
  setTimeout(() => emailInput.focus(), 0);
  const onKey = (e) => { if (e.key === 'Escape') closeAuthDialog(); };
  document.addEventListener('keydown', onKey);
  activeAuth.onKey = onKey;
}

export function closeAuthDialog() {
  if (!activeAuth) return;
  const { backdrop, onKey } = activeAuth;
  activeAuth = null;
  if (onKey) document.removeEventListener('keydown', onKey);
  backdrop.remove();
}

export async function logout() {
  try { await api('/api/auth/logout', 'POST'); } catch {}
  storeSessionToken(null);
  setState({ account: null });
  notify('已退出登录');
  if (typeof location !== 'undefined' && location.hash) location.reload();
}

export function renderAccountArea() {
  const area = document.getElementById('accountArea');
  if (!area) return;
  const acct = getState().account;
  area.replaceChildren();
  if (acct) {
    area.appendChild(el('span', { class: 'account-email', text: acct.email }));
    area.appendChild(el('button', {
      class: 'btn btn--sm btn--quiet', type: 'button', text: '退出',
      onclick: logout
    }));
  } else {
    area.appendChild(el('button', {
      class: 'btn btn--sm', type: 'button', text: '登录 / 注册',
      onclick: () => openAuthDialog('login')
    }));
  }
}
