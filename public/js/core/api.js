// 网络层：api() / apiBlob()，保留 X-Owner-Key 注入与非 JSON 响应处理。

import { getState } from './store.js';

function authHeaders() {
  const s = getState();
  const h = { 'Content-Type': 'application/json', 'X-Owner-Key': s.ownerKey };
  // cookie 为主；cookie 被网关剥离时用兜底 token 头。
  if (s.sessionToken) h['X-Session-Token'] = s.sessionToken;
  return h;
}

export async function api(path, method = 'GET', body) {
  const opts = { method, headers: authHeaders(), credentials: 'same-origin' };
  if (body !== undefined) opts.body = JSON.stringify(body);
  const r = await fetch(path, opts);
  const text = await r.text();
  let data;
  try { data = JSON.parse(text); }
  catch { throw new Error('服务器返回非 JSON 响应'); }
  if (!r.ok) throw new Error(data.error || `请求失败 (${r.status})`);
  return data;
}

// 导出需要 X-Owner-Key 头，<a download> 带不了，必须走 fetch blob。
export async function apiBlob(path) {
  const r = await fetch(path, { headers: authHeaders(), credentials: 'same-origin' });
  if (!r.ok) {
    let message = `导出失败 (${r.status})`;
    try { const d = await r.json(); message = d.error || message; } catch { /* 保持默认 */ }
    throw new Error(message);
  }
  return r.blob();
}
