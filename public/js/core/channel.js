// 渠道来源：读取 URL ?src= 并持久化白名单值。仅存安全 token，不含 PII。

const SRC_STORAGE_KEY = 'api2mcp_cloud_src';
const ALLOWED = new Set(['zhihu', 'github', 'mcpso', 'direct']);

function sanitize(v) {
  if (typeof v !== 'string') return null;
  const s = v.trim().toLowerCase();
  return ALLOWED.has(s) ? s : null;
}

// 初始化时固化一次：URL 命中白名单则覆盖存储，否则沿用已存的白名单值。
function resolveChannel() {
  let urlSrc = null;
  try { urlSrc = sanitize(new URLSearchParams(location.search).get('src')); }
  catch { /* location 不可用时忽略 */ }
  const hit = urlSrc || sanitize(readStored());
  if (hit) {
    try { localStorage.setItem(SRC_STORAGE_KEY, hit); }
    catch { /* 隐私模式下无法写入，不影响返回 */ }
  }
  return hit;
}

function readStored() {
  try { return localStorage.getItem(SRC_STORAGE_KEY); }
  catch { return null; }
}

const current = resolveChannel();

export function getChannel() {
  return current;
}
