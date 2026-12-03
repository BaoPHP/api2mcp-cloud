// 单一状态源。约定：明文 API Key 永不进入本模块（不写 state、不写 localStorage）。

const state = {
  ownerKey: null,
  account: null,        // { id, email, createdAt } 或 null（未登录）
  sessionToken: null,   // 会话兜底 token（cookie 被剥离时用 X-Session-Token 头）
  activeTab: 'generate',
  generate: { status: 'idle', result: null, auth: [] }, // idle | loading | success | error
  services: [],
  quota: null,
  market: [],
  detail: null,     // { id, service, tools, stats, authRequirements, autoFocus }
  loading: { services: false, market: false, detail: false },
  errors: { services: null, market: null, detail: null, generate: null },
  newServiceId: null, // 安装/生成后的高亮 id（opaque id，不含 key）
  upgradeIntent: { status: 'idle', registered: false } // idle | loading | registered；仅内存态，不写 localStorage
};

const listeners = new Set();

export const getState = () => state;

export function setState(patch) {
  Object.assign(state, patch);
  listeners.forEach((fn) => fn(state));
}

export function subscribe(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}
