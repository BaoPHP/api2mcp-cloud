'use strict';

// 运维端（/admin）：口令保护的数据查看入口。
// 场景：产品主人是运维者，升级意愿登记（upgrade_intent）等事件此前只落在
// data/events.json，没有任何查看界面。本模块提供：
//   - 口令设置/登录（首次未设置时可设置；sharecode 门禁是第一层防护）
//   - 内存会话 token（重启失效，30 分钟过期）
//   - overview 聚合：升级登记明细（ownerHash 仅 8 位前缀脱敏）+ 全局统计
// 零依赖；密码哈希复用 lib/auth.js 的 scrypt 实现。

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const auth = require('./auth');

const ADMIN_FILE = () => path.join(store().DATA_DIR, 'admin.json');
const SESSION_TTL_MS = 30 * 60 * 1000;

function store() { return require('./store'); } // 延迟引用，避免循环依赖

function readAdmin() {
  store().readServices(); // ensureDirs
  try {
    const v = JSON.parse(fs.readFileSync(ADMIN_FILE(), 'utf8'));
    return (v && typeof v === 'object') ? v : null;
  } catch { return null; }
}

function writeAdmin(obj) {
  store().readServices();
  const file = ADMIN_FILE();
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + '\n', 'utf8');
  fs.renameSync(tmp, file);
}

function isConfigured() {
  const a = readAdmin();
  return !!(a && a.passwordHash);
}

// 首次设置口令；已设置则拒绝（防覆盖）。
function setupPassword(password) {
  if (typeof password !== 'string' || password.length < 8 || password.length > 200) {
    return { error: '口令长度需为 8-200 字符' };
  }
  if (isConfigured()) return { error: '运维口令已设置，如需重置请手动删除 data/admin.json' };
  writeAdmin({ passwordHash: auth.hashPassword(password), createdAt: new Date().toISOString() });
  return { ok: true };
}

function login(password) {
  const a = readAdmin();
  if (!a || !a.passwordHash) return { error: '尚未设置运维口令，请先设置' };
  if (!auth.verifyPassword(String(password || ''), a.passwordHash)) return { error: '口令不正确' };
  const token = crypto.randomBytes(24).toString('hex');
  sessions.set(token, Date.now() + SESSION_TTL_MS);
  return { token, maxAge: Math.floor(SESSION_TTL_MS / 1000) };
}

// 内存会话：重启即失效（运维场景可接受），过期自动清理。
const sessions = new Map();
function verifyToken(token) {
  if (!token) return false;
  const exp = sessions.get(String(token));
  if (!exp || exp <= Date.now()) { sessions.delete(String(token)); return false; }
  return true;
}

function logout(token) { sessions.delete(String(token)); }

// 修改运维口令：校验旧口令 → 写回新哈希 → 清空全部内存会话（当前 token 随之失效）。
function changePassword(oldPw, newPw) {
  const a = readAdmin();
  if (!a || !a.passwordHash) return { error: '尚未设置运维口令，请先设置' };
  if (!auth.verifyPassword(String(oldPw || ''), a.passwordHash)) return { badOld: true, error: '旧口令不正确' };
  if (typeof newPw !== 'string' || newPw.length < 8 || newPw.length > 200) {
    return { error: '新口令长度需为 8-200 字符' };
  }
  writeAdmin(Object.assign({}, a, {
    passwordHash: auth.hashPassword(newPw),
    updatedAt: new Date().toISOString()
  }));
  sessions.clear();
  return { ok: true };
}

// accounts.json 只读访问（auth 已导出 _files.ACCOUNTS_FILE，避免改动 lib/auth.js）。
// 红线：调用方只取 id/email/ownerHash/createdAt，绝不外泄 passwordHash。
function readAccountsSafe() {
  try {
    const v = JSON.parse(fs.readFileSync(auth._files.ACCOUNTS_FILE, 'utf8'));
    return Array.isArray(v) ? v : [];
  } catch { return []; }
}

// ownerHash → 该 owner 的聚合指标（services 计数 / 当月与累计调用 / 配额覆盖 / 扩容登记）。
// quota/intent 仅在存在覆盖或登记时返回，字段归一化（缺省 → null），绝不包含哈希/密钥。
function ownerMetrics(agg, quotas, intents, oh) {
  const a = agg.get(oh) || { services: 0, published: 0, monthCalls: 0, totalCalls: 0 };
  const ov = (quotas[oh] && typeof quotas[oh] === 'object') ? quotas[oh] : null;
  const it = (intents[oh] && typeof intents[oh] === 'object') ? intents[oh] : null;
  return {
    services: a.services,
    published: a.published,
    monthCalls: a.monthCalls,
    totalCalls: a.totalCalls,
    quota: ov ? {
      servers: ov.servers === undefined ? null : ov.servers,
      callsPerMonth: ov.callsPerMonth === undefined ? null : ov.callsPerMonth,
      note: ov.note === undefined ? null : ov.note
    } : null,
    intent: it ? {
      status: it.status || 'new',
      count: Number(it.count) || 0,
      lastAt: it.lastAt || null,
      src: it.src || 'direct',
      note: it.note === undefined ? null : it.note
    } : null
  };
}

// 用户统一视图：注册账号（users）+ 匿名工作区（anonymous），同一套聚合指标。
// 规则：
//   - 官方示例（OFFICIAL_OWNER_HASH）防御性排除，不计入任何行；
//   - anonymous = services.json 出现过、非官方、且未被任何账号认领的 ownerHash；
//   - 一个 ownerHash 被多个账号认领时（理论不该发生），users 每账号一行、指标相同，不报错。
function buildUsers() {
  const s = store();
  const services = s.readServices()
    .filter((svc) => svc.ownerHash && svc.ownerHash !== s.OFFICIAL_OWNER_HASH);
  const stats = s.readStats();
  const quotas = s.readQuotas();
  const intents = s.readIntents();
  const month = s.currentMonth();

  const agg = new Map(); // ownerHash → { services, published, monthCalls, totalCalls }
  for (const svc of services) {
    let a = agg.get(svc.ownerHash);
    if (!a) { a = { services: 0, published: 0, monthCalls: 0, totalCalls: 0 }; agg.set(svc.ownerHash, a); }
    a.services += 1;
    if (svc.published) a.published += 1;
    const st = stats[svc.id] || {};
    a.totalCalls += Number(st.total) || 0;
    if (st.month === month) a.monthCalls += Number(st.monthCalls) || 0;
  }

  const accounts = readAccountsSafe();
  const accountOwners = new Set();
  const users = accounts.map((acc) => {
    const oh = String(acc.ownerHash || '');
    if (oh) accountOwners.add(oh);
    return Object.assign({
      accountId: acc.id,
      email: acc.email || null,
      createdAt: acc.createdAt || null,
      owner: oh.slice(0, 8),
      ownerFull: oh
    }, ownerMetrics(agg, quotas, intents, oh));
  }).sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));

  const anonymous = Array.from(agg.keys())
    .filter((oh) => !accountOwners.has(oh))
    .map((oh) => Object.assign({
      owner: oh.slice(0, 8),
      ownerFull: oh
    }, ownerMetrics(agg, quotas, intents, oh)))
    .sort((a, b) => b.services - a.services);

  return {
    users,
    anonymous,
    totals: {
      accounts: accounts.length,
      anonymousWorkspaces: anonymous.length,
      totalServices: services.length,
      totalMonthCalls: users.reduce((n, x) => n + x.monthCalls, 0) +
        anonymous.reduce((n, x) => n + x.monthCalls, 0)
    }
  };
}

// 级联删除某 owner 的全部数据：services（含 stats/specs 级联）→ accounts → 配额覆盖 → 扩容登记。
// 危险操作：ownerHash 必须 64 位 hex，且不允许删除官方示例。
function deleteWorkspace(ownerHash) {
  const s = store();
  if (typeof ownerHash !== 'string' || !/^[0-9a-f]{64}$/.test(ownerHash)) {
    return { error: 'ownerHash 无效（需 64 位十六进制）' };
  }
  if (ownerHash === s.OFFICIAL_OWNER_HASH) return { error: '不能删除官方示例' };

  let removedServices = 0;
  for (const svc of s.readServices()) {
    if (svc.ownerHash === ownerHash && s.deleteService(svc.id)) removedServices += 1;
  }

  let removedAccounts = 0;
  const file = auth._files.ACCOUNTS_FILE;
  const accounts = readAccountsSafe();
  const nextAccounts = accounts.filter((a) => a.ownerHash !== ownerHash);
  removedAccounts = accounts.length - nextAccounts.length;
  if (removedAccounts > 0) {
    const tmp = file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(nextAccounts, null, 2) + '\n', 'utf8');
    fs.renameSync(tmp, file);
  }

  // 级联清除该 owner 的全部会话：被删账号的旧 token 不得在 TTL 内继续访问管理 API。
  auth.deleteSessionsByOwner(ownerHash);

  const quota = s.deleteQuotaOverride(ownerHash);

  // intents 删除：store 未导出 deleteIntent，用其导出的 INTENTS_FILE 原子重写（同 store 写模式）。
  let intent = false;
  const all = s.readIntents();
  if (ownerHash in all) {
    delete all[ownerHash];
    const tmp = s.INTENTS_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(all, null, 2) + '\n', 'utf8');
    fs.renameSync(tmp, s.INTENTS_FILE);
    intent = true;
  }

  return { ok: true, removed: { services: removedServices, accounts: removedAccounts, quota, intent } };
}

// 运维总览聚合：登记明细脱敏（ownerHash 只取 8 位前缀），绝不包含 API Key/明文密钥。
function buildOverview() {
  const s = store();
  const services = s.readServices();
  const stats = s.readStats();
  const events = s.readEvents();

  const month = s.currentMonth();
  let totalCalls = 0, monthCalls = 0;
  const svcRows = services
    .filter((svc) => svc.ownerHash !== s.OFFICIAL_OWNER_HASH)
    .map((svc) => {
      const st = stats[svc.id] || {};
      const mCalls = (st.month === month) ? (Number(st.monthCalls) || 0) : 0;
      totalCalls += Number(st.total) || 0;
      monthCalls += mCalls;
      return {
        id: svc.id,
        name: svc.name,
        slug: svc.slug,
        category: (svc.config && svc.config.category) || 'other',
        published: !!svc.published,
        official: !!svc.official,
        createdAt: String(svc.createdAt || '').slice(0, 10),
        owner: String(svc.ownerHash || '').slice(0, 8),
        // ownerFull：完整 ownerHash（单向哈希，不含身份/密钥）。运维端配额覆盖、
        // intent 流转等操作端点需要完整值；展示仍用 8 位前缀 owner。
        ownerFull: String(svc.ownerHash || ''),
        totalCalls: Number(st.total) || 0,
        monthCalls: mCalls
      };
    })
    .sort((a, b) => b.totalCalls - a.totalCalls);

  // 事件流计数（intents 不再从 events 聚合，改读 intents.json 登记表）
  let genOk = 0, genFail = 0, installs = 0, quotaHits = 0, publishes = 0;
  for (const ev of events) {
    switch (ev.type) {
      case 'generate_success': genOk += 1; break;
      case 'generate_failed': genFail += 1; break;
      case 'market_install': installs += 1; break;
      case 'quota_exceeded': quotaHits += 1; break;
      case 'market_publish': publishes += 1; break;
      default: break;
    }
  }

  // 升级意愿登记：读 intents.json（运维工作流状态），owner 仅 8 位前缀脱敏。
  // email：该 ownerHash 若被账号认领则填邮箱，否则 null（便于登记列表直接显示申请人）。
  const intentMap = s.readIntents();
  const emailByOwner = new Map();
  for (const acc of readAccountsSafe()) {
    if (acc.ownerHash && !emailByOwner.has(acc.ownerHash)) emailByOwner.set(acc.ownerHash, acc.email || null);
  }
  const intentRows = Object.entries(intentMap)
    .map(([owner, v]) => ({
      owner: String(owner).slice(0, 8),
      ownerFull: String(owner),
      email: emailByOwner.get(owner) || null,
      status: v.status || 'new',
      count: Number(v.count) || 0,
      note: v.note || null,
      lastAt: v.lastAt || null,
      src: v.src || 'direct'
    }))
    .sort((a, b) => b.count - a.count || (b.lastAt || '').localeCompare(a.lastAt || ''));
  const intentNew = intentRows.filter((r) => r.status === 'new').length;
  const intentGranted = intentRows.filter((r) => r.status === 'granted').length;
  const intentDenied = intentRows.filter((r) => r.status === 'denied').length;

  return {
    generatedAt: new Date().toISOString(),
    totals: {
      services: svcRows.length,
      published: svcRows.filter((x) => x.published).length,
      totalCalls,
      monthCalls,
      month,
      generateOk: genOk,
      generateFailed: genFail,
      marketInstalls: installs,
      marketPublishes: publishes,
      quotaExceeded: quotaHits,
      upgradeIntents: intentRows.reduce((n, r) => n + r.count, 0),
      intentOwners: intentRows.length,
      intentNew,
      intentGranted,
      intentDenied
    },
    intents: intentRows,
    services: svcRows
  };
}

module.exports = {
  ADMIN_FILE: ADMIN_FILE(),
  isConfigured,
  setupPassword,
  login,
  verifyToken,
  logout,
  changePassword,
  buildOverview,
  buildUsers,
  deleteWorkspace
};
