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
  const intentMap = s.readIntents();
  const intentRows = Object.entries(intentMap)
    .map(([owner, v]) => ({
      owner: String(owner).slice(0, 8),
      ownerFull: String(owner),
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
  buildOverview
};
