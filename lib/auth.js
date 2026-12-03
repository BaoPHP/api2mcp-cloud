'use strict';

// 账号系统（零依赖）：邮箱 + 密码注册登录，scrypt 加盐哈希，服务端 session。
// 设计要点：
//   - 会话 token 只在创建时明文返回一次，服务端只存 SHA-256 哈希（与 API Key 同策略）。
//   - 双通道传递：httpOnly cookie 为主，X-Session-Token 头兜底（防网关剥离 Set-Cookie）。
//   - 注册时用当前匿名 owner key 认领已有工作区，历史服务与额度不丢。
//   - 登录态身份由账号固定 ownerHash 决定，换浏览器靠密码登录即可恢复。

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const store = require('./store');

const ACCOUNTS_FILE = path.join(store.DATA_DIR, 'accounts.json');
const SESSIONS_FILE = path.join(store.DATA_DIR, 'sessions.json');
const SESSION_COOKIE = 'a2m_sid';
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 天
const SCRYPT_KEYLEN = 32;

function ensureFiles() {
  store.readServices(); // 触发 ensureDirs
  if (!fs.existsSync(ACCOUNTS_FILE)) fs.writeFileSync(ACCOUNTS_FILE, '[]\n', 'utf8');
  if (!fs.existsSync(SESSIONS_FILE)) fs.writeFileSync(SESSIONS_FILE, '[]\n', 'utf8');
}

function readJson(file, fallback) {
  ensureFiles();
  try {
    const val = JSON.parse(fs.readFileSync(file, 'utf8'));
    return Array.isArray(val) ? val : fallback;
  } catch { return fallback; }
}

function writeJson(file, list) {
  ensureFiles();
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(list, null, 2) + '\n', 'utf8');
  fs.renameSync(tmp, file);
}

function hashToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

function normalizeEmail(email) {
  if (typeof email !== 'string') return null;
  const e = email.trim().toLowerCase();
  // 精简但够用的邮箱格式校验：本地部分@域名.后缀
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)) return null;
  if (e.length > 254) return null;
  return e;
}

function validatePassword(password) {
  if (typeof password !== 'string') return null;
  if (password.length < 8) return null;
  if (password.length > 200) return null;
  return password;
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const derived = crypto.scryptSync(password, salt, SCRYPT_KEYLEN);
  return `scrypt$${salt.toString('hex')}$${derived.toString('hex')}`;
}

function verifyPassword(password, stored) {
  try {
    if (typeof stored !== 'string') return false;
    const [scheme, saltHex, hashHex] = stored.split('$');
    if (scheme !== 'scrypt' || !saltHex || !hashHex) return false;
    const salt = Buffer.from(saltHex, 'hex');
    const expected = Buffer.from(hashHex, 'hex');
    const actual = crypto.scryptSync(password, salt, expected.length);
    return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
  } catch { return false; }
}

function findAccountByEmail(email) {
  return readJson(ACCOUNTS_FILE, []).find((a) => a.email === email) || null;
}

function getAccountById(id) {
  if (!id) return null;
  return readJson(ACCOUNTS_FILE, []).find((a) => a.id === id) || null;
}

function registerAccount(emailRaw, passwordRaw, claimOwnerHash) {
  const email = normalizeEmail(emailRaw);
  const password = validatePassword(passwordRaw);
  if (!email) return { error: '邮箱格式不正确' };
  if (!password) return { error: '密码长度需为 8-200 字符' };
  const accounts = readJson(ACCOUNTS_FILE, []);
  if (accounts.some((a) => a.email === email)) return { error: '该邮箱已注册，请直接登录' };

  // 认领工作区：优先用调用方传入的当前匿名 ownerHash；否则生成随机身份。
  const ownerHash = (typeof claimOwnerHash === 'string' && /^[0-9a-f]{64}$/.test(claimOwnerHash))
    ? claimOwnerHash
    : crypto.createHash('sha256').update('acct_' + crypto.randomBytes(24).toString('hex')).digest('hex');

  const account = {
    id: crypto.randomBytes(9).toString('hex'),
    email,
    ownerHash,
    passwordHash: hashPassword(password),
    createdAt: new Date().toISOString()
  };
  accounts.push(account);
  writeJson(ACCOUNTS_FILE, accounts);
  return { account };
}

function loginAccount(emailRaw, passwordRaw) {
  const email = normalizeEmail(emailRaw);
  const password = validatePassword(passwordRaw);
  if (!email || !password) return { error: '邮箱或密码不正确' };
  const account = findAccountByEmail(email);
  if (!account || !verifyPassword(password, account.passwordHash)) return { error: '邮箱或密码不正确' };
  return { account };
}

function createSession(ownerHash, accountId) {
  const token = crypto.randomBytes(32).toString('hex');
  const sessions = readJson(SESSIONS_FILE, []);
  const now = Date.now();
  // 顺手清理过期会话，避免 sessions.json 无限增长。
  const alive = sessions.filter((s) => (s.expiresAt || 0) > now);
  alive.push({
    tokenHash: hashToken(token),
    ownerHash,
    accountId,
    createdAt: new Date(now).toISOString(),
    expiresAt: now + SESSION_TTL_MS
  });
  writeJson(SESSIONS_FILE, alive);
  return { token, maxAge: Math.floor(SESSION_TTL_MS / 1000) };
}

// 批量清除某 owner 的全部会话（运维删除用户的级联清理）：
// 被删账号的旧 session token 在 TTL 内不得再映射到任何身份/数据。返回清除条数。
function deleteSessionsByOwner(ownerHash) {
  if (!ownerHash) return 0;
  const sessions = readJson(SESSIONS_FILE, []);
  const next = sessions.filter((s) => s.ownerHash !== ownerHash);
  const removed = sessions.length - next.length;
  if (removed > 0) writeJson(SESSIONS_FILE, next);
  return removed;
}

function deleteSession(token) {
  if (!token) return;
  const sessions = readJson(SESSIONS_FILE, []);
  const th = hashToken(token);
  const next = sessions.filter((s) => s.tokenHash !== th);
  if (next.length !== sessions.length) writeJson(SESSIONS_FILE, next);
}

function parseCookies(header) {
  const out = {};
  const raw = typeof header === 'string' ? header : '';
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx < 0) continue;
    out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }
  return out;
}

// 从请求解析会话，返回 { ownerHash, accountId, token } 或 null。
function resolveSession(req) {
  const cookies = parseCookies(req.headers && req.headers.cookie);
  const token = cookies[SESSION_COOKIE] ||
    (req.headers && req.headers['x-session-token']) ||
    null;
  if (!token) return null;
  const sessions = readJson(SESSIONS_FILE, []);
  const s = sessions.find((x) => x.tokenHash === hashToken(token));
  if (!s || (s.expiresAt || 0) <= Date.now()) return null;
  return { ownerHash: s.ownerHash, accountId: s.accountId, token };
}

// 返回当前登录账号的公开信息（不含哈希）。
function accountPublic(account) {
  return { id: account.id, email: account.email, createdAt: account.createdAt };
}

module.exports = {
  SESSION_COOKIE,
  SESSION_TTL_MS,
  normalizeEmail,
  validatePassword,
  hashPassword,
  verifyPassword,
  registerAccount,
  loginAccount,
  createSession,
  deleteSession,
  deleteSessionsByOwner,
  resolveSession,
  findAccountByEmail,
  getAccountById,
  accountPublic,
  _files: { ACCOUNTS_FILE, SESSIONS_FILE }
};
