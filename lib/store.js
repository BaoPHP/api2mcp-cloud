'use strict';

// 持久化层：应用内 JSON 文件，零外部依赖。
// 存储结构：
//   data/services.json  -> [{ id, name, slug, apiKeyHash, createdAt, config }]
//   data/specs/<id>.json -> OpenAPI spec 原文
// API Key 明文只在创建时返回一次，此后只存 SHA-256 哈希。

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DATA_DIR = process.env.A2M_DATA_DIR
  ? path.resolve(process.env.A2M_DATA_DIR)
  : path.join(__dirname, '..', 'data');
const SERVICES_FILE = path.join(DATA_DIR, 'services.json');
const STATS_FILE = path.join(DATA_DIR, 'stats.json');
const SPECS_DIR = path.join(DATA_DIR, 'specs');

function ensureDirs() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.mkdirSync(SPECS_DIR, { recursive: true });
}

function hashKey(key) {
  return crypto.createHash('sha256').update(String(key)).digest('hex');
}

function generateId() {
  return crypto.randomBytes(9).toString('hex'); // 18 hex chars
}

function generateApiKey() {
  // ac_ 前缀 + 32 字节随机 hex
  return 'ac_' + crypto.randomBytes(24).toString('hex');
}

function readServices() {
  ensureDirs();
  if (!fs.existsSync(SERVICES_FILE)) return [];
  try {
    const raw = fs.readFileSync(SERVICES_FILE, 'utf8');
    const val = JSON.parse(raw);
    return Array.isArray(val) ? val : [];
  } catch {
    return [];
  }
}

function writeServices(list) {
  ensureDirs();
  const tmp = SERVICES_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(list, null, 2) + '\n', 'utf8');
  fs.renameSync(tmp, SERVICES_FILE);
}

function specPath(id) {
  return path.join(SPECS_DIR, `${id}.json`);
}

function saveSpec(id, spec) {
  ensureDirs();
  fs.writeFileSync(specPath(id), JSON.stringify(spec, null, 2) + '\n', 'utf8');
}

function readSpec(id) {
  const p = specPath(id);
  if (!fs.existsSync(p)) return null;
  try { return JSON.parse(fs.readFileSync(p, 'utf8')); } catch { return null; }
}

function deleteSpec(id) {
  const p = specPath(id);
  if (fs.existsSync(p)) fs.unlinkSync(p);
}

// 创建新服务，返回 { record, apiKeyPlain }。apiKeyPlain 仅此一次可见。
function createService({ name, slug, config, spec, ownerHash }) {
  const list = readServices();
  const id = generateId();
  const apiKeyPlain = generateApiKey();
  const record = {
    id,
    name,
    slug,
    ownerHash: ownerHash || null,
    apiKeyHash: hashKey(apiKeyPlain),
    createdAt: new Date().toISOString(),
    config
  };
  list.push(record);
  writeServices(list);
  saveSpec(id, spec);
  return { record, apiKeyPlain };
}

function updateService(id, patch) {
  const list = readServices();
  const idx = list.findIndex(s => s.id === id);
  if (idx < 0) return null;
  list[idx] = Object.assign({}, list[idx], patch);
  writeServices(list);
  return list[idx];
}

function deleteService(id) {
  const list = readServices();
  const next = list.filter(s => s.id !== id);
  if (next.length === list.length) return false;
  writeServices(next);
  deleteSpec(id);
  deleteStats(id);
  return true;
}

function getService(id) {
  return readServices().find(s => s.id === id) || null;
}

function getServiceBySlug(slug) {
  return readServices().find(s => s.slug === slug) || null;
}

// ---------------------------------------------------------------------------
// 调用统计（支撑按量付费 / 额度升级）。独立文件，避免与含密钥哈希的文件混写。
//   data/stats.json -> { [id]: { total, success, failed, totalMs, lastCallAt,
//                               month, monthCalls,
//                               bySource: { mcp, test }, byTool: { [name]: n },
//                               log: [{ at, name, source, ok, ms }] } }
//   log 为最近 50 条调用记录（排障 / 计费透明度的基础）。
// ---------------------------------------------------------------------------

function currentMonth() {
  return new Date().toISOString().slice(0, 7); // 'YYYY-MM'
}

function readStats() {
  ensureDirs();
  if (!fs.existsSync(STATS_FILE)) return {};
  try {
    const val = JSON.parse(fs.readFileSync(STATS_FILE, 'utf8'));
    return (val && typeof val === 'object' && !Array.isArray(val)) ? val : {};
  } catch {
    return {};
  }
}

function writeStats(obj) {
  ensureDirs();
  const tmp = STATS_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + '\n', 'utf8');
  fs.renameSync(tmp, STATS_FILE);
}

const MAX_LOG_ENTRIES = 50;

function emptyStat() {
  return {
    total: 0, success: 0, failed: 0, totalMs: 0, lastCallAt: null,
    month: currentMonth(), monthCalls: 0,
    bySource: { mcp: 0, test: 0 }, byTool: {}, log: []
  };
}

// 记录一次工具调用。source: 'mcp' | 'test'
function recordCall(id, { name, isError, elapsedMs, source }) {
  const all = readStats();
  const s = Object.assign(emptyStat(), all[id] || {});
  s.bySource = Object.assign({ mcp: 0, test: 0 }, s.bySource || {});
  s.byTool = s.byTool || {};
  s.log = Array.isArray(s.log) ? s.log : [];
  // 跨月重置：月度用量归零，累计数保留
  const month = currentMonth();
  if (s.month !== month) { s.month = month; s.monthCalls = 0; }
  s.total += 1;
  s.monthCalls += 1;
  if (isError) s.failed += 1; else s.success += 1;
  s.totalMs += (typeof elapsedMs === 'number' && elapsedMs >= 0) ? elapsedMs : 0;
  s.lastCallAt = new Date().toISOString();
  const src = (source === 'test') ? 'test' : 'mcp';
  s.bySource[src] = (s.bySource[src] || 0) + 1;
  if (name && typeof name === 'string') s.byTool[name] = (s.byTool[name] || 0) + 1;
  s.log.unshift({
    at: s.lastCallAt,
    name: String(name || ''),
    source: src,
    ok: !isError,
    ms: (typeof elapsedMs === 'number' && elapsedMs >= 0) ? elapsedMs : 0
  });
  if (s.log.length > MAX_LOG_ENTRIES) s.log.length = MAX_LOG_ENTRIES;
  all[id] = s;
  writeStats(all);
  return s;
}

// 某 owner 名下所有服务本月的真实调用总量（跨月自动按 0 计）。
function ownerMonthCalls(ownerHash) {
  if (!ownerHash) return 0;
  const services = readServices().filter(s => s.ownerHash === ownerHash);
  const stats = readStats();
  const month = currentMonth();
  let used = 0;
  for (const svc of services) {
    const st = stats[svc.id];
    if (st && st.month === month) used += (Number(st.monthCalls) || 0);
  }
  return used;
}

function getStats(id) {
  const s = readStats()[id];
  const out = Object.assign(emptyStat(), s || {});
  out.avgMs = out.total ? Math.round(out.totalMs / out.total) : 0;
  delete out.totalMs; // 内部累计值不对外暴露
  return out;
}

function deleteStats(id) {
  const all = readStats();
  if (!(id in all)) return false;
  delete all[id];
  writeStats(all);
  return true;
}

function clearStats(id) {
  const all = readStats();
  all[id] = emptyStat();
  writeStats(all);
  return getStats(id);
}

function verifyApiKey(record, key) {
  if (!record || !key) return false;
  const a = Buffer.from(hashKey(key));
  const b = Buffer.from(record.apiKeyHash || '');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// 公开信息（不含哈希 / 密钥）。headers 里的密钥值做脱敏：只保留变量名/前 4 位。
function redactHeaders(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) {
    const s = String(v);
    if (!s) { out[k] = ''; continue; }
    if (s.includes('$')) {
      // $ENV 模板本身不含明文，但可能拼在字符串里，保留模板形态
      out[k] = s.replace(/\$([A-Za-z_][A-Za-z0-9_]*)/g, (_, name) => `$${name}`);
    } else if (s.length <= 4) {
      out[k] = '••••';
    } else {
      out[k] = s.slice(0, 4) + '••••' + s.slice(-2);
    }
  }
  return out;
}

// 公开信息（不含哈希 / 密钥）
function publicView(record) {
  const cfg = Object.assign({}, record.config);
  if (cfg.headers) cfg.headers = redactHeaders(cfg.headers);
  return {
    id: record.id,
    name: record.name,
    slug: record.slug,
    createdAt: record.createdAt,
    config: cfg
  };
}

module.exports = {
  DATA_DIR,
  hashKey,
  generateId,
  generateApiKey,
  readServices,
  writeServices,
  saveSpec,
  readSpec,
  deleteSpec,
  createService,
  updateService,
  deleteService,
  getService,
  getServiceBySlug,
  verifyApiKey,
  publicView,
  redactHeaders,
  recordCall,
  getStats,
  clearStats,
  ownerMonthCalls,
  currentMonth
};
