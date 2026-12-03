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
const EVENTS_FILE = path.join(DATA_DIR, 'events.json');
const QUOTAS_FILE = path.join(DATA_DIR, 'quotas.json');
const INTENTS_FILE = path.join(DATA_DIR, 'intents.json');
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
    config,
    published: false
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

// ---------------------------------------------------------------------------
// KPI 事件流（G1-G7）：追加式 JSON 数组。
//   data/events.json -> [{ ts, type, ownerHash, serviceId, src, meta }]
// 合规红线：绝不写 API Key 明文 / 邮箱 / IP；ownerHash 本身是 SHA-256，可用。
// 写入失败只是副作用丢失，不得让主流程崩溃。
// ---------------------------------------------------------------------------

// 单条事件最多保留 n 条，避免无限增长把磁盘写满。
const MAX_EVENTS = 10000;

function sanitizeEventValue(v) {
  if (typeof v === 'number' || typeof v === 'boolean') return v;
  if (typeof v !== 'string') return undefined;
  const s = v.trim();
  if (!s) return undefined;
  if (/ac_[0-9a-f]{16,}/i.test(s)) return undefined;              // API Key 明文
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s)) return undefined;     // 邮箱
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(s)) return undefined;      // IPv4
  return s.slice(0, 200);
}

function sanitizeEventMeta(meta) {
  const out = {};
  if (!meta || typeof meta !== 'object' || Array.isArray(meta)) return out;
  for (const [k, v] of Object.entries(meta)) {
    const clean = sanitizeEventValue(v);
    if (clean !== undefined) out[String(k).slice(0, 64)] = clean;
  }
  return out;
}

function readEvents() {
  ensureDirs();
  if (!fs.existsSync(EVENTS_FILE)) return [];
  try {
    const val = JSON.parse(fs.readFileSync(EVENTS_FILE, 'utf8'));
    return Array.isArray(val) ? val : [];
  } catch {
    return [];
  }
}

// 追加一条事件；返回写入的事件对象，失败返回 null（仅记 stderr，不影响主流程）。
function appendEvent({ type, ownerHash, serviceId, src, meta } = {}) {
  try {
    if (typeof type !== 'string' || !type) return null;
    const ev = {
      ts: new Date().toISOString(),
      type: type.slice(0, 64),
      ownerHash: sanitizeEventValue(ownerHash),
      serviceId: sanitizeEventValue(serviceId),
      src: sanitizeEventValue(src),
      meta: sanitizeEventMeta(meta)
    };
    const list = readEvents();
    list.push(ev);
    if (list.length > MAX_EVENTS) list.splice(0, list.length - MAX_EVENTS);
    const tmp = EVENTS_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(list, null, 2) + '\n', 'utf8');
    fs.renameSync(tmp, EVENTS_FILE);
    return ev;
  } catch (e) {
    process.stderr.write(`[kpi] appendEvent failed: ${e.message}\n`);
    return null;
  }
}

// ---------------------------------------------------------------------------
// 运维端：按 owner 的配额覆盖 + 扩容登记工作流。
//   data/quotas.json -> { [ownerHash]: { servers, callsPerMonth, note, updatedAt } }
//     字段可缺省 = 该项用全局默认（FREE_QUOTA / FREE_CALLS_PER_MONTH）。
//   data/intents.json -> { [ownerHash]: { status, count, note, updatedAt, lastAt, src } }
// ---------------------------------------------------------------------------

function readQuotas() {
  ensureDirs();
  if (!fs.existsSync(QUOTAS_FILE)) return {};
  try {
    const val = JSON.parse(fs.readFileSync(QUOTAS_FILE, 'utf8'));
    return (val && typeof val === 'object' && !Array.isArray(val)) ? val : {};
  } catch {
    return {};
  }
}

function writeQuotas(obj) {
  ensureDirs();
  const tmp = QUOTAS_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + '\n', 'utf8');
  fs.renameSync(tmp, QUOTAS_FILE);
}

function getQuotaOverride(ownerHash) {
  if (!ownerHash) return null;
  const q = readQuotas()[ownerHash];
  return (q && typeof q === 'object') ? q : null;
}

// 合并写入（只更新 patch 里出现的字段），返回合并后的记录。
function setQuotaOverride(ownerHash, patch) {
  const all = readQuotas();
  const cur = (all[ownerHash] && typeof all[ownerHash] === 'object') ? all[ownerHash] : {};
  const next = Object.assign({}, cur);
  for (const k of ['servers', 'callsPerMonth', 'note']) {
    if (patch && patch[k] !== undefined) next[k] = patch[k];
  }
  next.updatedAt = new Date().toISOString();
  all[ownerHash] = next;
  writeQuotas(all);
  return next;
}

function deleteQuotaOverride(ownerHash) {
  const all = readQuotas();
  if (!(ownerHash in all)) return false;
  delete all[ownerHash];
  writeQuotas(all);
  return true;
}

function readIntents() {
  ensureDirs();
  if (!fs.existsSync(INTENTS_FILE)) return {};
  try {
    const val = JSON.parse(fs.readFileSync(INTENTS_FILE, 'utf8'));
    return (val && typeof val === 'object' && !Array.isArray(val)) ? val : {};
  } catch {
    return {};
  }
}

function writeIntents(obj) {
  ensureDirs();
  const tmp = INTENTS_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + '\n', 'utf8');
  fs.renameSync(tmp, INTENTS_FILE);
}

// 升级意愿登记：不存在则创建 status:'new',count:1；存在则计数 +1、刷新 lastAt/src，
// 但不覆盖 status（运维已标记 granted/denied 的流转结果必须保留）。
function upsertIntent(ownerHash, { src } = {}) {
  const all = readIntents();
  const now = new Date().toISOString();
  const cur = all[ownerHash];
  if (!cur || typeof cur !== 'object') {
    all[ownerHash] = { status: 'new', count: 1, updatedAt: now, lastAt: now, src: src || 'direct' };
  } else {
    cur.count = (Number(cur.count) || 0) + 1;
    cur.lastAt = now;
    if (src) cur.src = src;
    cur.updatedAt = now;
    if (!cur.status) cur.status = 'new';
  }
  writeIntents(all);
  return all[ownerHash];
}

// 运维流转登记状态（new|granted|denied），note 可选。不存在返回 null。
function setIntentStatus(ownerHash, status, note) {
  const all = readIntents();
  const cur = all[ownerHash];
  if (!cur || typeof cur !== 'object') return null;
  cur.status = status;
  if (note !== undefined) cur.note = String(note).slice(0, 200);
  cur.updatedAt = new Date().toISOString();
  writeIntents(all);
  return cur;
}

function getIntent(ownerHash) {
  if (!ownerHash) return null;
  const v = readIntents()[ownerHash];
  return (v && typeof v === 'object') ? v : null;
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
    published: !!record.published,
    config: cfg
  };
}

// ---------------------------------------------------------------------------
// 市场（Market）：发布 / 取消发布 / 目录 / 一键安装
// 安全红线：
//   - 目录条目只含公开元数据（name/slug/description/toolCount/标签），
//     绝不包含 apiKeyHash / ownerHash / config.headers 的明文或哈希。
//   - 安装时在 installer 工作区创建一个全新服务（新 API Key），
//     headers 一律清空——避免把发布者的上游密钥模板复制到陌生人账户。
// ---------------------------------------------------------------------------

// 市场分类白名单：key 存 config.category，前端展示为中文。
const MARKET_CATEGORIES = ['data', 'dev', 'ecommerce', 'finance', 'other'];

function setPublished(id, ownerHash, published, category) {
  const list = readServices();
  const idx = list.findIndex(s => s.id === id && s.ownerHash === ownerHash);
  if (idx < 0) return null;
  list[idx].published = !!published;
  if (published) {
    list[idx].publishedAt = new Date().toISOString();
    // 分类可选：仅在传入合法值时更新；未传保持原值，默认 other。
    if (category && MARKET_CATEGORIES.includes(category)) {
      list[idx].config = Object.assign({}, list[idx].config, { category });
    } else if (!list[idx].config || !list[idx].config.category) {
      list[idx].config = Object.assign({}, list[idx].config, { category: 'other' });
    }
  } else {
    delete list[idx].publishedAt;
  }
  writeServices(list);
  return publicView(list[idx]);
}

// 市场目录：全量已发布服务，只返回公开字段 + spec 摘要（工具名列表）。
function marketList() {
  const list = readServices().filter(s => s.published === true);
  return list.map(s => {
    const spec = readSpec(s.id);
    let toolNames = [];
    let toolCount = 0;
    if (spec) {
      // 复用 generator 的 buildTools 提取工具名；避免 store 依赖 generator，
      // 这里做保守的只读提取（仅公开 GET/HEAD/OPTIONS 名称）。
      try {
        const { buildTools } = require('./generator.js');
        const tools = buildTools(spec, Object.assign({}, s.config, { allowWrite: false }));
        toolNames = tools.map(t => t.name);
        toolCount = tools.length;
      } catch { /* spec 损坏时不影响目录 */ }
    }
    return {
      id: s.id,
      slug: s.slug,
      name: s.name,
      description: (s.config && s.config.description) || '',
      category: (s.config && s.config.category) || 'other',
      publishedAt: s.publishedAt || s.createdAt,
      baseUrl: (s.config && s.config.baseUrl) || '',
      toolCount,
      toolNames,
      endpointPath: `/api/mcp/${s.slug}`
    };
  });
}

function getPublishedBySlug(slug) {
  const s = readServices().find(x => x.slug === slug && x.published === true);
  return s || null;
}

// 安装：把某个已发布服务的 spec 复制到 installer 工作区，生成一个全新服务。
// 返回 { record, apiKeyPlain }；headers 清空，避免复制发布者密钥模板。
function installPublished(slug, ownerHash) {
  const src = getPublishedBySlug(slug);
  if (!src) return null;
  const spec = readSpec(src.id);
  if (!spec) return null;
  const safeConfig = Object.assign({}, src.config, {
    name: src.name,
    headers: {},        // 安全：不复制任何上游鉴权头
    description: (src.config && src.config.description) || ''
  });
  delete safeConfig.secretTemplates;
  const slugRaw = String(src.slug || 'api').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'api';
  let newSlug = slugRaw;
  let n = 2;
  const existing = new Set(readServices().map(s => s.slug));
  while (existing.has(newSlug)) newSlug = `${slugRaw}-${n++}`;
  return createService({
    name: src.name,
    slug: newSlug,
    config: safeConfig,
    spec,
    ownerHash
  });
}

// ---------------------------------------------------------------------------
// 官方示例 Seed：首次启动幂等写入，填充空市场。固定 ownerHash 让示例归属
// "系统"而非任何真实用户；安装时仍走 installPublished 生成新 Key + 清空 headers。
// ---------------------------------------------------------------------------
const OFFICIAL_OWNER_HASH = crypto.createHash('sha256').update('__api2mcp_official__').digest('hex');

function ensureOfficialSeeds() {
  const seeds = require('./official-seeds.js');
  const list = readServices();
  let changed = false;
  for (const seed of seeds) {
    const existing = list.find((s) => s.id === seed.id);
    if (existing) {
      // 迁移：旧版本创建的示例缺 category 时补写（幂等，不影响其他字段）
      if (existing.config && !existing.config.category) {
        existing.config = Object.assign({}, existing.config, { category: seed.category || 'other' });
        changed = true;
      }
      continue;
    }
    list.push({
      id: seed.id,
      name: seed.name,
      slug: seed.slug,
      ownerHash: OFFICIAL_OWNER_HASH,
      apiKeyHash: hashKey(crypto.randomBytes(24).toString('hex')), // 示例 Key 不可登录，仅占位
      createdAt: new Date().toISOString(),
      config: {
        name: seed.name,
        description: seed.description,
        category: seed.category || 'other',
        baseUrl: seed.baseUrl,
        allowWrite: false,
        headers: {},
        timeoutMs: 15000,
        retry: 0,
        retryDelayMs: 500
      },
      published: true,
      publishedAt: new Date().toISOString(),
      official: true
    });
    saveSpec(seed.id, seed.spec);
    changed = true;
  }
  if (changed) writeServices(list);
  return seeds.length;
}

module.exports = {
  DATA_DIR,
  QUOTAS_FILE,
  INTENTS_FILE,
  MARKET_CATEGORIES,
  getQuotaOverride,
  setQuotaOverride,
  deleteQuotaOverride,
  readQuotas,
  readIntents,
  getIntent,
  upsertIntent,
  setIntentStatus,
  readStats,
  EVENTS_FILE,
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
  appendEvent,
  readEvents,
  ownerMonthCalls,
  currentMonth,
  setPublished,
  marketList,
  getPublishedBySlug,
  installPublished,
  ensureOfficialSeeds,
  OFFICIAL_OWNER_HASH
};
