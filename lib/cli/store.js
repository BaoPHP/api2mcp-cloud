'use strict';

// CLI 域存储层：data/cli/*.json 的原子读写与 owner 隔离查询。
// 设计要点（对齐《CLI2MCP 架构设计》§2.3）：
//   1. **只做 IO，不含业务判断** —— 状态机、配额、幂等等一律在 registry/usage/quota 中实现。
//   2. **原子写**：逐字沿用 lib/store.js 的「tmp 文件 + renameSync」写法（同分区 rename 原子）。
//   3. **同步 IO 天然串行**：Node 单线程内 read → write 之间不会让出事件循环，
//      因此 mutateXxx 的 read-modify-write 是原子的。
//   4. **读失败降级**：JSON 损坏不崩服务，返回空集合并记一条 cli_store_degraded 事件。
//   5. **owner 隔离**：每个查询入口都必须经 findOwned/filterOwned，owner 不匹配返回 null
//      （不返回 403，避免存在性泄露）。
// 6. **体积红线**：单个集合文件 > 8MB 告警；> 32MB 拒绝继续写入（防内存打爆）。
// 零依赖，仅用 Node 内置模块。

const fs = require('node:fs');
const path = require('node:path');
const store = require('../store');

const CLI_DIR = process.env.A2M_CLI_DIR
  ? path.resolve(process.env.A2M_CLI_DIR)
  : path.join(store.DATA_DIR, 'cli');
const LOGS_DIR = path.join(CLI_DIR, 'logs');

// 体积红线（字节）
const WARN_BYTES = 8 * 1024 * 1024;
const HARD_LIMIT_BYTES = 32 * 1024 * 1024;

// 集合定义：servers/versions/instances/secrets/sessions 为数组；
// usage 为 { [ownerHash:month]: bucket }；builds 为构建任务数组。
const COLLECTIONS = {
  servers: { file: 'servers.json', kind: 'array', fallback: () => [] },
  versions: { file: 'versions.json', kind: 'array', fallback: () => [] },
  instances: { file: 'instances.json', kind: 'array', fallback: () => [] },
  secrets: { file: 'secrets.json', kind: 'array', fallback: () => [] },
  sessions: { file: 'sessions.json', kind: 'array', fallback: () => [] },
  usage: { file: 'usage.json', kind: 'object', fallback: () => ({}) },
  builds: { file: 'builds.json', kind: 'array', fallback: () => [] }
};

function ensureDirs() {
  fs.mkdirSync(CLI_DIR, { recursive: true });
  fs.mkdirSync(LOGS_DIR, { recursive: true });
}

function filePath(name) {
  const def = COLLECTIONS[name];
  if (!def) throw new Error('未知的 CLI 集合：' + name);
  return path.join(CLI_DIR, def.file);
}

function fallbackOf(name) {
  const def = COLLECTIONS[name];
  return def.fallback();
}

// 记录一次「集合文件损坏」事件（复用既有 events.json 管道，type 前缀 cli_ 区分）。
function noteDegraded(name, err) {
  try {
    store.appendEvent({
      type: 'cli_store_degraded',
      ownerHash: null,
      serviceId: null,
      src: 'cli',
      meta: { collection: String(name).slice(0, 32), reason: String(err && err.message).slice(0, 120) }
    });
  } catch { /* 事件写入失败不阻塞主流程 */ }
  try {
    process.stderr.write(`[cli-store] 集合 ${name} 读取失败，已降级为空集合：${err && err.message}\n`);
  } catch { /* stderr 不可用时忽略 */ }
}

// 读取一个集合。返回数组或对象（按集合定义）。
function readCollection(name) {
  ensureDirs();
  const p = filePath(name);
  if (!fs.existsSync(p)) return fallbackOf(name);
  try {
    const val = JSON.parse(fs.readFileSync(p, 'utf8'));
    const def = COLLECTIONS[name];
    if (def.kind === 'array') return Array.isArray(val) ? val : fallbackOf(name);
    return (val && typeof val === 'object' && !Array.isArray(val)) ? val : fallbackOf(name);
  } catch (e) {
    noteDegraded(name, e);
    return fallbackOf(name);
  }
}

// 写入一个集合（原子：tmp + rename）。
function writeCollection(name, value) {
  ensureDirs();
  const p = filePath(name);
  try {
    const size = fs.statSync(p).size;
    if (size > HARD_LIMIT_BYTES) {
      throw new Error(`集合 ${name} 已超过体积红线（${size} 字节），拒绝继续写入`);
    }
    if (size > WARN_BYTES) {
      process.stderr.write(`[cli-store] 集合 ${name} 体积偏大（${size} 字节），建议滚动清理\n`);
    }
  } catch (e) {
    if (e && /体积红线/.test(String(e.message))) throw e;
    // 文件不存在或 stat 失败：忽略，继续写。
  }
  const tmp = p + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(value, null, 2) + '\n', 'utf8');
  fs.renameSync(tmp, p);
  return value;
}

// 读 → 改 → 写（原子 read-modify-write）。fn 收到当前值，返回新值；
// 返回 { ok, value, error } —— 失败时不写盘，保持原文件不变。
function mutateCollection(name, fn) {
  const current = readCollection(name);
  let next;
  try {
    next = fn(current);
  } catch (e) {
    return { ok: false, value: current, error: e };
  }
  if (next === undefined) next = current;
  try {
    writeCollection(name, next);
  } catch (e) {
    return { ok: false, value: current, error: e };
  }
  return { ok: true, value: next, error: null };
}

// ---------------------------------------------------------------------------
// 命名包装（与《架构设计》§2.7 的 CliStore 接口一一对应）
// ---------------------------------------------------------------------------

function readServers() { return readCollection('servers'); }
function writeServers(list) { return writeCollection('servers', list); }
function mutateServers(fn) { return mutateCollection('servers', fn); }

function readVersions() { return readCollection('versions'); }
function writeVersions(list) { return writeCollection('versions', list); }
function mutateVersions(fn) { return mutateCollection('versions', fn); }

function readInstances() { return readCollection('instances'); }
function writeInstances(list) { return writeCollection('instances', list); }
function mutateInstances(fn) { return mutateCollection('instances', fn); }

function readSecrets() { return readCollection('secrets'); }
function writeSecrets(list) { return writeCollection('secrets', list); }
function mutateSecrets(fn) { return mutateCollection('secrets', fn); }

function readSessions() { return readCollection('sessions'); }
function writeSessions(list) { return writeCollection('sessions', list); }
function mutateSessions(fn) { return mutateCollection('sessions', fn); }

function readUsage() { return readCollection('usage'); }
function writeUsage(obj) { return writeCollection('usage', obj); }
function mutateUsage(fn) { return mutateCollection('usage', fn); }

function readBuilds() { return readCollection('builds'); }
function writeBuilds(list) { return writeCollection('builds', list); }
function mutateBuilds(fn) { return mutateCollection('builds', fn); }

// ---------------------------------------------------------------------------
// owner 隔离查询（不匹配返回 null / 空数组，绝不返回 403）
// ---------------------------------------------------------------------------

// 记录归属校验：无 ownerHash 视为不匹配（匿名不能读任何人的数据）。
function assertOwner(record, ownerHash) {
  if (!record || !ownerHash) return false;
  return record.ownerHash === ownerHash;
}

// 在列表中按 id 找 owner 自己的记录。
function findOwned(list, ownerHash, id) {
  if (!ownerHash || !id) return null;
  const found = (list || []).find(r => r && r.id === id);
  return assertOwner(found, ownerHash) ? found : null;
}

// 过滤出 owner 自己的全部记录。
function filterOwned(list, ownerHash) {
  if (!ownerHash) return [];
  return (list || []).filter(r => r && r.ownerHash === ownerHash);
}

// 生成带前缀的短 id（与 store.generateId 同样的 18 hex 长度口径）。
function newId(prefix) {
  return (prefix || '') + store.generateId();
}

module.exports = {
  CLI_DIR,
  LOGS_DIR,
  COLLECTIONS,
  WARN_BYTES,
  HARD_LIMIT_BYTES,
  ensureDirs,
  readCollection,
  writeCollection,
  mutateCollection,
  readServers,
  writeServers,
  mutateServers,
  readVersions,
  writeVersions,
  mutateVersions,
  readInstances,
  writeInstances,
  mutateInstances,
  readSecrets,
  writeSecrets,
  mutateSecrets,
  readSessions,
  writeSessions,
  mutateSessions,
  readUsage,
  writeUsage,
  mutateUsage,
  readBuilds,
  writeBuilds,
  mutateBuilds,
  assertOwner,
  findOwned,
  filterOwned,
  newId
};
