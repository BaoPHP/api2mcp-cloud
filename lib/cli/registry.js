'use strict';

// CLI 注册表：服务 / 版本 / 实例 三实体 CRUD + 状态机 + 幂等键。
// 依据《架构设计》§2.3 / §2.7 / §9.2：
//   - 所有公开方法签名都是 (ownerHash, id)，**内部第一件事就是 assertOwner**，
//     不匹配返回 null（不返回 403，避免存在性泄露，与既有 getService 行为一致）；
//   - 版本（构建产物）**不可变**：argv / imageRef 创建后不可改，改配置必须新建版本；
//   - **activeVersionId 一致性**：只有 activeVersionId 指向、且 versions.json 中存在、
//     且 state === 'READY' 的版本才可被 provision（这本身就是幂等保护）；
//   - 幂等键：同 Idempotency-Key 的 provision 请求只创建一个实例。
// 零依赖，仅用 Node 内置模块。

const crypto = require('node:crypto');
const cliStore = require('./store');
const baseStore = require('../store');
const secrets = require('./secrets');
const redact = require('./redact');

// ---------------------------------------------------------------------------
// 状态机定义
// ---------------------------------------------------------------------------

// 服务（用户视角托管对象）的状态迁移表。
const SERVER_TRANSITIONS = {
  DRAFT: ['BUILDING', 'FAILED'],
  BUILDING: ['READY', 'FAILED'],
  READY: ['BUILDING', 'STARTING', 'FAILED'],
  STARTING: ['RUNNING', 'IDLE', 'FAILED'],
  RUNNING: ['IDLE', 'STOPPING', 'FAILED'],
  IDLE: ['STARTING', 'STOPPING', 'FAILED'],
  STOPPING: ['IDLE', 'FAILED'],
  FAILED: ['DRAFT', 'BUILDING']
};

// 实例（一次运行的进程）的状态迁移表。枚举与 §3.4 运行面契约一致。
const INSTANCE_TRANSITIONS = {
  PROVISIONING: ['STARTING', 'RUNNING', 'IDLE', 'FAILED'],
  STARTING: ['RUNNING', 'IDLE', 'FAILED'],
  RUNNING: ['IDLE', 'STOPPING', 'FAILED'],
  IDLE: ['STARTING', 'RUNNING', 'STOPPING', 'FAILED'],
  STOPPING: ['STOPPED', 'IDLE', 'FAILED'],
  STOPPED: [],
  FAILED: ['STARTING', 'STOPPING']
};

// 版本（构建产物）状态迁移表。
const VERSION_TRANSITIONS = {
  PENDING: ['BUILDING', 'FAILED'],
  BUILDING: ['READY', 'FAILED'],
  READY: ['FAILED'],
  FAILED: ['PENDING', 'BUILDING']
};

const SERVER_STATES = Object.keys(SERVER_TRANSITIONS);
const INSTANCE_STATES = Object.keys(INSTANCE_TRANSITIONS);
const VERSION_STATES = Object.keys(VERSION_TRANSITIONS);

// 合法迁移判定。返回 { ok: true } 或 { ok: false, reason }。
function assertTransition(table, from, to) {
  if (!Object.prototype.hasOwnProperty.call(table, from)) {
    return { ok: false, reason: `未知状态：${from}` };
  }
  if (!Object.prototype.hasOwnProperty.call(table, to)) {
    return { ok: false, reason: `未知状态：${to}` };
  }
  if (from === to) return { ok: true };
  if (!table[from].includes(to)) {
    return { ok: false, reason: `非法状态迁移：${from} → ${to}` };
  }
  return { ok: true };
}

// ---------------------------------------------------------------------------
// 配置归一与校验
// ---------------------------------------------------------------------------

// 支持的运行时枚举（G2「枚举化命令」）。
const RUNTIMES = ['node18', 'node20', 'python311', 'binary'];

// 支持的托管形态。
const FORMS = ['npm', 'image', 'binary'];

// argv 白名单校验（G4）：长度 ≤ 32、每项 ≤ 256、禁 ; | && $() 反引号 换行 NUL、禁 .. 穿越。
const MAX_ARGV_LEN = 32;
const MAX_ARGV_ITEM_LEN = 256;
const FORBIDDEN_ARGV_CHARS = /[;|&$`\n\r\0()]/;

function validateArgv(argv) {
  if (!Array.isArray(argv) || argv.length === 0) {
    return { ok: false, reason: 'argv 必须是非空数组' };
  }
  if (argv.length > MAX_ARGV_LEN) {
    return { ok: false, reason: `argv 长度不得超过 ${MAX_ARGV_LEN}` };
  }
  for (const item of argv) {
    if (typeof item !== 'string' || !item) {
      return { ok: false, reason: 'argv 每项必须是非空字符串' };
    }
    if (item.length > MAX_ARGV_ITEM_LEN) {
      return { ok: false, reason: `argv 每项长度不得超过 ${MAX_ARGV_ITEM_LEN}` };
    }
    if (FORBIDDEN_ARGV_CHARS.test(item)) {
      return { ok: false, reason: 'argv 含非法字符（;|&$`() 换行 等）' };
    }
    if (item.includes('..')) {
      return { ok: false, reason: 'argv 不允许路径穿越（..）' };
    }
  }
  return { ok: true };
}

// 镜像引用校验：必须带 digest，且不含非法字符（§5.5「镜像不可变」）。
function validateImageRef(ref) {
  if (typeof ref !== 'string' || !ref) return { ok: false, reason: 'imageRef 不能为空' };
  if (!/@sha256:[0-9a-f]{64}$/.test(ref)) {
    return { ok: false, reason: 'imageRef 必须以 @sha256:<64位hex> 结尾（禁止 tag 引用）' };
  }
  if (!/^[a-z0-9./:@_-]+$/.test(ref)) {
    return { ok: false, reason: 'imageRef 含非法字符' };
  }
  return { ok: true };
}

// 默认限额（对应 §2.3.2 servers.json 的 limits 结构）。
const DEFAULT_LIMITS = {
  cpuCores: 1,
  memoryMb: 512,
  pids: 128,
  diskMb: 1024,
  callTimeoutMs: 30000,
  startTimeoutMs: 60000,
  idleRecycleSec: 300,
  maxConcurrency: 2
};

// 上限硬约束（G5）。
const LIMIT_CAPS = {
  callTimeoutMs: 60000,
  startTimeoutMs: 120000,
  maxConcurrency: 32
};

// 归一化限额：填默认值 + 夹紧到上限。
function normalizeLimits(limits) {
  const out = Object.assign({}, DEFAULT_LIMITS);
  const src = limits && typeof limits === 'object' ? limits : {};
  for (const k of Object.keys(DEFAULT_LIMITS)) {
    const v = Number(src[k]);
    if (!Number.isFinite(v) || v <= 0) continue;
    out[k] = Math.floor(v);
  }
  for (const [k, cap] of Object.entries(LIMIT_CAPS)) {
    if (out[k] > cap) out[k] = cap;
  }
  return out;
}

// 归一化服务配置。返回 { ok, config } 或 { ok: false, reason }。
function normalizeConfig(input) {
  const src = input && typeof input === 'object' ? input : {};
  const form = String(src.form || 'npm');
  if (!FORMS.includes(form)) return { ok: false, reason: `不支持的托管形态：${form}` };
  const runtime = String(src.runtime || 'node18');
  if (!RUNTIMES.includes(runtime)) return { ok: false, reason: `不支持的运行时：${runtime}` };

  const argv = Array.isArray(src.command && src.command.argv)
    ? src.command.argv.map(String)
    : (Array.isArray(src.argv) ? src.argv.map(String) : []);
  if (argv.length) {
    const v = validateArgv(argv);
    if (!v.ok) return { ok: false, reason: v.reason };
  }

  const imageRef = (src.image && src.image.ref) ? String(src.image.ref) : '';
  if (imageRef) {
    const v = validateImageRef(imageRef);
    if (!v.ok) return { ok: false, reason: v.reason };
  }

  // env 值**一律视为密钥**（红线）：用户最自然的用法就是把上游 API Key 填进 env。
  // 这里只做**形状归一**（变量名合法 + 长度上限），明文值随后由 createServer /
  // updateServer 交给 secrets.storeEnvSecrets 加密落盘，**不进入 servers.json**。
  const env = {};
  if (src.env && typeof src.env === 'object' && !Array.isArray(src.env)) {
    for (const [k, v] of Object.entries(src.env)) {
      const key = String(k);
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;  // 只接受合法环境变量名
      env[key] = String(v).slice(0, 512);
    }
  }

  const allowlist = Array.isArray(src.egressAllowlist)
    ? src.egressAllowlist.map(x => String(x)).slice(0, 50)
    : [];

  return {
    ok: true,
    config: {
      form,
      runtime,
      package: (src.package && typeof src.package === 'object')
        ? { name: String(src.package.name || ''), version: String(src.package.version || '') }
        : { name: '', version: '' },
      command: { argv },
      image: { ref: imageRef, entrypoint: (src.image && src.image.entrypoint) ? String(src.image.entrypoint) : null },
      env,
      egressAllowlist: allowlist,
      limits: normalizeLimits(src.limits),
      allowWrite: src.allowWrite === true
    }
  };
}

// slug 归一（与既有 spec 模式同一口径）。
function normalizeSlug(raw) {
  const s = String(raw || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
  return s || 'cli-service';
}

// 同一 owner 下 slug 唯一：冲突时追加 -2 / -3。
function uniqueSlug(list, ownerHash, slug) {
  const taken = new Set(
    (list || []).filter(s => s && s.ownerHash === ownerHash).map(s => s.slug)
  );
  if (!taken.has(slug)) return slug;
  let n = 2;
  while (taken.has(`${slug}-${n}`)) n++;
  return `${slug}-${n}`;
}

// ---------------------------------------------------------------------------
// owner 隔离
// ---------------------------------------------------------------------------

// 归属校验：不匹配返回 false。
function assertOwner(record, ownerHash) {
  if (!record || !ownerHash) return false;
  return record.ownerHash === ownerHash;
}

// 按 id 取 owner 自己的记录；不匹配返回 null（不泄露存在性）。
function getOwned(list, ownerHash, id) {
  if (!ownerHash || !id) return null;
  const found = (list || []).find(r => r && r.id === id);
  return assertOwner(found, ownerHash) ? found : null;
}

// ---------------------------------------------------------------------------
// 服务 CRUD
// ---------------------------------------------------------------------------

// 创建 CLI 服务。返回 { record, apiKeyPlain } —— apiKeyPlain **仅此一次可见**。
function createServer(ownerHash, input, consent) {
  if (!ownerHash) return { error: '缺少归属身份' };
  const src = input && typeof input === 'object' ? input : {};
  const cfg = normalizeConfig(src.config || src);
  if (!cfg.ok) return { error: cfg.reason };

  const now = new Date().toISOString();
  const id = cliStore.newId('srv_');
  const apiKeyPlain = baseStore.generateApiKey();
  // P0-1 红线：env 值一律视为密钥。先把明文 env 从待落盘配置里**摘掉**，
  // 保证即使加密失败也**绝不会**有明文进 servers.json。
  const envPlain = cfg.config.env;
  let record = {
    id,
    name: String(src.name || '未命名 CLI 服务').slice(0, 120),
    slug: '',
    ownerHash,
    apiKeyHash: baseStore.hashKey(apiKeyPlain),
    createdAt: now,
    updatedAt: now,
    status: 'DRAFT',
    consent: {
      acceptedAt: consent && consent.accepted ? now : null,
      acceptedBy: consent && consent.accepted ? ownerHash : null,
      termsVersion: consent && consent.termsVersion ? String(consent.termsVersion) : null
    },
    config: Object.assign({}, cfg.config, { env: {} }),
    activeVersionId: null,
    inviteRequired: src.inviteRequired === true,
    published: false,
    marketListingId: null
  };

  const res = cliStore.mutateServers(list => {
    record.slug = uniqueSlug(list, ownerHash, normalizeSlug(src.slug || src.name));
    list.push(record);
    return list;
  });
  if (!res.ok) return { error: '创建服务失败：' + (res.error && res.error.message) };

  // P0-1 红线：env 值一律视为密钥，转存到加密通道（secrets.json），
  // servers.json 里只留 { secretId, hint } 引用，**明文不落盘、不进响应体**。
  const stored = secrets.storeEnvSecrets(ownerHash, id, envPlain);
  if (stored.secretIds.length) {
    const envRefs = {};
    for (const [k, ref] of Object.entries(stored.env)) envRefs[k] = ref;
    const upd = cliStore.mutateServers(list => {
      const idx = list.findIndex(s => s && s.id === id && s.ownerHash === ownerHash);
      if (idx < 0) return list;
      list[idx].config = Object.assign({}, list[idx].config, { env: envRefs });
      return list;
    });
    if (!upd.ok) return { error: '环境变量转存失败：' + (upd.error && upd.error.message) };
  }
  record = getServer(ownerHash, id) || record;

  return { record, apiKeyPlain };
}

// 读取服务。owner 不匹配返回 null。
function getServer(ownerHash, id) {
  return getOwned(cliStore.readServers(), ownerHash, id);
}

// 按 slug 读取服务（owner 隔离）。
function getServerBySlug(ownerHash, slug) {
  if (!ownerHash || !slug) return null;
  const found = cliStore.readServers().find(s => s && s.ownerHash === ownerHash && s.slug === slug);
  return found || null;
}

// 列出 owner 名下的全部服务。
function listServers(ownerHash) {
  return cliStore.filterOwned(cliStore.readServers(), ownerHash);
}

// 更新服务字段（白名单字段，不允许改 ownerHash / apiKeyHash / id / createdAt）。
const MUTABLE_SERVER_FIELDS = ['name', 'inviteRequired', 'published', 'marketListingId'];

function updateServer(ownerHash, id, patch) {
  const src = patch && typeof patch === 'object' ? patch : {};
  // 先归一 config；再把 env 明文转存到加密通道，最后只把引用写回 config。
  let normalized = null;
  if (src.config && typeof src.config === 'object') {
    const cfg = normalizeConfig(src.config);
    if (!cfg.ok) return null;              // 配置非法 → 整体拒绝，不做部分更新
    normalized = cfg.config;
  }
  let envRefs = null;
  if (normalized && Object.prototype.hasOwnProperty.call(src.config, 'env')) {
    const stored = secrets.storeEnvSecrets(ownerHash, id, normalized.env);
    // 转存失败（无主密钥）时保留原有 env 引用，避免误清空；同时**不**落任何明文。
    envRefs = stored.error ? null : stored.env;
  }
  const res = cliStore.mutateServers(list => {
    const idx = list.findIndex(s => s && s.id === id && s.ownerHash === ownerHash);
    if (idx < 0) return list;                 // 不存在或非本人 → 静默不改
    const rec = list[idx];
    for (const f of MUTABLE_SERVER_FIELDS) {
      if (Object.prototype.hasOwnProperty.call(src, f)) rec[f] = src[f];
    }
    if (normalized) {
      // P0-1：config.env 只保留 { secretId, hint } 引用，明文不落盘。
      // 加密不可用时 env 置空（宁可丢配置，也绝不落明文）。
      // 未显式传 env 时保留原有 env 引用，不做意外清空。
      const nextEnv = envRefs !== null
        ? envRefs
        : (rec.config && rec.config.env ? rec.config.env : {});
      rec.config = Object.assign({}, normalized, { env: nextEnv });
      rec.updatedAt = new Date().toISOString();
    }
    return list;
  });
  if (!res.ok) return null;
  return getServer(ownerHash, id);
}

// 删除服务（连带其版本 / 实例 / 密钥）。
function deleteServer(ownerHash, id) {
  let removed = false;
  cliStore.mutateServers(list => {
    const next = list.filter(s => !(s && s.id === id && s.ownerHash === ownerHash));
    removed = next.length !== list.length;
    return next;
  });
  if (!removed) return false;
  cliStore.mutateVersions(list => list.filter(v => !(v && v.serverId === id && v.ownerHash === ownerHash)));
  cliStore.mutateInstances(list => list.filter(i => !(i && i.serverId === id && v_isOwner(i, ownerHash))));
  cliStore.mutateSecrets(list => list.filter(s => !(s && s.serverId === id && s.ownerHash === ownerHash)));
  cliStore.mutateSessions(list => list.filter(s => !(s && s.serverId === id && s.ownerHash === ownerHash)));
  return true;
}

// 小工具：实例归属判断（删除时复用）。
function v_isOwner(record, ownerHash) {
  return !!record && record.ownerHash === ownerHash;
}

// 轮换服务 API Key。返回 { record, apiKeyPlain }（明文仅此一次）。
function rotateApiKey(ownerHash, id) {
  const apiKeyPlain = baseStore.generateApiKey();
  const res = cliStore.mutateServers(list => {
    const idx = list.findIndex(s => s && s.id === id && s.ownerHash === ownerHash);
    if (idx < 0) return list;
    list[idx].apiKeyHash = baseStore.hashKey(apiKeyPlain);
    list[idx].updatedAt = new Date().toISOString();
    return list;
  });
  if (!res.ok) return null;
  const record = getServer(ownerHash, id);
  if (!record) return null;
  return { record, apiKeyPlain };
}

// 校验 API Key（与既有 spec 模式同一策略：只存哈希 + timingSafeEqual）。
function verifyApiKey(record, key) {
  if (!record || !key) return false;
  const a = Buffer.from(baseStore.hashKey(key));
  const b = Buffer.from(record.apiKeyHash || '');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// ---------------------------------------------------------------------------
// 服务状态迁移
// ---------------------------------------------------------------------------

// 迁移服务状态。非法迁移返回 { error: '非法状态迁移：X → Y' }（不静默）。
function transitionServer(ownerHash, id, toState, meta) {
  const res = cliStore.mutateServers(list => {
    const idx = list.findIndex(s => s && s.id === id && s.ownerHash === ownerHash);
    if (idx < 0) return list;
    const rec = list[idx];
    const t = assertTransition(SERVER_TRANSITIONS, rec.status, toState);
    if (!t.ok) throw new Error(t.reason);
    rec.status = toState;
    rec.updatedAt = new Date().toISOString();
    if (meta && typeof meta === 'object') rec.lastTransition = { at: rec.updatedAt, to: toState, meta: meta };
    return list;
  });
  if (!res.ok) return { error: (res.error && res.error.message) || '状态迁移失败' };
  return { record: getServer(ownerHash, id) };
}

// ---------------------------------------------------------------------------
// 版本（构建产物，不可变）
// ---------------------------------------------------------------------------

// 创建版本。spec 形如 { form, runtime, imageRef, buildId, argv, secretBindings,
//   egressAllowlist, digest, toolCount }。
// argvSig = HMAC-SHA256(controlPlaneSecret, versionId + "\n" + argv.join("\u0000"))。
function createVersion(ownerHash, serverId, spec) {
  const server = getServer(ownerHash, serverId);
  if (!server) return { error: '服务不存在' };
  const src = spec && typeof spec === 'object' ? spec : {};
  const argv = Array.isArray(src.argv) ? src.argv.map(String) : [];
  const v = validateArgv(argv);
  if (!v.ok) return { error: v.reason };
  const imageRef = String(src.imageRef || '');
  const iv = validateImageRef(imageRef);
  if (!iv.ok) return { error: iv.reason };

  const id = cliStore.newId('v_');
  const record = {
    id,
    serverId,
    ownerHash,
    createdAt: new Date().toISOString(),
    state: src.state && VERSION_STATES.includes(src.state) ? src.state : 'PENDING',
    form: String(src.form || server.config.form),
    runtime: String(src.runtime || server.config.runtime),
    imageRef,
    buildId: String(src.buildId || ''),
    argv,
    argvSig: signArgv(id, argv),
    secretBindings: Array.isArray(src.secretBindings) ? src.secretBindings.map(String) : [],
    egressAllowlist: Array.isArray(src.egressAllowlist)
      ? src.egressAllowlist.map(String)
      : (server.config.egressAllowlist || []).slice(),
    digest: (src.digest && typeof src.digest === 'object') ? src.digest : {},
    buildLogRef: String(src.buildLogRef || src.buildId || ''),
    toolCount: Number(src.toolCount) || 0
  };
  const res = cliStore.mutateVersions(list => { list.push(record); return list; });
  if (!res.ok) return { error: '创建版本失败：' + (res.error && res.error.message) };
  return { record };
}

// argv 签名密钥：与运行面共享的 HMAC 密钥（环境变量注入，未配置时用进程内随机值）。
// 注意：进程内随机值意味着重启后旧签名失效 —— 生产必须配置 A2M_CLI_COMMAND_SECRET。
let commandSecret = null;
function getCommandSecret() {
  if (commandSecret) return commandSecret;
  const env = process.env.A2M_CLI_COMMAND_SECRET;
  commandSecret = env
    ? Buffer.from(String(env), 'utf8')
    : crypto.randomBytes(32);
  return commandSecret;
}

// 计算 argvSig：HMAC-SHA256(secret, versionId + "\n" + argv.join("\u0000"))，hex。
function signArgv(versionId, argv) {
  const h = crypto.createHmac('sha256', getCommandSecret());
  h.update(String(versionId) + '\n' + (argv || []).join('\u0000'));
  return h.digest('hex');
}

// 验证 argv 签名（供测试与运行面验签对齐）。
function verifyArgvSig(versionId, argv, sig) {
  const expected = signArgv(versionId, argv);
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(String(sig || ''), 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// 读取版本（owner 隔离）。
function getVersion(ownerHash, id) {
  return getOwned(cliStore.readVersions(), ownerHash, id);
}

// 列出某服务下的版本。
function listVersions(ownerHash, serverId) {
  return cliStore.filterOwned(cliStore.readVersions(), ownerHash)
    .filter(v => v.serverId === serverId);
}

// 迁移版本状态（READY 之后不可回退）。
function transitionVersion(ownerHash, id, toState) {
  const res = cliStore.mutateVersions(list => {
    const idx = list.findIndex(v => v && v.id === id && v.ownerHash === ownerHash);
    if (idx < 0) return list;
    const rec = list[idx];
    const t = assertTransition(VERSION_TRANSITIONS, rec.state, toState);
    if (!t.ok) throw new Error(t.reason);
    rec.state = toState;
    return list;
  });
  if (!res.ok) return { error: (res.error && res.error.message) || '版本状态迁移失败' };
  return { record: getVersion(ownerHash, id) };
}

// 设置活动版本。必须指向存在且 READY 的版本。
function setActiveVersion(ownerHash, serverId, versionId) {
  const version = getVersion(ownerHash, versionId);
  if (!version || version.serverId !== serverId) return { error: '版本不存在' };
  if (version.state !== 'READY') return { error: '只有 READY 状态的版本可设为活动版本' };
  const res = cliStore.mutateServers(list => {
    const idx = list.findIndex(s => s && s.id === serverId && s.ownerHash === ownerHash);
    if (idx < 0) return list;
    list[idx].activeVersionId = versionId;
    list[idx].updatedAt = new Date().toISOString();
    return list;
  });
  if (!res.ok) return { error: '设置活动版本失败' };
  return { record: getServer(ownerHash, serverId) };
}

// ---------------------------------------------------------------------------
// 实例
// ---------------------------------------------------------------------------

// 创建实例（幂等）。
// 幂等键：idempotencyKey 优先；缺省时用 `prov-<serverId>-<versionId>`。
// 同键重复调用返回**同一个**实例（不新建）。
function createInstance(ownerHash, serverId, versionId, options) {
  const opts = options && typeof options === 'object' ? options : {};
  const server = getServer(ownerHash, serverId);
  if (!server) return { error: '服务不存在' };

  // activeVersionId 一致性：只允许对活动版本建实例。
  const version = getVersion(ownerHash, versionId);
  if (!version || version.serverId !== serverId) return { error: '版本不存在' };
  if (version.state !== 'READY') return { error: '只有 READY 状态的版本可创建实例' };
  if (server.activeVersionId !== versionId) {
    return { error: '版本不是当前活动版本，拒绝创建实例' };
  }

  const key = String(opts.idempotencyKey || `prov-${serverId}-${versionId}`);
  const existing = cliStore.filterOwned(cliStore.readInstances(), ownerHash)
    .find(i => i && i.idempotencyKey === key);
  if (existing) return { record: existing, idempotent: true };

  const id = opts.instanceId || cliStore.newId('i_');
  const now = new Date().toISOString();
  const record = {
    id,
    serverId,
    versionId,
    ownerHash,
    runtimeInstanceId: null,
    state: 'PROVISIONING',
    createdAt: now,
    startedAt: null,
    lastActiveAt: null,
    stoppedAt: null,
    exitCode: null,
    failClass: null,
    stderrTail: '',
    idempotencyKey: key,
    usage: { containerSeconds: 0, egressBytes: 0, calls: 0 }
  };
  const res = cliStore.mutateInstances(list => { list.push(record); return list; });
  if (!res.ok) return { error: '创建实例失败：' + (res.error && res.error.message) };
  return { record, idempotent: false };
}

// 读取实例（owner 隔离）。
function getInstance(ownerHash, id) {
  return getOwned(cliStore.readInstances(), ownerHash, id);
}

// 列出某服务下的实例。
function listInstances(ownerHash, serverId) {
  return cliStore.filterOwned(cliStore.readInstances(), ownerHash)
    .filter(i => i.serverId === serverId);
}

// 迁移实例状态。非法迁移返回 { error }。
function transitionInstance(ownerHash, id, toState, meta) {
  const res = cliStore.mutateInstances(list => {
    const idx = list.findIndex(i => i && i.id === id && i.ownerHash === ownerHash);
    if (idx < 0) return list;
    const rec = list[idx];
    const t = assertTransition(INSTANCE_TRANSITIONS, rec.state, toState);
    if (!t.ok) throw new Error(t.reason);
    const now = new Date().toISOString();
    rec.state = toState;
    if (toState === 'RUNNING' && !rec.startedAt) rec.startedAt = now;
    if (toState === 'STOPPING' || toState === 'STOPPED') rec.stoppedAt = now;
    if (meta && typeof meta === 'object') {
      if (typeof meta.runtimeInstanceId === 'string') rec.runtimeInstanceId = meta.runtimeInstanceId;
      // P0-2 红线：stderr 尾部入库前脱敏（运行面用户进程把 token 打到 stderr
      // 是极常见的失败模式）。契约 §3.6 要求「所有 text 必须已脱敏」。
      if (typeof meta.stderrTail === 'string') rec.stderrTail = redact.redact(meta.stderrTail).slice(0, 4096);
      if (typeof meta.failClass === 'string') rec.failClass = meta.failClass;
      if (typeof meta.exitCode === 'number') rec.exitCode = meta.exitCode;
    }
    return list;
  });
  if (!res.ok) return { error: (res.error && res.error.message) || '实例状态迁移失败' };
  return { record: getInstance(ownerHash, id) };
}

// 更新实例的运行时标识与活跃时间（不涉及状态迁移）。
function touchInstance(ownerHash, id, patch) {
  const src = patch && typeof patch === 'object' ? patch : {};
  const res = cliStore.mutateInstances(list => {
    const idx = list.findIndex(i => i && i.id === id && i.ownerHash === ownerHash);
    if (idx < 0) return list;
    const rec = list[idx];
    if (typeof src.runtimeInstanceId === 'string') rec.runtimeInstanceId = src.runtimeInstanceId;
    rec.lastActiveAt = new Date().toISOString();
    return list;
  });
  if (!res.ok) return null;
  return getInstance(ownerHash, id);
}

// ---------------------------------------------------------------------------
// 公开视图（不含哈希 / 密钥）
// ---------------------------------------------------------------------------

// 对外暴露的服务视图：不含 ownerHash / apiKeyHash。
function publicView(record) {
  if (!record) return null;
  return {
    id: record.id,
    name: record.name,
    slug: record.slug,
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
    status: record.status,
    consent: record.consent ? { acceptedAt: record.consent.acceptedAt, termsVersion: record.consent.termsVersion } : null,
    config: record.config,
    activeVersionId: record.activeVersionId,
    published: !!record.published,
    inviteRequired: !!record.inviteRequired
  };
}

// 对外暴露的实例视图：stderr 尾部脱敏（写入时已脱敏，这里再脱敏一次做双保险）并截断（≤4KB）。
function instancePublicView(record) {
  if (!record) return null;
  return {
    id: record.id,
    serverId: record.serverId,
    versionId: record.versionId,
    state: record.state,
    runtimeInstanceId: record.runtimeInstanceId,
    createdAt: record.createdAt,
    startedAt: record.startedAt,
    lastActiveAt: record.lastActiveAt,
    stoppedAt: record.stoppedAt,
    failClass: record.failClass,
    stderrTail: redact.redact(String(record.stderrTail || '')).slice(0, 4096),
    usage: record.usage || { containerSeconds: 0, egressBytes: 0, calls: 0 }
  };
}

module.exports = {
  SERVER_TRANSITIONS,
  INSTANCE_TRANSITIONS,
  VERSION_TRANSITIONS,
  SERVER_STATES,
  INSTANCE_STATES,
  VERSION_STATES,
  RUNTIMES,
  FORMS,
  DEFAULT_LIMITS,
  LIMIT_CAPS,
  MAX_ARGV_LEN,
  MAX_ARGV_ITEM_LEN,
  assertTransition,
  validateArgv,
  validateImageRef,
  normalizeLimits,
  normalizeConfig,
  normalizeSlug,
  uniqueSlug,
  assertOwner,
  getOwned,
  createServer,
  getServer,
  getServerBySlug,
  listServers,
  updateServer,
  deleteServer,
  rotateApiKey,
  verifyApiKey,
  transitionServer,
  createVersion,
  getVersion,
  listVersions,
  transitionVersion,
  setActiveVersion,
  createInstance,
  getInstance,
  listInstances,
  transitionInstance,
  touchInstance,
  signArgv,
  verifyArgvSig,
  publicView,
  instancePublicView
};
