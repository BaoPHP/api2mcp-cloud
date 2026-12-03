'use strict';

// CLI 密钥服务：CRUD + AES-256-GCM 加解密 + KeyProvider 抽象 + 全链路脱敏 +
// 「明文仅创建时展示一次」。
// 依据《架构设计》§2.4.4 / §5.4：
//   - 主密钥来源：`A2M_CLI_MASTER_KEY`（base64 32 字节）；缺失时**拒绝启动密钥操作**
//     （绝不用固定弱默认值 —— 那会让密钥等同于明文）；
//   - 每条 secret 用 hkdfSync('sha256', master, salt, 'cli2mcp/secret/'+id, 32) 派生独立子密钥；
//   - 密文格式：cipher=aes-256-gcm, keyVersion, iv(12B), tag(16B), ct；
//   - 明文只在 (a) 创建/轮换响应体（仅此一次）、(b) provision 请求体、(c) 容器 env 出现；
//   - KMS 只留接口（KmsKeyProvider），契约见 docs/CLI2MCP_RUNTIME_API.md 与 §2.4.4。
// 零依赖，仅用 Node 内置模块。

const crypto = require('node:crypto');
const cliStore = require('./store');
const redact = require('./redact');

const CIPHER = 'aes-256-gcm';
const IV_BYTES = 12;
const TAG_BYTES = 16;
const KEY_BYTES = 32;
const SALT_BYTES = 16;
const KEY_VERSION = 1;

// 密钥作用域（§5.4 注入作用域）。
const SCOPES = ['account', 'service', 'team'];

// ---------------------------------------------------------------------------
// KeyProvider 抽象
// ---------------------------------------------------------------------------

/**
 * KeyProvider 接口：
 *   encrypt(plaintext: string, context: { secretId: string }) -> {
 *     cipher, keyVersion, iv, tag, ct, salt
 *   }
 *   decrypt(payload, context) -> string
 *   rotateKey() -> string
 */

// EnvKeyProvider：主密钥来自 A2M_CLI_MASTER_KEY（base64，32 字节）。
// 这是首版实现（ADR/D3 建议：不上 KMS 也满足零落盘红线）。
class EnvKeyProvider {
  constructor(options) {
    const opts = options || {};
    this.name = 'env';
    this.keyVersion = opts.keyVersion || KEY_VERSION;
    const raw = opts.masterKey !== undefined ? opts.masterKey : process.env.A2M_CLI_MASTER_KEY;
    this.masterKey = this._parseMasterKey(raw);
  }

  // 解析主密钥：base64 → 32 字节。非法则抛错（不降级到弱默认值）。
  _parseMasterKey(raw) {
    if (typeof raw !== 'string' || !raw.trim()) {
      throw new Error('缺少主密钥：请设置环境变量 A2M_CLI_MASTER_KEY（base64 编码的 32 字节）');
    }
    let buf;
    try {
      buf = Buffer.from(raw.trim(), 'base64');
    } catch {
      throw new Error('主密钥不是合法的 base64');
    }
    if (buf.length !== KEY_BYTES) {
      throw new Error(`主密钥长度必须为 ${KEY_BYTES} 字节，当前为 ${buf.length} 字节`);
    }
    return buf;
  }

  // 用 hkdf 派生每条 secret 的独立子密钥（避免同主密钥多次使用）。
  _derive(secretId, salt) {
    return Buffer.from(crypto.hkdfSync('sha256', this.masterKey, salt, 'cli2mcp/secret/' + secretId, KEY_BYTES));
  }

  encrypt(plaintext, context) {
    const ctx = context || {};
    const secretId = String(ctx.secretId || '');
    const salt = crypto.randomBytes(SALT_BYTES);
    const iv = crypto.randomBytes(IV_BYTES);
    const key = this._derive(secretId, salt);
    const cipher = crypto.createCipheriv(CIPHER, key, iv);
    const ct = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
    return {
      cipher: CIPHER,
      keyVersion: this.keyVersion,
      iv: iv.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'),
      ct: ct.toString('base64'),
      salt: salt.toString('base64')
    };
  }

  decrypt(payload, context) {
    const ctx = context || {};
    const secretId = String(ctx.secretId || '');
    const p = payload || {};
    const salt = Buffer.from(String(p.salt || ''), 'base64');
    const key = this._derive(secretId, salt);
    const decipher = crypto.createDecipheriv(CIPHER, key, Buffer.from(String(p.iv || ''), 'base64'));
    decipher.setAuthTag(Buffer.from(String(p.tag || ''), 'base64'));
    const out = Buffer.concat([
      decipher.update(Buffer.from(String(p.ct || ''), 'base64')),
      decipher.final()
    ]);
    return out.toString('utf8');
  }

  // 轮换主密钥版本（当前实现返回新版本号；真正的密钥轮换由 KMS 侧完成）。
  rotateKey() {
    this.keyVersion += 1;
    return String(this.keyVersion);
  }
}

// KmsKeyProvider：**只留接口**（P1 实现）。
// 契约：POST {kmsBaseUrl}/v1/encrypt 与 /v1/decrypt（§2.4.4）。
// 首版调用会明确报错，避免"看起来能用其实没实现"的假象。
class KmsKeyProvider {
  constructor(options) {
    const opts = options || {};
    this.name = 'kms';
    this.keyVersion = opts.keyVersion || KEY_VERSION;
    this.kmsBaseUrl = opts.kmsBaseUrl || process.env.A2M_KMS_BASE_URL || '';
    this.keyId = opts.keyId || process.env.A2M_KMS_KEY_ID || '';
    this.token = opts.token || process.env.A2M_KMS_TOKEN || '';
  }

  // 同步抛错（而不是返回 rejected promise）：首版未实现 KMS，
  // 调用方应当立刻知道"这条路走不通"，而不是误以为成功。
  encrypt(plaintext, context) {
    throw new Error('KMS 密钥后端尚未实现（P1）。首版请使用 env 主密钥提供者。');
  }

  decrypt(payload, context) {
    throw new Error('KMS 密钥后端尚未实现（P1）。首版请使用 env 主密钥提供者。');
  }

  rotateKey() {
    return String(this.keyVersion);
  }
}

// 默认提供者工厂：按环境变量 A2M_CLI_KEY_PROVIDER 选择（默认 env）。
// 注意：**延迟构造** —— 构造 EnvKeyProvider 会校验主密钥，缺失时抛错。
// 这里不在模块加载期构造，避免「没配主密钥就连服务都创建不了」。
let defaultProvider = null;
function getDefaultProvider() {
  if (defaultProvider) return defaultProvider;
  const kind = String(process.env.A2M_CLI_KEY_PROVIDER || 'env').toLowerCase();
  defaultProvider = kind === 'kms' ? new KmsKeyProvider() : new EnvKeyProvider();
  return defaultProvider;
}

// 仅供测试：替换默认提供者。
function setDefaultProvider(provider) {
  defaultProvider = provider || null;
}

// ---------------------------------------------------------------------------
// 密钥 CRUD
// ---------------------------------------------------------------------------

// 创建密钥。返回 { record, plain } —— plain **仅此一次**可见。
// record 中永远不含明文。
function create(ownerHash, serverId, name, value, scope, options) {
  const opts = options && typeof options === 'object' ? options : {};
  if (!ownerHash) return { error: '缺少归属身份' };
  const keyName = String(name || '').trim();
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(keyName)) {
    return { error: '密钥名必须是合法环境变量名（字母/数字/下划线，且不以数字开头）' };
  }
  const plain = value === undefined || value === null ? '' : String(value);
  if (!plain) return { error: '密钥值不能为空' };
  const sc = String(scope || 'service');
  if (!SCOPES.includes(sc)) return { error: `不支持的密钥作用域：${sc}` };

  const provider = opts.provider || getDefaultProvider();
  const id = cliStore.newId('sec_');
  let enc;
  try {
    enc = provider.encrypt(plain, { secretId: id });
  } catch (e) {
    return { error: '加密失败：' + (e && e.message) };
  }

  const record = {
    id,
    serverId: serverId || null,
    ownerHash,
    name: keyName,
    scope: sc,
    kind: 'secret',
    cipher: enc.cipher,
    iv: enc.iv,
    tag: enc.tag,
    ct: enc.ct,
    salt: enc.salt,
    keyVersion: enc.keyVersion,
    hint: redact.hint(plain),
    createdAt: new Date().toISOString(),
    rotatedAt: null,
    lastUsedAt: null,
    revoked: false
  };

  const res = cliStore.mutateSecrets(list => { list.push(record); return list; });
  if (!res.ok) return { error: '创建密钥失败：' + (res.error && res.error.message) };
  // 明文不进入任何返回值以外的通道；此处明文仅返回给调用方一次。
  return { record: publicView(record), plain };
}

// 读取密钥记录（owner 隔离），返回**不含明文**的公开视图。
function get(ownerHash, secretId) {
  const found = cliStore.readSecrets().find(s => s && s.id === secretId);
  if (!found || found.ownerHash !== ownerHash) return null;
  return publicView(found);
}

// 列出 owner 名下的密钥（公开视图，不含明文）。
function list(ownerHash, serverId) {
  return cliStore.filterOwned(cliStore.readSecrets(), ownerHash)
    .filter(s => !serverId || s.serverId === serverId)
    .map(publicView);
}

// 轮换密钥。返回 { record, plain }（明文仅此一次）。
function rotate(ownerHash, secretId, newValue, options) {
  const opts = options && typeof options === 'object' ? options : {};
  const plain = newValue === undefined || newValue === null ? '' : String(newValue);
  if (!plain) return { error: '新密钥值不能为空' };
  const provider = opts.provider || getDefaultProvider();

  let out = null;
  const res = cliStore.mutateSecrets(list => {
    const idx = list.findIndex(s => s && s.id === secretId && s.ownerHash === ownerHash);
    if (idx < 0) return list;
    const rec = list[idx];
    const enc = provider.encrypt(plain, { secretId: rec.id });
    rec.iv = enc.iv;
    rec.tag = enc.tag;
    rec.ct = enc.ct;
    rec.salt = enc.salt;
    rec.keyVersion = enc.keyVersion;
    rec.hint = redact.hint(plain);
    rec.rotatedAt = new Date().toISOString();
    out = rec;
    return list;
  });
  if (!res.ok) return { error: '轮换密钥失败：' + (res.error && res.error.message) };
  if (!out) return null;
  return { record: publicView(out), plain };
}

// 吊销密钥。
function revoke(ownerHash, secretId) {
  let ok = false;
  cliStore.mutateSecrets(list => {
    const idx = list.findIndex(s => s && s.id === secretId && s.ownerHash === ownerHash);
    if (idx < 0) return list;
    list[idx].revoked = true;
    list[idx].revokedAt = new Date().toISOString();
    ok = true;
    return list;
  });
  return ok;
}

// 解析某服务可用的密钥 → { env: {...} }。
//   - scope=account：对该账号所有服务可见；
//   - scope=service：只对本服务可见；
//   - 同名时 service 覆盖 account（§5.4「合并时 service > account 同名覆盖」）。
// 明文只在**内存**中返回，用于注入容器 env（不进磁盘 / 不进日志）。
function resolveForServer(ownerHash, serverId, options) {
  const opts = options && typeof options === 'object' ? options : {};
  const all = cliStore.filterOwned(cliStore.readSecrets(), ownerHash)
    .filter(s => !s.revoked)
    .filter(s => s.scope === 'service' ? s.serverId === serverId : true);
  if (!all.length) return { env: {} };

  let provider;
  try {
    provider = opts.provider || getDefaultProvider();
  } catch (e) {
    // 没有密钥需要解析 → 无需主密钥；有密钥却拿不到提供者 → 抛出真实原因。
    throw new Error('密钥后端不可用：' + (e && e.message ? e.message : '未知原因'));
  }

  const env = {};
  // 合并顺序：**先 account 级、后 service 级**（后者覆盖前者，§5.4「service > account 同名覆盖」）。
  const ordered = all.slice().sort((a, b) => {
    const rank = s => (s.scope === 'service' ? 1 : 0);
    return rank(a) - rank(b);
  });
  for (const s of ordered) {
    try {
      const plain = provider.decrypt(s, { secretId: s.id });
      env[s.name] = plain;
    } catch (e) {
      // P2-8：解密失败必须暴露真实原因（不泄露明文），而不是置空串掩盖故障。
      throw new Error(`密钥 ${s.name} 解密失败：${e && e.message ? e.message : '未知原因'}`);
    }
  }
  return { env };
}

// 标记密钥最近使用时间。
function touchUsed(ownerHash, secretId) {
  cliStore.mutateSecrets(list => {
    const idx = list.findIndex(s => s && s.id === secretId && s.ownerHash === ownerHash);
    if (idx < 0) return list;
    list[idx].lastUsedAt = new Date().toISOString();
    return list;
  });
}

// ---------------------------------------------------------------------------
// 服务配置 env 的密钥化（红线：config.env 不得存明文）
// ---------------------------------------------------------------------------
// 服务配置里的 env 值（如 API_TOKEN=sk-xxx）本质就是密钥，必须走 AES-256-GCM
// 加密通道落盘，**不得**原样存进 servers.json，也不得出现在 publicView 里。
// 存储结构：servers.json 的 config.env 变成 { NAME: { secretId, hint } }，
// 密文本体落在 secrets.json（kind='env'），与用户手动创建的密钥同构。
//
// 解密只在**下发给运行面时**发生（经 runtime-client 的 provision 请求体），
// 任何时候都不落盘、不进日志、不进 API 响应体。

// 把一组 env 明文转存为加密密钥，返回 { env: {NAME: {secretId, hint}}, secretIds: [] }。
// 已存在同名 env 密钥时不重复创建（幂等）。
function storeEnvSecrets(ownerHash, serverId, envPlain, options) {
  const opts = options && typeof options === 'object' ? options : {};
  const out = {};
  const secretIds = [];
  if (!envPlain || typeof envPlain !== 'object') return { env: out, secretIds };
  // 没有 env 要转存时无需主密钥（避免无关场景因缺主密钥而失败）。
  const names = Object.keys(envPlain).filter(k => envPlain[k] !== undefined && envPlain[k] !== null && String(envPlain[k]) !== '');
  if (!names.length) return { env: out, secretIds };

  let provider;
  try {
    provider = opts.provider || getDefaultProvider();
  } catch (e) {
    // 主密钥不可用：无法加密 → **不转存**（绝不回退到明文存盘）。
    // 调用方据此把 config.env 置空；用户需配置 A2M_CLI_MASTER_KEY 后重新提交。
    return { env: out, secretIds, error: e && e.message ? e.message : '主密钥不可用' };
  }

  for (const name of names) {
    const plain = String(envPlain[name]).slice(0, 512);
    // 幂等：同名 env 密钥已存在则复用（不重复落密文）。
    const existing = cliStore.filterOwned(cliStore.readSecrets(), ownerHash)
      .find(s => s && s.kind === 'env' && s.serverId === serverId && s.name === name && !s.revoked);
    if (existing) {
      out[name] = { secretId: existing.id, hint: existing.hint };
      secretIds.push(existing.id);
      continue;
    }
    const id = cliStore.newId('sec_');
    let enc;
    try {
      enc = provider.encrypt(plain, { secretId: id });
    } catch (e) {
      // 加密不可用（无主密钥）时**不得**回退到明文存盘 —— 直接丢弃该 env 项。
      continue;
    }
    const record = {
      id,
      serverId: serverId || null,
      ownerHash,
      name,
      scope: 'service',
      kind: 'env',
      cipher: enc.cipher,
      iv: enc.iv,
      tag: enc.tag,
      ct: enc.ct,
      salt: enc.salt,
      keyVersion: enc.keyVersion,
      hint: redact.hint(plain),
      createdAt: new Date().toISOString(),
      rotatedAt: null,
      lastUsedAt: null,
      revoked: false
    };
    const res = cliStore.mutateSecrets(list => { list.push(record); return list; });
    if (!res.ok) continue;
    out[name] = { secretId: id, hint: record.hint };
    secretIds.push(id);
  }
  return { env: out, secretIds };
}

// 解析服务配置 env 的明文（仅内存，用于下发给运行面）。
// 返回 { NAME: plaintext }。解密失败会抛出带原因的错误（不静默置空）。
function resolveEnvSecrets(ownerHash, serverId, envRefs, options) {
  const opts = options && typeof options === 'object' ? options : {};
  const provider = opts.provider || getDefaultProvider();
  const out = {};
  if (!envRefs || typeof envRefs !== 'object') return out;
  const all = cliStore.filterOwned(cliStore.readSecrets(), ownerHash);
  for (const [name, ref] of Object.entries(envRefs)) {
    if (!ref || typeof ref !== 'object' || !ref.secretId) continue;
    const rec = all.find(s => s && s.id === ref.secretId);
    if (!rec) throw new Error(`环境变量 ${name} 对应的密钥不存在`);
    if (rec.revoked) throw new Error(`环境变量 ${name} 对应的密钥已被吊销`);
    try {
      out[name] = provider.decrypt(rec, { secretId: rec.id });
    } catch (e) {
      // P2-8：解密失败必须暴露真实原因（不泄露明文），而不是置空串掩盖故障。
      throw new Error(`环境变量 ${name} 解密失败：${e && e.message ? e.message : '未知原因'}`);
    }
  }
  return out;
}

// 公开视图：**只含 hint**，绝不含 ct / iv / tag / salt。
function publicView(record) {
  if (!record) return null;
  return {
    id: record.id,
    serverId: record.serverId,
    name: record.name,
    scope: record.scope,
    kind: record.kind,
    hint: record.hint,
    keyVersion: record.keyVersion,
    createdAt: record.createdAt,
    rotatedAt: record.rotatedAt,
    lastUsedAt: record.lastUsedAt,
    revoked: !!record.revoked
  };
}

// 对一段可能含密钥的文本做脱敏（对外暴露的 redact 入口）。
function redactText(text) {
  return redact.redact(text);
}

module.exports = {
  CIPHER,
  IV_BYTES,
  TAG_BYTES,
  KEY_BYTES,
  KEY_VERSION,
  SCOPES,
  EnvKeyProvider,
  KmsKeyProvider,
  getDefaultProvider,
  setDefaultProvider,
  create,
  get,
  list,
  rotate,
  revoke,
  resolveForServer,
  touchUsed,
  storeEnvSecrets,
  resolveEnvSecrets,
  publicView,
  redact: redactText
};
