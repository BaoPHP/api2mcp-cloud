// CLI 注册表 / 状态机 / owner 隔离 / 幂等测试。
// 沿用仓库自研 runner 形态：node test/cli-registry.js 直接运行。

'use strict';

const os = require('os');
const path = require('path');
const fs = require('fs');

const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'a2m-cli-registry-'));
process.env.A2M_DATA_DIR = path.join(TMP_DIR, 'data');
process.env.A2M_CLI_DIR = path.join(TMP_DIR, 'data', 'cli');
// 主密钥（测试专用）：config.env 走加密通道需要它。
process.env.A2M_CLI_MASTER_KEY = Buffer.alloc(32, 0x5a).toString('base64');
// 命令签名密钥（ADR-6）：argvSig 需要它；长度必须 ≥ 32 字节。
process.env.A2M_CLI_COMMAND_SECRET = 'registry-test-command-secret-0123456789abcdef';

const registry = require(path.join(__dirname, '..', 'lib', 'cli', 'registry.js'));
const cliStore = require(path.join(__dirname, '..', 'lib', 'cli', 'store.js'));

let pass = 0, fail = 0;
function ok(name, cond, detail) {
  if (cond) { pass++; console.log('PASS ' + name); }
  else { fail++; console.log('FAIL ' + name + (detail !== undefined ? ' | ' + detail : '')); }
}

const OWNER_A = 'a'.repeat(64);
const OWNER_B = 'b'.repeat(64);

const VALID_CONFIG = {
  name: '内部工单工具',
  form: 'npm',
  runtime: 'node18',
  package: { name: '@acme/ticket-mcp', version: '1.4.2' },
  command: { argv: ['npx', '-y', '@acme/ticket-mcp@1.4.2', '--stdio'] },
  image: { ref: 'registry.internal/cli2mcp/npm-node18@sha256:' + 'a'.repeat(64) },
  env: { LOG_LEVEL: 'info' },
  egressAllowlist: ['api.internal.acme.com'],
  limits: { cpuCores: 1, memoryMb: 512, pids: 128, diskMb: 1024, callTimeoutMs: 30000, startTimeoutMs: 60000, idleRecycleSec: 300, maxConcurrency: 2 },
  allowWrite: true
};

const IMAGE_REF = 'registry.internal/cli2mcp/npm-node18@sha256:' + 'b'.repeat(64);

function main() {
  // ------------------------------------------------------------------
  // 1) 服务 CRUD
  // ------------------------------------------------------------------
  let serverA;
  {
    const res = registry.createServer(OWNER_A, { ...VALID_CONFIG }, { accepted: true, termsVersion: 'cli-terms-2026-12-01' });
    ok('创建服务返回 record', !!res.record && !!res.record.id);
    ok('创建服务返回 apiKeyPlain（仅此一次）', typeof res.apiKeyPlain === 'string' && res.apiKeyPlain.startsWith('ac_'));
    serverA = res.record;
    ok('服务初始状态 DRAFT', serverA.status === 'DRAFT');
    ok('服务名已记录', serverA.name === '内部工单工具');
    ok('consent 已记录', !!serverA.consent.acceptedAt);

    const got = registry.getServer(OWNER_A, serverA.id);
    ok('读取服务一致', !!got && got.id === serverA.id);
    ok('服务记录里没有明文 API Key', !JSON.stringify(serverA).includes(res.apiKeyPlain));
    ok('服务记录只存 apiKeyHash', typeof serverA.apiKeyHash === 'string' && serverA.apiKeyHash.length === 64);

    const updated = registry.updateServer(OWNER_A, serverA.id, { name: '改名后的工单工具' });
    ok('更新后读取一致', updated && updated.name === '改名后的工单工具');

    ok('verifyApiKey 通过', registry.verifyApiKey(serverA, res.apiKeyPlain) === true);
    ok('错误 API Key 被拒', registry.verifyApiKey(serverA, 'ac_wrong') === false);

    // slug 唯一
    const res2 = registry.createServer(OWNER_A, { ...VALID_CONFIG }, { accepted: true });
    ok('同名服务 slug 自动去重', res2.record.slug !== serverA.slug && /-2$/.test(res2.record.slug), res2.record.slug);
    const res3 = registry.createServer(OWNER_A, { ...VALID_CONFIG }, { accepted: true });
    ok('第三个同名服务 slug 为 -3', /-3$/.test(res3.record.slug), res3.record.slug);
  }

  // ------------------------------------------------------------------
  // 2) owner 隔离（另一个 owner 看不到你的服务）
  // ------------------------------------------------------------------
  {
    ok('owner B 读不到 owner A 的服务', registry.getServer(OWNER_B, serverA.id) === null);
    ok('owner B 更新不了 owner A 的服务', registry.updateServer(OWNER_B, serverA.id, { name: 'hacked' }) === null);
    ok('owner B 的更新未生效', registry.getServer(OWNER_A, serverA.id).name === '改名后的工单工具');
    ok('owner B 删除不了 owner A 的服务', registry.deleteServer(OWNER_B, serverA.id) === false);
    ok('owner B 列表看不到 owner A 的服务', registry.listServers(OWNER_B).length === 0);
    ok('owner A 列表有 3 个服务', registry.listServers(OWNER_A).length === 3);
    ok('无 owner 身份时读不到任何服务', registry.getServer('', serverA.id) === null);
  }

  // ------------------------------------------------------------------
  // 3) 配置校验（argv / imageRef 白名单）
  // ------------------------------------------------------------------
  {
    const bad = registry.createServer(OWNER_A, { ...VALID_CONFIG, command: { argv: ['sh', '-c', 'rm -rf /;echo'] } }, { accepted: true });
    ok('argv 含分号被拒', !!bad.error, JSON.stringify(bad));
    const bad2 = registry.createServer(OWNER_A, { ...VALID_CONFIG, command: { argv: ['node', '$(whoami)'] } }, { accepted: true });
    ok('argv 含 $() 被拒', !!bad2.error);
    const bad3 = registry.createServer(OWNER_A, { ...VALID_CONFIG, command: { argv: ['node', '../etc/passwd'] } }, { accepted: true });
    ok('argv 含路径穿越被拒', !!bad3.error);
    const bad4 = registry.createServer(OWNER_A, { ...VALID_CONFIG, image: { ref: 'registry/foo:latest' } }, { accepted: true });
    ok('imageRef 用 tag 被拒', !!bad4.error);
    const bad5 = registry.createServer(OWNER_A, { ...VALID_CONFIG, runtime: 'node99' }, { accepted: true });
    ok('未知 runtime 被拒', !!bad5.error);
    const bad6 = registry.createServer(OWNER_A, { ...VALID_CONFIG, form: 'dockerfile' }, { accepted: true });
    ok('未知 form 被拒', !!bad6.error);
  }

  // ------------------------------------------------------------------
  // 4) 服务状态机（含非法迁移拒绝）
  // ------------------------------------------------------------------
  {
    const direct = registry.transitionServer(OWNER_A, serverA.id, 'RUNNING');
    ok('DRAFT 直接跳 RUNNING 被拒', !!direct.error, JSON.stringify(direct));
    const ok1 = registry.transitionServer(OWNER_A, serverA.id, 'BUILDING');
    ok('DRAFT → BUILDING 合法', !ok1.error && ok1.record.status === 'BUILDING');
    const ok2 = registry.transitionServer(OWNER_A, serverA.id, 'READY');
    ok('BUILDING → READY 合法', !ok2.error && ok2.record.status === 'READY');
    const bad = registry.transitionServer(OWNER_A, serverA.id, 'DRAFT');
    ok('READY → DRAFT 被拒', !!bad.error);
    const bad2 = registry.transitionServer(OWNER_A, serverA.id, 'UNKNOWN_STATE');
    ok('未知目标状态被拒', !!bad2.error);
    const cross = registry.transitionServer(OWNER_B, serverA.id, 'BUILDING');
    ok('owner B 不能迁移 owner A 的服务状态', !cross.error && registry.getServer(OWNER_A, serverA.id).status === 'READY');
  }

  // ------------------------------------------------------------------
  // 5) 版本（不可变）+ activeVersionId 一致性
  // ------------------------------------------------------------------
  let version;
  {
    const vres = registry.createVersion(OWNER_A, serverA.id, {
      form: 'npm', runtime: 'node18', imageRef: IMAGE_REF, buildId: 'b0001',
      argv: ['npx', '-y', '@acme/ticket-mcp@1.4.2', '--stdio'],
      secretBindings: ['sec_x'], egressAllowlist: ['api.internal.acme.com'],
      digest: { npm: 'sha512-x', lockfile: 'sha256-y' }, toolCount: 12
    });
    ok('创建版本成功', !!vres.record);
    version = vres.record;
    ok('版本带 argvSig', typeof version.argvSig === 'string' && version.argvSig.length === 64);
    // ADR-6：6 个字段全部入签 → 验签必须回传同样的 extras。
    const sigExtras = {
      runtime: version.runtime,
      imageRef: version.imageRef,
      env: undefined,
      egressAllowlist: version.egressAllowlist
    };
    ok('argvSig 验签通过（6 字段口径）',
      registry.verifyArgvSig(version.id, version.argv, version.argvSig, sigExtras) === true);
    ok('篡改 argv 后验签失败',
      registry.verifyArgvSig(version.id, [...version.argv, 'evil'], version.argvSig, sigExtras) === false);
    ok('篡改 imageRef 后验签失败',
      registry.verifyArgvSig(version.id, version.argv, version.argvSig,
        Object.assign({}, sigExtras, { imageRef: 'registry.internal/other@sha256:' + 'd'.repeat(64) })) === false);
    ok('篡改 egressAllowlist 后验签失败',
      registry.verifyArgvSig(version.id, version.argv, version.argvSig,
        Object.assign({}, sigExtras, { egressAllowlist: ['evil.example.com'] })) === false);
    ok('篡改 runtime 后验签失败',
      registry.verifyArgvSig(version.id, version.argv, version.argvSig,
        Object.assign({}, sigExtras, { runtime: 'node20' })) === false);

    // 未 READY 时不可设为活动版本
    const s1 = registry.setActiveVersion(OWNER_A, serverA.id, version.id);
    ok('PENDING 版本不能设为活动版本', !!s1.error, JSON.stringify(s1));

    registry.transitionVersion(OWNER_A, version.id, 'BUILDING');
    registry.transitionVersion(OWNER_A, version.id, 'READY');
    ok('版本状态 READY', registry.getVersion(OWNER_A, version.id).state === 'READY');

    const s2 = registry.setActiveVersion(OWNER_A, serverA.id, version.id);
    ok('READY 版本可设为活动版本', !s2.error && s2.record.activeVersionId === version.id);

    ok('owner B 读不到 owner A 的版本', registry.getVersion(OWNER_B, version.id) === null);
  }

  // ------------------------------------------------------------------
  // 6) 实例 + 幂等键 + 实例状态机
  // ------------------------------------------------------------------
  {
    const i1 = registry.createInstance(OWNER_A, serverA.id, version.id, { idempotencyKey: 'prov-1' });
    ok('创建实例成功', !!i1.record && i1.record.idempotencyKey === 'prov-1');
    ok('实例初始状态 PROVISIONING', i1.record.state === 'PROVISIONING');
    ok('实例 usage 初始归零', i1.record.usage.calls === 0 && i1.record.usage.containerSeconds === 0);

    const i2 = registry.createInstance(OWNER_A, serverA.id, version.id, { idempotencyKey: 'prov-1' });
    ok('同幂等键重复创建返回同一实例', i2.record.id === i1.record.id);
    ok('同幂等键重复创建标记 idempotent', i2.idempotent === true);
    ok('同幂等键未新建实例', registry.listInstances(OWNER_A, serverA.id).length === 1);

    const i3 = registry.createInstance(OWNER_A, serverA.id, version.id, { idempotencyKey: 'prov-2' });
    ok('不同幂等键创建新实例', i3.record.id !== i1.record.id);

    // P2-2：缺省幂等键必须对齐契约 §8 格式 `prov-<serverId>-<versionId>-<n>`
    // （n = 该 (serverId, versionId) 下已有实例数 → 新实例取下一个可用序号）
    const existing = registry.listInstances(OWNER_A, serverA.id).length;
    const def1 = registry.createInstance(OWNER_A, serverA.id, version.id, {});
    ok('缺省幂等键符合契约格式 prov-<serverId>-<versionId>-<n>',
      def1.record.idempotencyKey === `prov-${serverA.id}-${version.id}-${existing}`,
      def1.record.idempotencyKey);
    const def2 = registry.createInstance(OWNER_A, serverA.id, version.id, {});
    ok('第二个缺省实例序号递增',
      def2.record.idempotencyKey === `prov-${serverA.id}-${version.id}-${existing + 1}`,
      def2.record.idempotencyKey);
    ok('缺省幂等键创建的实例互不相同', def1.record.id !== def2.record.id);
    ok('缺省幂等键实例均已落盘', registry.listInstances(OWNER_A, serverA.id).length === existing + 2);

    // 实例状态机
    const bad = registry.transitionInstance(OWNER_A, i1.record.id, 'RUNNING', { runtimeInstanceId: 'rt-1' });
    // PROVISIONING → RUNNING 合法
    ok('PROVISIONING → RUNNING 合法', !bad.error && bad.record.state === 'RUNNING');
    const bad2 = registry.transitionInstance(OWNER_A, i1.record.id, 'PROVISIONING');
    ok('RUNNING → PROVISIONING 被拒', !!bad2.error, JSON.stringify(bad2));
    const ok2 = registry.transitionInstance(OWNER_A, i1.record.id, 'STOPPING');
    ok('RUNNING → STOPPING 合法', !ok2.error);
    ok('owner B 读不到 owner A 的实例', registry.getInstance(OWNER_B, i1.record.id) === null);
  }

  // ------------------------------------------------------------------
  // 7) activeVersionId 一致性：非活动版本不能建实例
  // ------------------------------------------------------------------
  {
    const v2 = registry.createVersion(OWNER_A, serverA.id, {
      imageRef: IMAGE_REF, argv: ['npx', '-y', '@acme/ticket-mcp@1.5.0']
    });
    registry.transitionVersion(OWNER_A, v2.record.id, 'BUILDING');
    registry.transitionVersion(OWNER_A, v2.record.id, 'READY');
    const r = registry.createInstance(OWNER_A, serverA.id, v2.record.id, { idempotencyKey: 'prov-x' });
    ok('非活动版本创建实例被拒', !!r.error, JSON.stringify(r));

    // 把活动版本指向一个不存在 / 非 READY 的版本
    const r2 = registry.setActiveVersion(OWNER_A, serverA.id, 'v_nonexistent');
    ok('设为不存在的版本被拒', !!r2.error);
  }

  // ------------------------------------------------------------------
  // 8) 公开视图不含哈希 / owner
  // ------------------------------------------------------------------
  {
    const view = registry.publicView(registry.getServer(OWNER_A, serverA.id));
    ok('公开视图不含 ownerHash', view.ownerHash === undefined);
    ok('公开视图不含 apiKeyHash', view.apiKeyHash === undefined);
    ok('公开视图含 id/name/status', view.id === serverA.id && view.name && view.status);
  }

  // ------------------------------------------------------------------
  // 9) 删除服务连带清理
  // ------------------------------------------------------------------
  {
    const before = cliStore.readVersions().length;
    ok('删除前有版本记录', before > 0);
    const del = registry.deleteServer(OWNER_A, serverA.id);
    ok('删除服务成功', del === true);
    ok('删除后读不到服务', registry.getServer(OWNER_A, serverA.id) === null);
    ok('删除后版本被清理', cliStore.readVersions().filter(v => v.serverId === serverA.id).length === 0);
    ok('删除后实例被清理', cliStore.readInstances().filter(i => i.serverId === serverA.id).length === 0);
  }

  // ------------------------------------------------------------------
  // 10) 原子写：中断后文件仍是合法 JSON
  // ------------------------------------------------------------------
  {
    const servers = cliStore.readServers();
    ok('删除后其余 owner A 服务仍在', servers.length === 2);
    const raw = fs.readFileSync(path.join(cliStore.CLI_DIR, 'servers.json'), 'utf8');
    ok('servers.json 仍是合法 JSON', Array.isArray(JSON.parse(raw)));
  }

  // ------------------------------------------------------------------
  // 11) P0-1：config.env 值必须走加密通道（明文不落盘、不进响应体）
  // ------------------------------------------------------------------
  {
    const ENV_PLAIN = 'sk-ConfigEnvPlaintextLeak0123456789';
    const res = registry.createServer(OWNER_A, {
      ...VALID_CONFIG,
      name: 'env 加密验证',
      env: { API_TOKEN: ENV_PLAIN, DB_PASSWORD: 'hunter2hunter2' }
    }, { accepted: true });
    ok('带 env 的服务创建成功', !!res.record);
    const envCfg = res.record.config.env;
    ok('config.env 不含明文值', envCfg.API_TOKEN !== ENV_PLAIN, JSON.stringify(envCfg));
    ok('config.env 是 { secretId, hint } 引用形态',
      !!envCfg.API_TOKEN && typeof envCfg.API_TOKEN.secretId === 'string'
      && typeof envCfg.API_TOKEN.hint === 'string');
    ok('引用形态不含任何明文字符', !JSON.stringify(envCfg).includes(ENV_PLAIN));

    const raw = fs.readFileSync(path.join(cliStore.CLI_DIR, 'servers.json'), 'utf8');
    ok('servers.json 不含 env 明文', !raw.includes(ENV_PLAIN));
    const pub = registry.publicView(res.record);
    ok('publicView 不含 env 明文', pub.config.env.API_TOKEN !== ENV_PLAIN);
    ok('publicView 的 env 只含引用', !JSON.stringify(pub.config.env).includes(ENV_PLAIN));

    // 密文本体落在 secrets.json（kind='env'）
    const secRec = cliStore.readSecrets().find(s => s.id === envCfg.API_TOKEN.secretId);
    ok('env 密文落在 secrets.json', !!secRec && secRec.kind === 'env');
    ok('env 密文记录不含明文', secRec && !JSON.stringify(secRec).includes(ENV_PLAIN));

    // 解密只在内存中发生（下发给运行面时）
    const secretsMod = require(path.join(__dirname, '..', 'lib', 'cli', 'secrets.js'));
    const resolved = secretsMod.resolveEnvSecrets(OWNER_A, res.record.id, envCfg);
    ok('下发给运行面时才解密出明文', resolved.API_TOKEN === ENV_PLAIN);
    ok('解密后磁盘仍无明文',
      !fs.readFileSync(path.join(cliStore.CLI_DIR, 'secrets.json'), 'utf8').includes(ENV_PLAIN));

    // owner 隔离：owner B 解不出别人的 env
    let threw = false;
    try { secretsMod.resolveEnvSecrets(OWNER_B, res.record.id, envCfg); } catch { threw = true; }
    ok('owner B 解不出他人 env（抛错）', threw === true);
  }

  // ------------------------------------------------------------------
  // 12) P0-2：stderrTail 入库前与读出后各脱敏一次
  // ------------------------------------------------------------------
  {
    const STA = 'sk-StderrTailLeak0123456789abcd';
    const srv = registry.createServer(OWNER_A, { ...VALID_CONFIG, name: 'stderr 脱敏验证' }, { accepted: true });
    const v = registry.createVersion(OWNER_A, srv.record.id, { argv: ['npx'], imageRef: IMAGE_REF });
    registry.transitionVersion(OWNER_A, v.record.id, 'BUILDING');
    registry.transitionVersion(OWNER_A, v.record.id, 'READY');
    registry.setActiveVersion(OWNER_A, srv.record.id, v.record.id);
    const inst = registry.createInstance(OWNER_A, srv.record.id, v.record.id, {});
    registry.transitionInstance(OWNER_A, inst.record.id, 'FAILED', { stderrTail: 'Error: token=' + STA });

    const stored = cliStore.readInstances().find(i => i.id === inst.record.id);
    ok('stderrTail 入库前已脱敏', !stored.stderrTail.includes(STA), stored.stderrTail);
    const view = registry.instancePublicView(stored);
    ok('stderrTail 读出后不含明文', !view.stderrTail.includes(STA), view.stderrTail);
    ok('stderrTail 保留非敏感上下文', view.stderrTail.includes('Error: token='));
  }

  console.log('\n=== ' + pass + '/' + (pass + fail) + ' PASS ===');
  process.exit(fail ? 1 : 0);
}

main();
