// CLI2MCP M0 底座 —— 独立验证脚本（QA 自研，非工程师测试的复述）。
//
// 立场：怀疑者。本脚本不复用 test/cli-*.js 的任何断言，而是针对
//   A) 红线合规（控制面不执行用户代码 / 密钥零泄漏 / 零依赖）
//   B) 功能正确性（owner 隔离 / 状态机 / 配额 / 分帧 / 出网策略 / HMAC）
//   C) 文档与实现一致性
// 逐条重新取证，边界值以「正好等于」和「超出 1」各测一次。
//
// 运行：node test/cli-verification.js   （零依赖，仅 Node 内置模块）

'use strict';

const os = require('os');
const path = require('path');
const fs = require('fs');
const http = require('http');

const ROOT = path.join(__dirname, '..');
const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'a2m-cli-verify-'));
process.env.A2M_DATA_DIR = path.join(TMP_DIR, 'data');
process.env.A2M_CLI_DIR = path.join(TMP_DIR, 'data', 'cli');
process.env.A2M_CLI_MASTER_KEY = Buffer.alloc(32, 0x5a).toString('base64');
process.env.A2M_CLI_COMMAND_SECRET = 'qa-fixed-command-secret-for-verification';

const cliStore = require(path.join(ROOT, 'lib', 'cli', 'store.js'));
const registry = require(path.join(ROOT, 'lib', 'cli', 'registry.js'));
const quota = require(path.join(ROOT, 'lib', 'cli', 'quota.js'));
const usage = require(path.join(ROOT, 'lib', 'cli', 'usage.js'));
const secrets = require(path.join(ROOT, 'lib', 'cli', 'secrets.js'));
const policy = require(path.join(ROOT, 'lib', 'cli', 'policy.js'));
const frame = require(path.join(ROOT, 'lib', 'cli', 'frame.js'));
const redact = require(path.join(ROOT, 'lib', 'cli', 'redact.js'));
const rt = require(path.join(ROOT, 'lib', 'cli', 'runtime-client.js'));

let pass = 0, fail = 0;
const failures = [];
function ok(name, cond, detail) {
  if (cond) { pass++; console.log('PASS ' + name); }
  else {
    fail++;
    failures.push({ name, detail: detail === undefined ? '' : String(detail) });
    console.log('FAIL ' + name + (detail !== undefined ? ' | ' + detail : ''));
  }
}
function section(title) { console.log('\n----- ' + title + ' -----'); }

const OWNER_A = 'a'.repeat(64);
const OWNER_B = 'b'.repeat(64);
const SECRET = 'qa-shared-secret';

const IMG = 'registry.internal/cli2mcp/npm-node18@sha256:' + 'c'.repeat(64);
function mkConfig(over) {
  return Object.assign({
    name: '验证服务',
    form: 'npm',
    runtime: 'node18',
    command: { argv: ['npx', '-y', 'pkg@1.0.0', '--stdio'] },
    image: { ref: IMG }
  }, over || {});
}
// 造一个「可建实例」的完整服务（版本 READY + 设为活动版本）。
function mkReadyService(owner, cfg) {
  const s = registry.createServer(owner, cfg || mkConfig(), { accepted: true });
  const v = registry.createVersion(owner, s.record.id, {
    argv: (cfg && cfg.command && cfg.command.argv) || ['npx', '-y', 'pkg@1.0.0', '--stdio'],
    imageRef: IMG
  });
  registry.transitionVersion(owner, v.record.id, 'BUILDING');
  registry.transitionVersion(owner, v.record.id, 'READY');
  registry.setActiveVersion(owner, s.record.id, v.record.id);
  return { server: s.record, version: v.record };
}

// ===========================================================================
// A. 红线合规
// ===========================================================================

function A1() {
  section('A1 控制面永不执行用户代码');
  // 逐文件扫描 lib/cli/ + server.js，找任意代码执行入口。
  // 注意：RegExp.prototype.exec 不算代码执行，故排除 `.exec(`。
  const EXEC_RE = /\b(child_process|execSync|execFileSync|execFile|spawnSync|spawn|fork)\b|(?<![.\w])exec\s*\(|\bvm\s*\.\s*run(InNewContext|InThisContext)?\s*\(|require\s*\(\s*['"](node:)?vm['"]\s*\)|new\s+Function\s*\(|(?<![.\w])eval\s*\(/;
  const files = [];
  const cliDir = path.join(ROOT, 'lib', 'cli');
  for (const f of fs.readdirSync(cliDir)) {
    if (f.endsWith('.js')) files.push(path.join(cliDir, f));
  }
  files.push(path.join(ROOT, 'server.js'));
  let hits = [];
  for (const f of files) {
    const src = fs.readFileSync(f, 'utf8');
    src.split('\n').forEach((line, i) => {
      // 排除注释行与「字符串里提到」的说明性文本
      const t = line.trim();
      if (t.startsWith('//') || t.startsWith('*') || t.startsWith('/*')) return;
      if (EXEC_RE.test(line)) hits.push(path.basename(f) + ':' + (i + 1) + ' ' + t.slice(0, 90));
    });
  }
  ok('lib/cli/*（10 个文件）+ server.js 无任何代码执行入口', hits.length === 0, hits.join(' ;; '));

  // frame.js 必须零 require（运行面要逐字 vendor）。
  const frameSrc = fs.readFileSync(path.join(ROOT, 'lib', 'cli', 'frame.js'), 'utf8');
  ok('frame.js 不含任何 require（可被逐字 vendor）', !/require\s*\(/.test(frameSrc));

  // runtime-client 只应发 HTTP，不得有文件执行能力。
  const rcSrc = fs.readFileSync(path.join(ROOT, 'lib', 'cli', 'runtime-client.js'), 'utf8');
  ok('runtime-client.js 只 require node:http/https/crypto/fs/path',
    (rcSrc.match(/require\('([^']+)'\)/g) || []).every(m => /node:(http|https|crypto|fs|path)/.test(m)));

  // runtime-client 不得读用户代码路径（argv 文件）
  ok('runtime-client.js 不含 fs.readFile 读取 argv 的痕迹',
    !/readFileSync\s*\(\s*argv/i.test(rcSrc));
}

function A2() {
  section('A2 密钥零泄漏（独立取证）');
  const PLAIN = 'sk-QaVerifySecretValue_0123456789';
  const created = secrets.create(OWNER_A, 'srv_qa', 'QA_TOKEN', PLAIN, 'service');
  ok('密钥创建成功', !created.error && !!created.record, created.error);
  ok('创建响应一次性返回明文（仅此一次语义）', created.plain === PLAIN);

  // 遍历 data/ 下所有文件（含 .tmp），不得出现明文。
  const dataDir = path.join(TMP_DIR, 'data');
  const offenders = [];
  const walk = (dir) => {
    if (!fs.existsSync(dir)) return;
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) { walk(p); continue; }
      const buf = fs.readFileSync(p);
      if (buf.includes(Buffer.from(PLAIN, 'utf8'))) offenders.push(p);
    }
  };
  walk(dataDir);
  ok('data/ 目录全部文件（含临时文件）均无明文密钥', offenders.length === 0, offenders.join(','));

  // API 层视图不得暴露密文字段。
  const pub = secrets.get(OWNER_A, created.record.id);
  const leakFields = ['ct', 'iv', 'tag', 'salt', 'cipher'];
  ok('secrets.get 返回的公开视图不含 ct/iv/tag/salt',
    leakFields.every(f => !(f in pub)), JSON.stringify(Object.keys(pub)));
  const lst = secrets.list(OWNER_A);
  ok('secrets.list 每项均不含密文字段',
    lst.every(s => leakFields.every(f => !(f in s))), JSON.stringify(Object.keys(lst[0] || {})));

  // 明文只在内存（resolveForServer），不落盘。
  const env = secrets.resolveForServer(OWNER_A, 'srv_qa');
  ok('resolveForServer 在内存中还原明文（供容器 env 注入）', env.env.QA_TOKEN === PLAIN);
  const offenders2 = [];
  walk(dataDir);
  ok('resolveForServer 之后磁盘仍无明文', offenders2.length === 0);

  // 脱敏正则覆盖常见密钥形态。
  const samples = [
    'sk-abcdefghijklmnopqrstuvwx',
    'ghp_abcdefghijklmnopqrstuvwxyz0123',
    'AKIAIOSFODNN7EXAMPLE',
    'xoxb-1234567890-abcdefghij',
    'Bearer abcdefghijklmnop',
    'password: supersecretvalue',
    'api_key = "abcdefgh12345"',
    'eyJhbGciOiJIUzI1NiIs.eyJzdWIiOiIxMjM0NTY.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'
  ];
  const missed = samples.filter(s => redact.redact(s).includes(s.match(/[A-Za-z0-9_-]{10,}/)[0]));
  ok('redact 覆盖 8 类常见密钥形态', missed.length === 0, missed.join(' ;; '));
  ok('redact 不破坏非敏感文本', redact.redact('普通说明文字，无密钥') === '普通说明文字，无密钥');
  ok('redactObject 递归脱敏嵌套字段',
    redact.redactObject({ a: { b: 'sk-abcdefghijklmnopqrst' } }).a.b !== 'sk-abcdefghijklmnopqrst');

  // --- 回归守卫：值含特殊字符时 kv-assignment 正则会漏脱敏 ---
  // kv-assignment 的值字符类排除了 ] } , ; 空白 引号 —— 当特殊字符落在**前 8 字符内**时，
  // 整个匹配失败（长度不足 8），**明文原样保留**。
  const specialCases = [
    'password=ab]cdefghijkl',
    'password=ab}cdefghijkl',
    'password=ab,cdefghijkl',
    'password=ab;cdefghijkl',
    'password=ab cdefghijkl',
    'password=ab"cdefghijkl'
  ];
  const specialLeaked = specialCases.filter(s => redact.redact(s).includes(s.split('=')[1]));
  ok('【红线】redact 对含特殊字符（] } , ; 空格 引号）的赋值形态也脱敏',
    specialLeaked.length === 0,
    specialLeaked.map(s => s + ' -> ' + redact.redact(s)).join(' ;; '));

  // sk- 形态的密钥含 ] 时，openai-key 规则只吃 [A-Za-z0-9_-]，因此要靠 kv-assignment 兜底。
  const skSpecial = 'sk-Abc]DEF-GHIJKLMNOPQRST';
  ok('【红线】含特殊字符的 sk- 密钥不原样保留',
    !redact.redact('Error: token=' + skSpecial).includes(skSpecial),
    'token=' + skSpecial + ' -> ' + redact.redact('Error: token=' + skSpecial));

  // --- 回归守卫：redact 必须是幂等的（否则「双保险」双重脱敏会无界增长）---
  const idemSamples = [
    'Error: token=sk-Secret0123456789abcdef',
    'Error: token=abcdefghijklmnop',
    'Bearer abcdefghijklmnop'
  ];
  const notIdem = idemSamples.filter(s => {
    const p1 = redact.redact(s);
    const p2 = redact.redact(p1);
    return p1 !== p2;
  });
  ok('【红线】redact 幂等（redact(redact(x)) === redact(x)）',
    notIdem.length === 0,
    notIdem.map(s => s + ' -> ' + redact.redact(s) + ' -> ' + redact.redact(redact.redact(s))).join(' ;; '));

  // 幂等增长会导致 stderrTail 在「入库 + 出库」双过 redact 后被逐次加长。
  const growth = (() => {
    let t = 'Error: token=sk-Secret0123456789abcdef';
    const p1 = redact.redact(t);
    const p2 = redact.redact(p1);
    return p2.length - p1.length;
  })();
  ok('【红线】二次脱敏不产生额外字符增长', growth === 0, '二次脱敏后长度增加 ' + growth + ' 字符');

  // --- 回归守卫：JSON 多字段形态（引号分支 + 前瞻互相打架导致整条漏网）---
  // {"api_key":"sec","other":"keep"} —— 值后面跟的是 ,other= 而不是行尾，
  // 引号分支的前瞻（要求「下一个 key=value 赋值或行尾」）匹配不上 → 回退裸值分支，
  // 裸值分支首字符又不能是引号 → 整条漏网，明文原样保留。
  const jsonLeakCases = [
    '{"api_key":"mySecretValue123","other":"keep"}',
    '{"password":"mySecretValue123","x":1}',
    '{"token":"mySecretValue123","x":1}',
    '{"a":1,"api_key":"mySecretValue123","b":2}'
  ];
  const jsonLeaked = jsonLeakCases.filter(s => redact.redact(s).includes('mySecretValue123'));
  ok('【红线】redact 对 JSON 多字段形态也脱敏（值后跟其它字段时不得漏网）',
    jsonLeaked.length === 0,
    jsonLeaked.map(s => s + ' -> ' + redact.redact(s)).join(' ;; '));

  // 单字段 JSON 是好的，但多字段漏 —— 两者一起钉住，防止修多字段时破坏单字段
  ok('【红线】redact 对 JSON 单字段形态脱敏',
    redact.redact('{"api_key":"mySecretValue123"}').includes('[REDACTED]'),
    redact.redact('{"api_key":"mySecretValue123"}'));
  ok('【红线】redact 脱敏后 JSON 仍可 JSON.parse',
    (() => { try { JSON.parse(redact.redact('{"api_key":"mySecretValue123","other":"keep"}')); return true; } catch { return false; } })(),
    redact.redact('{"api_key":"mySecretValue123","other":"keep"}'));

  // --- 回归守卫：JSON 片段【后面还有尾随文本】的形态 ---
  // 引号分支的前瞻要求「下一个赋值 / 换行 / 行尾」。当 JSON 片段后面还跟着
  // 普通文本（如日志后缀 " failed"、访问日志的 " 500"）时，前瞻全部落空 →
  // 回退裸值分支（首字符不能是引号）→ 也失败 → 整条漏网。
  const jsonTailCases = [
    'Error: cfg {"api_key":"mySecretValue123"} failed',
    'prefix {"api_key":"mySecretValue123"} suffix',
    '{"api_key":"mySecretValue123"} trailing',
    'GET /x {"api_key":"mySecretValue123"} 500',
    '{"api_key":"mySecretValue123"} other=keepme'
  ];
  const jsonTailLeaked = jsonTailCases.filter(s => redact.redact(s).includes('mySecretValue123'));
  ok('【红线】redact 对 JSON 片段 + 尾随文本的形态也脱敏',
    jsonTailLeaked.length === 0,
    jsonTailLeaked.map(s => s + ' -> ' + redact.redact(s)).join(' ;; '));

  // --- 回归守卫：哨兵字符不得残留到输出/落盘 ---
  ok('【红线】redact 输出无内部哨兵残留',
    !/[\uE000-\uF8FF]/.test(redact.redact('token=abc, other=keepme')) &&
    !/[\uE000-\uF8FF]/.test(redact.redact('Error: token=sk-Secret0123456789abcdef')));
  ok('【红线】redact 连续 3 轮结果稳定',
    redact.redact(redact.redact(redact.redact('token=abc, other=keepme'))) ===
    redact.redact('token=abc, other=keepme'));

  // --- 回归守卫：过度脱敏不得吃掉相邻的非敏感赋值 ---
  ok('【红线】相邻非敏感赋值被保留（过度脱敏防护）',
    redact.redact('token=abc, other=keepme') === 'token=[REDACTED], other=keepme',
    redact.redact('token=abc, other=keepme'));

  // hint 不得可还原短密钥（长度 <= 8 时 hint = 前4 + 掩码 + 后2 → 全值可还原）。
  const shortVal = 'abcdefgh';
  const short = secrets.create(OWNER_A, 'srv_qa', 'SHORT1', shortVal, 'service');
  const shortHint = short.record.hint;
  const masked = shortHint.replace(/•+/g, '');
  const reconstructable = masked.length >= shortVal.length && shortVal.startsWith(masked);
  ok('短密钥（8 字符）的 hint 不泄露全值', !reconstructable,
    '明文=' + shortVal + ' hint=' + shortHint + ' → 去掉掩码即得 ' + masked + '，全值可还原');
  const longVal = 'abcdefghij';
  const longHint = secrets.create(OWNER_A, 'srv_qa', 'LONG1', longVal, 'service').record.hint;
  ok('长密钥（10 字符）的 hint 不泄露全值',
    longHint.replace(/•+/g, '').length < longVal.length, 'hint=' + longHint);

  // --- 关键取证：config.env 是明文通道，且 redact 未接入 registry ---
  const ENV_PLAIN = 'sk-ConfigEnvPlaintextLeak0123456789';
  const envServer = registry.createServer(OWNER_A, mkConfig({
    name: 'env 泄漏取证',
    env: { API_TOKEN: ENV_PLAIN, DB_PASSWORD: 'hunter2hunter2' }
  }), { accepted: true });
  ok('【红线】config.env 中的值不原样进入记录（应脱敏或转存 secrets）',
    envServer.record.config.env.API_TOKEN !== ENV_PLAIN,
    'config.env=' + JSON.stringify(envServer.record.config.env));
  const envRaw = fs.readFileSync(path.join(cliStore.CLI_DIR, 'servers.json'), 'utf8');
  ok('【红线】servers.json 不含 config.env 明文', !envRaw.includes(ENV_PLAIN));
  const envPub = registry.publicView(envServer.record);
  ok('【红线】publicView 不暴露 config.env 明文',
    envPub.config.env.API_TOKEN !== ENV_PLAIN, JSON.stringify(envPub.config.env));

  // --- 关键取证：stderrTail 未过 redact ---
  const STA = 'sk-StderrTailLeak0123456789abcd';
  const r2 = registry.createServer(OWNER_A, mkConfig({ name: 'stderr 泄漏取证' }), { accepted: true });
  const v2 = registry.createVersion(OWNER_A, r2.record.id, { argv: ['npx'], imageRef: IMG });
  registry.transitionVersion(OWNER_A, v2.record.id, 'BUILDING');
  registry.transitionVersion(OWNER_A, v2.record.id, 'READY');
  registry.setActiveVersion(OWNER_A, r2.record.id, v2.record.id);
  const inst2 = registry.createInstance(OWNER_A, r2.record.id, v2.record.id, {});
  registry.transitionInstance(OWNER_A, inst2.record.id, 'FAILED', { stderrTail: 'Error: token=' + STA });
  const instView = registry.instancePublicView(registry.getInstance(OWNER_A, inst2.record.id));
  ok('【红线】stderrTail 入库前已脱敏（不含 sk- 形态明文）',
    !instView.stderrTail.includes(STA), instView.stderrTail);

  // --- 回归守卫：stderrTail 里的密钥含特殊字符时也必须脱敏 ---
  const STA2 = 'sk-Abc]DEF-GHIJKLMNOPQRST';
  registry.transitionInstance(OWNER_A, inst2.record.id, 'FAILED', { stderrTail: 'Error: token=' + STA2 });
  const instView2 = registry.instancePublicView(registry.getInstance(OWNER_A, inst2.record.id));
  ok('【红线】stderrTail 中含特殊字符的密钥也被脱敏',
    !instView2.stderrTail.includes(STA2) && !instView2.stderrTail.includes('DEF-GHIJKLMNOPQRST'),
    instView2.stderrTail);
  const instRaw = fs.readFileSync(path.join(cliStore.CLI_DIR, 'instances.json'), 'utf8');
  ok('【红线】instances.json 不含含特殊字符的密钥明文', !instRaw.includes(STA2));

  // --- 回归守卫：出入库双过 redact 不得让 stderrTail 逐次变长 ---
  const beforeLen = instView2.stderrTail.length;
  const again = registry.instancePublicView(registry.getInstance(OWNER_A, inst2.record.id)).stderrTail;
  ok('【红线】stderrTail 反复读取长度稳定（双过 redact 不累积增长）',
    again.length === beforeLen, '第一次 ' + beforeLen + ' → 第二次 ' + again.length);

  // --- 回归守卫：stderrTail 里的 JSON 形态密钥也必须脱敏 ---
  const JSON_SEC = 'myJsonSecretValue123';
  const jsonPayload = 'Error: config {"api_key":"' + JSON_SEC + '","host":"x"}';
  registry.transitionInstance(OWNER_A, inst2.record.id, 'FAILED', { stderrTail: jsonPayload });
  const instView3 = registry.instancePublicView(registry.getInstance(OWNER_A, inst2.record.id));
  ok('【红线】stderrTail 中 JSON 形态的密钥也被脱敏',
    !instView3.stderrTail.includes(JSON_SEC), instView3.stderrTail);
  const instRaw2 = fs.readFileSync(path.join(cliStore.CLI_DIR, 'instances.json'), 'utf8');
  ok('【红线】instances.json 不含 JSON 形态的密钥明文', !instRaw2.includes(JSON_SEC));

  // --- 回归守卫：落盘内容不得含内部哨兵字符（不可见字符污染）---
  ok('【红线】instances.json 不含内部哨兵字符（私用区码点）',
    !/[\uE000-\uF8FF]/.test(instRaw2));

  // --- 回归守卫：stderrTail 里的 JSON + 尾随文本也必须脱敏 ---
  const JSON_TAIL_SEC = 'myJsonTailSecret456';
  registry.transitionInstance(OWNER_A, inst2.record.id, 'FAILED', {
    stderrTail: 'Error: cfg {"api_key":"' + JSON_TAIL_SEC + '"} failed'
  });
  const instView4 = registry.instancePublicView(registry.getInstance(OWNER_A, inst2.record.id));
  ok('【红线】stderrTail 中 JSON + 尾随文本的密钥也被脱敏',
    !instView4.stderrTail.includes(JSON_TAIL_SEC), instView4.stderrTail);
  const instRaw3 = fs.readFileSync(path.join(cliStore.CLI_DIR, 'instances.json'), 'utf8');
  ok('【红线】instances.json 不含 JSON + 尾随文本形态的密钥明文', !instRaw3.includes(JSON_TAIL_SEC));
}

function A3() {
  section('A3 零依赖承诺');
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const deps = Object.keys(pkg.dependencies || {});
  const devDeps = Object.keys(pkg.devDependencies || {});
  ok('package.json dependencies 为空', deps.length === 0, deps.join(','));
  ok('package.json devDependencies 为空', devDeps.length === 0, devDeps.join(','));

  // 逐文件列出 require 清单并校验：只允许 node: 内置模块或相对路径。
  const builtin = new Set(require('node:module').builtinModules.map(m => 'node:' + m).concat(require('node:module').builtinModules));
  const cliDir = path.join(ROOT, 'lib', 'cli');
  const bad = [];
  const inventory = [];
  for (const f of fs.readdirSync(cliDir).filter(x => x.endsWith('.js'))) {
    const src = fs.readFileSync(path.join(cliDir, f), 'utf8');
    const mods = (src.match(/require\('([^']+)'\)/g) || [])
      .map(m => m.slice("require('".length, -2));
    inventory.push(f + ': ' + (mods.join(', ') || '(无)'));
    for (const m of mods) {
      const okMod = m.startsWith('.') || m.startsWith('/') || builtin.has(m);
      if (!okMod) bad.push(f + ' -> ' + m);
    }
  }
  console.log('    require 清单：\n      ' + inventory.join('\n      '));
  ok('lib/cli/* 的 require 全部为 node: 内置模块或相对路径', bad.length === 0, bad.join(' ;; '));

  // 传递依赖：../store 与 ../auth 也必须零外部依赖。
  const storeSrc = fs.readFileSync(path.join(ROOT, 'lib', 'store.js'), 'utf8');
  const authSrc = fs.readFileSync(path.join(ROOT, 'lib', 'auth.js'), 'utf8');
  const transit = [storeSrc, authSrc].flatMap(s => (s.match(/require\('([^']+)'\)/g) || [])
    .map(m => m.slice("require('".length, -2)))
    .filter(m => !m.startsWith('.') && !builtin.has(m));
  ok('传递依赖 lib/store.js、lib/auth.js 也无第三方模块', transit.length === 0, transit.join(','));

  // 无 node_modules 依赖残留。
  ok('仓库内无 node_modules 目录', !fs.existsSync(path.join(ROOT, 'node_modules')));
}

function B4() {
  section('B4 owner 隔离（API 级逐个验证）');
  const a = mkReadyService(OWNER_A);
  const b = mkReadyService(OWNER_B);

  ok('A 列出自己的服务（≥1）', registry.listServers(OWNER_A).length >= 1);
  ok('B 列出自己的服务（≥1）', registry.listServers(OWNER_B).length >= 1);
  ok('B 的列表不含 A 的服务', !registry.listServers(OWNER_B).some(s => s.id === a.server.id));
  ok('B 的列表不含 A 的任何记录', registry.listServers(OWNER_B).every(s => s.ownerHash === OWNER_B));

  ok('B 按 id 读 A 的服务 → null（不泄露存在性）', registry.getServer(OWNER_B, a.server.id) === null);
  const bSlugRead = registry.getServerBySlug(OWNER_B, a.server.slug);
  ok('B 按 slug 读到的绝不是 A 的服务', !bSlugRead || bSlugRead.id !== a.server.id,
    'B.slug=' + b.server.slug + ' —— slug 是 owner 内唯一，A/B 同名时 slug 相同；返回的是 B 自己的服务，非 A 的记录');
  ok('B 按 slug 读到的记录 ownerHash 是 B', !bSlugRead || bSlugRead.ownerHash === OWNER_B);
  ok('B 更新 A 的服务 → null', registry.updateServer(OWNER_B, a.server.id, { name: 'hijack' }) === null);
  ok('B 删除 A 的服务 → false', registry.deleteServer(OWNER_B, a.server.id) === false);
  ok('A 的服务未被 B 删除', registry.getServer(OWNER_A, a.server.id) !== null);
  ok('A 的服务名未被 B 篡改', registry.getServer(OWNER_A, a.server.id).name === '验证服务');

  ok('B 轮换 A 的 API Key → null', registry.rotateApiKey(OWNER_B, a.server.id) === null);
  ok('B 迁移 A 的服务状态 → record 为 null', (registry.transitionServer(OWNER_B, a.server.id, 'BUILDING') || {}).record === null);

  ok('B 读 A 的版本 → null', registry.getVersion(OWNER_B, a.version.id) === null);
  ok('B 列出 A 的版本 → 0 条', registry.listVersions(OWNER_B, a.server.id).length === 0);
  ok('B 迁移 A 的版本状态 → record 为 null', (registry.transitionVersion(OWNER_B, a.version.id, 'READY') || {}).record === null);
  ok('B 把 A 的版本设为活动版本 → error', !!(registry.setActiveVersion(OWNER_B, a.server.id, a.version.id) || {}).error);

  ok('B 在 A 的服务下建版本 → error', !!(registry.createVersion(OWNER_B, a.server.id, { argv: ['npx'], imageRef: IMG }) || {}).error);
  ok('B 在 A 的服务下建实例 → error', !!(registry.createInstance(OWNER_B, a.server.id, a.version.id, {}) || {}).error);

  // 密钥隔离
  const s1 = secrets.create(OWNER_A, a.server.id, 'A_ONLY', 'value-a-123456', 'service');
  ok('B 读 A 的密钥 → null', secrets.get(OWNER_B, s1.record.id) === null);
  ok('B 列出的密钥为 0 条', secrets.list(OWNER_B).length === 0);
  ok('B 轮换 A 的密钥 → null', secrets.rotate(OWNER_B, s1.record.id, 'x') === null);
  ok('B 吊销 A 的密钥 → false', secrets.revoke(OWNER_B, s1.record.id) === false);
  ok('B 解析 A 的密钥 env → 空', Object.keys(secrets.resolveForServer(OWNER_B, a.server.id).env).length === 0);

  // 用量隔离
  usage.recordCall(OWNER_A, a.server.id, 't', false, 1);
  ok('B 的月调用数为 0', usage.ownerMonthUsage(OWNER_B).calls === 0);
  ok('A 的月调用数为 1', usage.ownerMonthUsage(OWNER_A).calls === 1);
  ok('B 查不到 A 的月桶', usage.ownerBuckets(OWNER_B).length === 0);
  ok('A 查得到自己的月桶', usage.ownerBuckets(OWNER_A).length === 1);
  ok('B 读 A 的服务用量 → 0', usage.serverMonthUsage(OWNER_B, a.server.id).calls === 0);

  // 配额隔离
  ok('B 的 calls 配额未被 A 消耗', quota.check(OWNER_B, 'calls', {}).used === 0);
  ok('A 的 calls 配额已被消耗', quota.check(OWNER_A, 'calls', {}).used === 1);
  ok('B 的实例配额独立计数', quota.check(OWNER_B, 'instances', {}).used === 0);
}

function B5() {
  section('B5 状态机');
  // 列出实际支持的迁移表。
  console.log('    SERVER_TRANSITIONS  = ' + JSON.stringify(registry.SERVER_TRANSITIONS));
  console.log('    INSTANCE_TRANSITIONS= ' + JSON.stringify(registry.INSTANCE_TRANSITIONS));
  console.log('    VERSION_TRANSITIONS = ' + JSON.stringify(registry.VERSION_TRANSITIONS));

  const illegal = [
    ['DRAFT', 'RUNNING'],   // 跳级
    ['DRAFT', 'STARTING'],
    ['DRAFT', 'READY'],
    ['DRAFT', 'IDLE'],
    ['RUNNING', 'BUILDING'], // 回退
    ['RUNNING', 'STARTING'],
    ['IDLE', 'BUILDING'],
    ['STOPPING', 'STARTING'],
    ['BUILDING', 'RUNNING'],
    ['FAILED', 'RUNNING'],
    ['FAILED', 'IDLE'],
    ['FAILED', 'STOPPING']
  ];
  const badOk = illegal.filter(([f, t]) => registry.assertTransition(registry.SERVER_TRANSITIONS, f, t).ok);
  ok('服务端非法迁移全部被拒绝（' + illegal.length + ' 组）', badOk.length === 0, JSON.stringify(badOk));

  const legal = [
    ['DRAFT', 'BUILDING'], ['BUILDING', 'READY'], ['READY', 'STARTING'],
    ['STARTING', 'RUNNING'], ['RUNNING', 'IDLE'], ['IDLE', 'STOPPING'],
    ['STOPPING', 'IDLE'], ['FAILED', 'DRAFT']
  ];
  const badLegal = legal.filter(([f, t]) => !registry.assertTransition(registry.SERVER_TRANSITIONS, f, t).ok);
  ok('服务端合法迁移全部被允许', badLegal.length === 0, JSON.stringify(badLegal));

  ok('同名迁移（幂等）被允许', registry.assertTransition(registry.SERVER_TRANSITIONS, 'DRAFT', 'DRAFT').ok);
  ok('未知源状态被拒绝', !registry.assertTransition(registry.SERVER_TRANSITIONS, 'NOPE', 'DRAFT').ok);
  ok('未知目标状态被拒绝', !registry.assertTransition(registry.SERVER_TRANSITIONS, 'DRAFT', 'NOPE').ok);

  // 实例状态机：STOPPED 是终态。
  ok('实例 STOPPED 为终态（无出边）',
    registry.INSTANCE_TRANSITIONS.STOPPED.length === 0);
  ok('实例 RUNNING → BUILDING 被拒绝',
    !registry.assertTransition(registry.INSTANCE_TRANSITIONS, 'RUNNING', 'BUILDING').ok);
  ok('实例 RUNNING → STARTING 被拒绝（需先 STOPPING）',
    !registry.assertTransition(registry.INSTANCE_TRANSITIONS, 'RUNNING', 'STARTING').ok);

  // 版本：READY 后不可回退到 BUILDING。
  ok('版本 READY → BUILDING 被拒绝（构建产物不可变）',
    !registry.assertTransition(registry.VERSION_TRANSITIONS, 'READY', 'BUILDING').ok);
  ok('版本 READY → PENDING 被拒绝',
    !registry.assertTransition(registry.VERSION_TRANSITIONS, 'READY', 'PENDING').ok);

  // 实际 API 层：非法迁移必须返回 error 而不是静默。
  const s = registry.createServer(OWNER_A, mkConfig({ name: '状态机测试' }), { accepted: true });
  const res = registry.transitionServer(OWNER_A, s.record.id, 'RUNNING');
  ok('API 层 DRAFT → RUNNING 返回 error', !!res.error, JSON.stringify(res));
  ok('API 层非法迁移后状态未变', registry.getServer(OWNER_A, s.record.id).status === 'DRAFT');

  // 已删除实体不得再迁移。
  const s2 = registry.createServer(OWNER_A, mkConfig({ name: '待删除' }), { accepted: true });
  registry.deleteServer(OWNER_A, s2.record.id);
  const res2 = registry.transitionServer(OWNER_A, s2.record.id, 'BUILDING');
  ok('已删除服务的迁移返回 record:null（不产生幽灵实体）',
    !res2.error && res2.record === null, JSON.stringify(res2));
  const after = registry.readServers ? null : null;
  ok('已删除服务确实不在集合中',
    !cliStore.readServers().some(x => x.id === s2.record.id));
}

function B6() {
  section('B6 配额判定（三口径 + 实例数，逐条边界）');
  // --- calls：正好 100 允许？按 §6.2「预检 used >= limit → 拒绝」，used==limit 应拒绝。
  const O = 'c'.repeat(64);
  for (let i = 0; i < 99; i++) usage.recordCall(O, 'srv_q', 't', false, 1);
  let c = quota.check(O, 'calls', {});
  ok('calls 用量 99 < 100 → 允许', c.ok === true && c.used === 99, JSON.stringify(c));
  usage.recordCall(O, 'srv_q', 't', false, 1);
  c = quota.check(O, 'calls', {});
  ok('calls 用量 100 == 上限 100 → 拒绝（used >= limit）', c.ok === false && c.used === 100 && c.limit === 100, JSON.stringify(c));
  usage.recordCall(O, 'srv_q', 't', false, 1);
  c = quota.check(O, 'calls', {});
  ok('calls 用量 101 → 拒绝且 used=101', c.ok === false && c.used === 101);

  // --- containerSeconds 边界
  const O2 = 'd'.repeat(64);
  usage.applyRuntimeUsage('inst-1', 'srv_q', O2, { containerSeconds: 599, egressBytes: 0 });
  c = quota.check(O2, 'containerSeconds', {});
  ok('容器秒 599 < 600 → 允许', c.ok === true && c.used === 599, JSON.stringify(c));
  usage.applyRuntimeUsage('inst-1', 'srv_q', O2, { containerSeconds: 600, egressBytes: 0 });
  c = quota.check(O2, 'containerSeconds', {});
  ok('容器秒 600 == 上限 600 → 拒绝', c.ok === false && c.limit === 600, JSON.stringify(c));
  usage.applyRuntimeUsage('inst-1', 'srv_q', O2, { containerSeconds: 601, egressBytes: 0 });
  c = quota.check(O2, 'containerSeconds', {});
  ok('容器秒 601 → 拒绝', c.ok === false && c.used === 601);

  // --- egressBytes 边界（100MB = 104857600）
  const O3 = 'e'.repeat(64);
  usage.applyRuntimeUsage('inst-2', 'srv_q', O3, { containerSeconds: 0, egressBytes: 104857599 });
  c = quota.check(O3, 'egressBytes', {});
  ok('出网 104857599B < 100MB → 允许', c.ok === true && c.used === 104857599, JSON.stringify(c));
  usage.applyRuntimeUsage('inst-2', 'srv_q', O3, { containerSeconds: 0, egressBytes: 104857600 });
  c = quota.check(O3, 'egressBytes', {});
  ok('出网 104857600B == 100MB → 拒绝', c.ok === false && c.limit === 104857600, JSON.stringify(c));
  usage.applyRuntimeUsage('inst-2', 'srv_q', O3, { containerSeconds: 0, egressBytes: 104857601 });
  c = quota.check(O3, 'egressBytes', {});
  ok('出网 104857601B → 拒绝', c.ok === false && c.used === 104857601);

  // --- instances 边界（Free = 1）
  const O4 = 'f'.repeat(64);
  const ready = mkReadyService(O4, mkConfig({ name: '实例配额' }));
  c = quota.check(O4, 'instances', {});
  ok('0 个实例 → 允许', c.ok === true && c.used === 0);
  registry.createInstance(O4, ready.server.id, ready.version.id, {});
  c = quota.check(O4, 'instances', {});
  ok('1 个实例 == 上限 1 → 拒绝（used >= limit）', c.ok === false && c.used === 1 && c.limit === 1, JSON.stringify(c));

  // --- QUOTA_EXCEEDED 结构与 spec 模式逐字段比对
  const specShape = ['error', 'message', 'used', 'limit', 'resetPolicy'];
  const cliShape = ['error', 'message', 'metric', 'used', 'limit', 'resetPolicy'];
  const det = quota.check(O, 'calls', {}).detail;
  const payload = JSON.parse(quota.toMcpErrorResult(det).content[0].text);
  ok('QUOTA_EXCEEDED 含 spec 模式全部字段',
    specShape.every(k => k in payload), JSON.stringify(Object.keys(payload)));
  ok('QUOTA_EXCEEDED 额外含 metric 字段', 'metric' in payload);
  ok('QUOTA_EXCEEDED 的 resetPolicy 与 spec 模式逐字一致',
    payload.resetPolicy === '每月 1 日重置', payload.resetPolicy);
  ok('QUOTA_EXCEEDED 的 error 字段为 QUOTA_EXCEEDED', payload.error === 'QUOTA_EXCEEDED');
  ok('toMcpErrorResult 外层为 MCP 错误包络',
    quota.toMcpErrorResult(det).isError === true && quota.toMcpErrorResult(det).content[0].type === 'text');
  ok('buildExceeded 额外含 plan 字段（spec 模式无此字段，文档未提及）',
    'plan' in det, JSON.stringify(Object.keys(det)));

  // --- PRICE_CARD 单一常量源
  ok('容器秒单价 = $0.00015（架构师建议值，非 PRD 的 $0.000045）',
    quota.PRICE_CARD.pricePerContainerSecondUsd === 0.00015);
  ok('流量单价 = $0.15/GB（建议值）', quota.PRICE_CARD.pricePerGigabyteUsd === 0.15);
  ok('调用单价 = $0.002/次', quota.PRICE_CARD.pricePerCallUsd === 0.002);
  ok('cliPriceCard 与顶层同源', quota.PRICE_CARD.cliPriceCard.pricePerContainerSecondUsd === quota.PRICE_CARD.pricePerContainerSecondUsd);

  // 全仓库扫描（**排除 test/ 与 scripts/ 的断言与既有 spec 域常量**）：
  // CLI 域价格数字只应出现在 lib/cli/quota.js 一处。
  const priceHits = [];
  const walkJs = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      if (e.name === 'node_modules' || e.name === '.git' || e.name === 'data') continue;
      const p = path.join(dir, e.name);
      if (e.isDirectory()) { walkJs(p); continue; }
      if (!e.name.endsWith('.js')) continue;
      if (p.includes(path.join(ROOT, 'test'))) continue;          // 测试断言不算定义点
      if (p.includes(path.join(ROOT, 'scripts'))) continue;      // spec 域影子计费（既有常量，非 CLI 域）
      const src = fs.readFileSync(p, 'utf8');
      src.split('\n').forEach((line, i) => {
        if (/0\.00015|\b0\.15\b|0\.002\b/.test(line) && !line.trim().startsWith('//')) {
          priceHits.push(path.relative(ROOT, p) + ':' + (i + 1) + ' ' + line.trim().slice(0, 80));
        }
      });
    }
  };
  walkJs(ROOT);
  const outside = priceHits.filter(h => !h.startsWith(path.join('lib', 'cli', 'quota.js')));
  console.log('    价格数字出现位置（lib + server）：\n      ' + priceHits.join('\n      '));
  ok('CLI 域价格数字只在 lib/cli/quota.js 一处定义', outside.length === 0, outside.join(' ;; '));
}

function B7() {
  section('B7 frame.js 分帧边界');
  const MAX = frame.MAX_MESSAGE_BYTES;
  ok('MAX_MESSAGE_BYTES = 4MB', MAX === 4 * 1024 * 1024);

  // 精确边界：正好 4MB 的帧 / 4MB+1 字节
  const mkLine = (nbytes) => {
    const head = '{"jsonrpc":"2.0","id":1,"method":"ping","p":"';
    const tail = '"}';
    return head + 'a'.repeat(nbytes - head.length - tail.length) + tail;
  };
  const atMax = mkLine(MAX);
  ok('构造的帧恰好 4MB', Buffer.byteLength(atMax) === MAX);
  let d = frame.createFrameDecoder();
  let r = d.push(Buffer.from(atMax + '\n', 'utf8'));
  ok('正好 4MB 的帧被接受（1 帧，无错误）', r.frames.length === 1 && r.errors.length === 0,
    'frames=' + r.frames.length + ' errors=' + JSON.stringify(r.errors));

  const overMax = mkLine(MAX + 1);
  ok('构造的帧恰好 4MB+1 字节', Buffer.byteLength(overMax) === MAX + 1);
  d = frame.createFrameDecoder();
  r = d.push(Buffer.from(overMax + '\n', 'utf8'));
  ok('4MB+1 字节的帧被拒绝（FRAME_TOO_LARGE）',
    r.frames.length === 0 && r.errors.some(e => e.code === 'FRAME_TOO_LARGE'),
    JSON.stringify(r.errors));

  // 半帧
  d = frame.createFrameDecoder();
  r = d.push(Buffer.from('{"jsonrpc":"2.0","id":1,"meth', 'utf8'));
  ok('半帧不产生帧也不报错（等待后续）', r.frames.length === 0 && r.errors.length === 0);
  r = d.push(Buffer.from('od":"ping"}\n', 'utf8'));
  ok('半帧补齐后产出 1 帧', r.frames.length === 1, JSON.stringify(r.errors));

  // 一包两帧（粘包）
  d = frame.createFrameDecoder();
  r = d.push(Buffer.from('{"jsonrpc":"2.0","id":1,"method":"a"}\n{"jsonrpc":"2.0","id":2,"method":"b"}\n', 'utf8'));
  ok('一包两帧产出 2 帧', r.frames.length === 2);

  // 多字节 UTF-8 被切断
  d = frame.createFrameDecoder();
  const utf = Buffer.from('{"jsonrpc":"2.0","id":1,"method":"ping","x":"你好世界"}\n', 'utf8');
  const cut = Math.floor(utf.length / 2);
  r = d.push(utf.slice(0, cut));
  r = d.push(utf.slice(cut));
  ok('多字节 UTF-8 被切断后仍还原 1 帧', r.frames.length === 1);
  ok('多字节字符未被损坏', r.frames.length === 1 && JSON.parse(r.frames[0]).x === '你好世界');

  // CRLF
  d = frame.createFrameDecoder();
  r = d.push(Buffer.from('{"jsonrpc":"2.0","id":1,"method":"ping"}\r\n', 'utf8'));
  ok('CRLF 行尾被宽容剥离（1 帧）', r.frames.length === 1 && r.errors.length === 0);

  // 空行
  d = frame.createFrameDecoder();
  r = d.push(Buffer.from('\n\n\n', 'utf8'));
  ok('空行被忽略（0 帧 0 错）', r.frames.length === 0 && r.errors.length === 0);

  // BOM
  d = frame.createFrameDecoder();
  r = d.push(Buffer.concat([Buffer.from([0xEF, 0xBB, 0xBF]), Buffer.from('{"jsonrpc":"2.0","id":1,"method":"ping"}\n', 'utf8')]));
  console.log('    BOM 前缀处理：frames=' + r.frames.length + ' errors=' + JSON.stringify(r.errors.map(e => e.code)));
  ok('BOM 前缀不被误判为合法帧（应报 INVALID_JSON）',
    r.frames.length === 0 && r.errors.some(e => e.code === 'INVALID_JSON'), JSON.stringify(r.errors.map(e => e.code)));

  // 非法 UTF-8
  d = frame.createFrameDecoder();
  r = d.push(Buffer.concat([Buffer.from([0xFF, 0xFE, 0xFD]), Buffer.from('\n', 'utf8')]));
  ok('非法 UTF-8 字节不产生帧且不崩溃', r.frames.length === 0 && r.errors.length > 0,
    JSON.stringify(r.errors.map(e => e.code)));

  // 非 JSON 行 / 非 JSON-RPC
  d = frame.createFrameDecoder();
  r = d.push(Buffer.from('hello\n', 'utf8'));
  ok('非 JSON 行 → INVALID_JSON', r.errors.some(e => e.code === 'INVALID_JSON'));
  d = frame.createFrameDecoder();
  r = d.push(Buffer.from('{"a":1}\n', 'utf8'));
  ok('JSON 但非 JSON-RPC → PROTOCOL_VIOLATION', r.errors.some(e => e.code === 'PROTOCOL_VIOLATION'));
  d = frame.createFrameDecoder();
  r = d.push(Buffer.from('{"jsonrpc":"2.0","id":1,"method":"a","result":{}}\n', 'utf8'));
  ok('request 同时带 result → PROTOCOL_VIOLATION', r.errors.some(e => e.code === 'PROTOCOL_VIOLATION'));

  // 坏帧不影响后续好帧
  d = frame.createFrameDecoder();
  r = d.push(Buffer.from('garbage\n{"jsonrpc":"2.0","id":9,"method":"ok"}\n', 'utf8'));
  ok('坏帧被丢弃且不影响后续好帧', r.frames.length === 1, JSON.stringify(r.errors.map(e => e.code)));

  // flush 未完成帧
  d = frame.createFrameDecoder();
  d.push(Buffer.from('{"jsonrpc":"2.0","id":1,', 'utf8'));
  r = d.flush();
  ok('flush 时残留半帧记 FRAME_INCOMPLETE', r.errors.some(e => e.code === 'FRAME_INCOMPLETE'),
    JSON.stringify(r.errors.map(e => e.code)));
  ok('flush 后 pendingBytes 归零', d.pendingBytes === 0);

  // encodeFrame 原子性
  const enc = frame.encodeFrame({ jsonrpc: '2.0', id: 1, method: 'ping' });
  ok('encodeFrame 输出以 \\n 结尾且可被解码器读回',
    enc[enc.length - 1] === 0x0a && frame.createFrameDecoder().push(enc).frames.length === 1);

  // 超限时是否「断开该会话」（架构 §4.2 要求）—— 只记错误、不复位缓冲
  d = frame.createFrameDecoder({ maxBytes: 16 });
  r = d.push(Buffer.from('x'.repeat(32) + '\n', 'utf8'));
  ok('超限帧被丢弃并记 FRAME_TOO_LARGE', r.errors.some(e => e.code === 'FRAME_TOO_LARGE'));
}

async function B8() {
  section('B8 policy.js 出网白名单');
  // 前缀匹配不可被绕过
  const pol = policy.createEgressPolicy({ allowlist: ['*.example.com'] });
  ok('*.example.com 允许 a.example.com', pol.isHostAllowed('a.example.com') === true);
  ok('*.example.com 允许 a.b.example.com', pol.isHostAllowed('a.b.example.com') === true);
  ok('*.example.com 拒绝裸域 example.com', pol.isHostAllowed('example.com') === false);
  ok('*.example.com 拒绝 evil-example.com', pol.isHostAllowed('evil-example.com') === false);
  ok('*.example.com 拒绝 example.com.evil.com', pol.isHostAllowed('example.com.evil.com') === false);
  ok('*.example.com 拒绝 x.evil-example.com', pol.isHostAllowed('x.evil-example.com') === false);
  ok('*.example.com 拒绝 foo.example.com.evil.com', pol.isHostAllowed('foo.example.com.evil.com') === false);
  ok('大写域名归一后仍命中', pol.isHostAllowed('A.EXAMPLE.COM') === true);

  // 默认 deny-all
  const empty = policy.createEgressPolicy({ allowlist: [] });
  ok('白名单为空 → defaultDeny 且拒绝一切', empty.defaultDeny === true && empty.isHostAllowed('a.example.com') === false);
  ok('白名单为空 → assertAllowed 给出明确理由',
    empty.assertAllowed('a.example.com', 443).ok === false && /默认拒绝/.test(empty.assertAllowed('a.example.com', 443).reason));

  // 正则白名单必须被拒绝
  const regexEntries = ['^.*\\.example\\.com$', '.*', 'a.*.com', 'ex(ample).com', 'a+b.com'];
  const rej = regexEntries.filter(e => policy.parseAllowEntry(e).ok);
  ok('正则/通配白名单全部被拒绝（' + regexEntries.length + ' 条）', rej.length === 0, rej.join(','));
  ok('解析失败原因明确（不支持正则或通配字符）',
    /正则|通配/.test(policy.parseAllowEntry('^a.*$').reason), policy.parseAllowEntry('^a.*$').reason);

  // 端口
  ok('端口 8443 被拒绝', !policy.parseAllowEntry('*.example.com:8443').ok);
  ok('端口 80 被接受', policy.parseAllowEntry('*.example.com:80').ok);
  ok('端口 443 被接受', policy.parseAllowEntry('*.example.com:443').ok);
  ok('非白名单端口被 assertAllowed 拒绝', policy.createEgressPolicy({ allowlist: ['api.example.com'] }).assertAllowed('api.example.com', 22).ok === false);

  // 私网判定
  const privates = ['127.0.0.1', '127.1.2.3', '10.0.0.1', '172.16.0.1', '172.31.255.255',
    '192.168.1.1', '169.254.169.254', '0.0.0.0', '100.64.0.1', '224.0.0.1', '255.255.255.255',
    '::1', '::', 'fe80::1', 'fc00::1', 'fd00::1', '::ffff:127.0.0.1', '::ffff:10.0.0.1',
    '::ffff:169.254.169.254'];
  const missed = privates.filter(p => policy.isPrivateAddress(p) !== true);
  ok('私网判定覆盖 ' + privates.length + ' 个典型地址', missed.length === 0, missed.join(','));

  const publics = ['8.8.8.8', '1.1.1.1', '203.0.113.10', '2001:db8::1'];
  const overBlock = publics.filter(p => policy.isPrivateAddress(p) !== false);
  ok('公网地址不被误判为私网', overBlock.length === 0, overBlock.join(','));

  // 归一化：IPv6 全展开形式
  const expanded = ['0:0:0:0:0:0:0:1', '0:0:0:0:0:0:0:0', '0:0:0:0:0:ffff:127.0.0.1'];
  const missed2 = expanded.filter(p => policy.isPrivateAddress(p) !== true);
  ok('IPv6 全展开形式（::1 / :: / ::ffff:127.0.0.1 展开）被识别为私网',
    missed2.length === 0, missed2.join(',') + '（policy.js 只比对压缩写法 "::1"/"::"）');

  // 十进制 IP
  ok('十进制 IP 2130706433 被视为私网（无法识别 → 保守拦截）',
    policy.isPrivateAddress('2130706433') === true);
  ok('八进制/短格式 0177.0.0.1 被视为私网',
    policy.isPrivateAddress('0177.0.0.1') === true);

  // DNS rebinding：先公网后私网
  let call = 0;
  const rebind = policy.createEgressPolicy({ allowlist: ['rebind.example.com'] });
  const r1 = await rebind.resolveAndCheck('rebind.example.com', 443, async () => {
    call++;
    return call === 1 ? [{ address: '93.184.216.34', family: 4 }] : [{ address: '127.0.0.1', family: 4 }];
  });
  ok('DNS 第一次解析为公网 → 放行', r1.ok === true, JSON.stringify(r1));
  const r2 = await rebind.resolveAndCheck('rebind.example.com', 443, async () => {
    call++;
    return [{ address: '127.0.0.1', family: 4 }];
  });
  ok('DNS rebinding（第二次解析为 127.0.0.1）→ 拒绝', r2.ok === false && /内网/.test(r2.reason || ''), JSON.stringify(r2));

  // 多 A 记录中任一为私网即拒绝
  const mixed = await rebind.resolveAndCheck('rebind.example.com', 443, async () => [
    { address: '93.184.216.34', family: 4 }, { address: '10.0.0.5', family: 4 }
  ]);
  ok('多 A 记录含任一私网 → 拒绝', mixed.ok === false, JSON.stringify(mixed));

  // 白名单域名解析失败
  const fail = await rebind.resolveAndCheck('rebind.example.com', 443, async () => { throw new Error('nx'); });
  ok('DNS 解析失败 → 拒绝', fail.ok === false && /解析失败/.test(fail.reason || ''), JSON.stringify(fail));

  // URL 预检
  const p2 = policy.createEgressPolicy({ allowlist: ['api.example.com'] });
  ok('URL 预检：白名单内 https 通过', policy.assertUrlAllowed('https://api.example.com/x', p2).ok === true);
  ok('URL 预检：非白名单拒绝', policy.assertUrlAllowed('https://evil.com/x', p2).ok === false);
  ok('URL 预检：file: 协议拒绝', policy.assertUrlAllowed('file:///etc/passwd', p2).ok === false);
  ok('URL 预检：带凭证的 URL 拒绝', policy.assertUrlAllowed('https://u:p@api.example.com/', p2).ok === false);
  ok('URL 预检：非 80/443 端口拒绝', policy.assertUrlAllowed('https://api.example.com:8443/', p2).ok === false);
  ok('白名单不接受 IP 字面量', !policy.parseAllowEntry('1.2.3.4').ok);
  ok('白名单不接受 localhost', !policy.parseAllowEntry('localhost').ok);
  ok('白名单不接受 .internal 后缀', !policy.parseAllowEntry('x.internal').ok);
}

// ---------------------------------------------------------------------------
function B9() {
  section('B9 runtime-client HMAC / 幂等 / 超时 / 错误码');
  const ts = '2026-12-01T03:40:00.000Z';
  const nonce = '0123456789abcdef0123456789abcdef';
  const body = '{"a":1}';
  const sig = rt.sign('POST', '/rt/instances', ts, nonce, body, SECRET);
  ok('签名为 64 位小写 hex', /^[0-9a-f]{64}$/.test(sig));
  ok('相同输入签名稳定', rt.sign('POST', '/rt/instances', ts, nonce, body, SECRET) === sig);

  // 篡改一个字节
  const tamperedBody = '{"a":2}';
  ok('篡改 body → 签名不同', rt.sign('POST', '/rt/instances', ts, nonce, tamperedBody, SECRET) !== sig);
  const tamperedPath = '/rt/instances/2';
  ok('篡改 path → 签名不同', rt.sign('POST', tamperedPath, ts, nonce, body, SECRET) !== sig);
  ok('篡改 method → 签名不同', rt.sign('PUT', '/rt/instances', ts, nonce, body, SECRET) !== sig);
  ok('篡改 timestamp → 签名不同', rt.sign('POST', '/rt/instances', ts + '1', nonce, body, SECRET) !== sig);
  ok('篡改 nonce → 签名不同', rt.sign('POST', '/rt/instances', ts, nonce + '0', body, SECRET) !== sig);
  ok('换密钥 → 签名不同', rt.sign('POST', '/rt/instances', ts, nonce, body, 'other') !== sig);
  ok('空 body 的 sha256 = e3b0c442...（契约 §1.1）',
    rt.bodyDigest('') === 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');

  // 头部构造
  const c = new rt.RuntimeClient({ baseUrl: 'https://rt.internal:9443', sharedSecret: SECRET });
  const h = c.buildHeaders('POST', '/rt/instances', body, {}, 'idem-1');
  ok('buildHeaders 带 X-A2M-Timestamp / Nonce / Signature',
    !!h['X-A2M-Timestamp'] && !!h['X-A2M-Nonce'] && !!h['X-A2M-Signature']);
  ok('buildHeaders 带 Idempotency-Key', h['Idempotency-Key'] === 'idem-1');
  ok('nonce 为 32 位 hex（16 字节）', /^[0-9a-f]{32}$/.test(h['X-A2M-Nonce']));
  ok('签名头可用 canonical 复算验证',
    h['X-A2M-Signature'] === rt.sign('POST', '/rt/instances', h['X-A2M-Timestamp'], h['X-A2M-Nonce'], body, SECRET));
  ok('两次 buildHeaders 的 nonce 不同（防重放）',
    c.buildHeaders('POST', '/x', body)['X-A2M-Nonce'] !== h['X-A2M-Nonce']);

  // 无共享密钥 → 不签名（canSign false）
  const c2 = new rt.RuntimeClient({ baseUrl: 'https://rt.internal:9443' });
  ok('无共享密钥 → canSign=false 且不带签名头', c2.canSign() === false && !('X-A2M-Signature' in c2.buildHeaders('GET', '/x')));

  // 时钟窗口常量
  ok('MAX_CLOCK_SKEW_SEC = 300（契约 §1.1 ±300s）', rt.MAX_CLOCK_SKEW_SEC === 300);

  // 错误码全表覆盖（契约 §2 共 14 个）
  const contractCodes = ['INVALID_REQUEST', 'UNAUTHORIZED', 'FORBIDDEN', 'NOT_FOUND', 'INSTANCE_EXISTS',
    'CONCURRENCY_LIMITED', 'QUOTA_EXCEEDED', 'RATE_LIMITED', 'TIMEOUT', 'INVOKE_TIMEOUT',
    'INVOKE_FAILED', 'SANDBOX_VIOLATION', 'BUILD_FAILED', 'UPSTREAM_UNAVAILABLE'];
  const missing = contractCodes.filter(c => !rt.ERROR_CODES[c]);
  ok('ERROR_CODES 覆盖契约 §2 全部 ' + contractCodes.length + ' 个错误码', missing.length === 0, missing.join(','));
  const unknown = rt.normalizeErrorCode('SOMETHING_NEW');
  ok('未知错误码归一为 UPSTREAM_UNAVAILABLE', unknown === 'UPSTREAM_UNAVAILABLE');
  ok('归一后的错误对象含 code/message/httpStatus/retryable',
    ['code', 'message', 'httpStatus', 'retryable'].every(k => k in rt.normalizeError('NOT_FOUND', 'x')));
  ok('CONCURRENCY_LIMITED 可重试（契约 §2 标注「是」）',
    rt.normalizeError('CONCURRENCY_LIMITED', 'x').retryable === true,
    '契约 §2 标注 CONCURRENCY_LIMITED 可重试，但实现的 retryable 仅含 UPSTREAM_UNAVAILABLE/RATE_LIMITED/TIMEOUT');
}

async function B9b() {
  section('B9b runtime-client 真实网络行为（HTTP mock）');
  // 用真实 HTTP server 验证：幂等键透传、错误包络归一、超时、响应体上限。
  const seen = [];
  const srv = http.createServer((req, res) => {
    seen.push({ url: req.url, method: req.method, idem: req.headers['idempotency-key'], sig: req.headers['x-a2m-signature'] });
    if (req.url === '/rt/instances' && req.method === 'POST') {
      res.writeHead(201, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, instanceId: 'rt-1', state: 'PROVISIONING' }));
      return;
    }
    if (req.url === '/rt/err') {
      res.writeHead(429, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: { code: 'RATE_LIMITED', message: 'slow down' } }));
      return;
    }
    if (req.url === '/rt/403') {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: { code: 'FORBIDDEN', message: 'sig mismatch' } }));
      return;
    }
    if (req.url === '/rt/silent') { res.writeHead(200); return; }         // 永不响应
    if (req.url === '/rt/trickle') {                                    // 持续吐数据 → 永不 idle
      res.writeHead(200, { 'Content-Type': 'application/json' });
      const t = setInterval(() => { try { res.write(' '); } catch (e) {} }, 50);
      res.on('close', () => clearInterval(t));
      return;
    }
    if (req.url === '/rt/big') {                                        // 8MB 响应
      res.writeHead(200, { 'Content-Type': 'application/json' });
      const buf = Buffer.alloc(1024 * 1024, 'x');
      let n = 0;
      const t = setInterval(() => { if (n++ > 7) { clearInterval(t); res.end(); return; } res.write(buf); }, 10);
      res.on('close', () => clearInterval(t));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: { code: 'NOT_FOUND', message: 'no' } }));
  });

  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  const client = new rt.RuntimeClient({ baseUrl: 'http://127.0.0.1:' + port, sharedSecret: SECRET, timeoutMs: 1500, retries: 0 });

  const p = await client.provision({ instanceId: 'i1' }, 'prov-srv-v-1');
  ok('provision 成功返回 ok:true', p.ok === true && p.body.instanceId === 'rt-1', JSON.stringify(p.error || p.body));
  ok('provision 透传 Idempotency-Key', seen.some(s => s.idem === 'prov-srv-v-1'));
  ok('provision 携带 X-A2M-Signature 头', seen.some(s => !!s.sig));

  // --- 幂等键【行为断言】（契约 §3.0.1 权威定义）---
  // 断言捕获真实发出的 Idempotency-Key 头，而不是读源码字符串 ——
  // 注释改成契约格式但代码没改时，静态扫描会误判为「已对齐」。
  {
    const SRV = 'srv_' + 'a'.repeat(18);
    const INST = 'i_' + 'b'.repeat(18);
    const VER = 'v_' + 'c'.repeat(18);

    // ① provision 键必须带 -<n> 后缀（契约 §3.0.1 硬规则 2）
    await client.provision({ instanceId: INST }, `prov-${SRV}-${VER}-0`);
    const provKey = seen[seen.length - 1].idem;
    ok('prov 键格式合规（prov-<serverId>-<versionId>-<n>）',
      /^prov-[A-Za-z0-9_]+-v_[0-9a-f]{18}-\d+$/.test(provKey), '实际=' + provKey);
    ok('prov 键含 -0 后缀（不可省，否则同版本无法建第二个实例）',
      /-\d+$/.test(provKey), '实际=' + provKey);

    // ② release 键必须含【控制面】serverId 与 instanceId，不得用 runtimeInstanceId
    await client.release(INST, null, SRV);
    const relKey = seen[seen.length - 1].idem;
    ok('rel 键格式合规（rel-<serverId>-<instanceId>）',
      /^rel-[A-Za-z0-9_]+-i_[0-9a-f]{18}$/.test(relKey), '实际=' + relKey);
    ok('rel 键不得含 runtimeInstanceId（rt- 前缀）',
      !relKey.includes('rt-'), '实际=' + relKey);

    // ③ release 缺 serverId 时必须抛错，不能静默降级成 rel-<runtimeInstanceId>
    let threw = false;
    try { await client.release('rt-' + 'd'.repeat(18)); } catch (e) { threw = true; }
    ok('release 缺 serverId 时抛错（不得静默降级）', threw,
      '实际键=' + seen[seen.length - 1].idem + ' ← 静默降级会绕过格式校验混进运行面');

    // ④ restart 键必须含控制面 instanceId，不得用 runtimeInstanceId
    await client.restart(INST, 'manual');
    const rstKey = seen[seen.length - 1].idem;
    ok('rst 键格式合规（rst-<instanceId>-<reason>）',
      /^rst-i_[0-9a-f]{18}-[a-z_]+$/.test(rstKey), '实际=' + rstKey);
    ok('rst 键不得含 runtimeInstanceId（rt- 前缀）',
      !rstKey.includes('rt-'), '实际=' + rstKey);
  }

  const e1 = await client.request('GET', '/rt/err');
  ok('ok:false 包络归一为 RATE_LIMITED', e1.ok === false && e1.error.code === 'RATE_LIMITED', JSON.stringify(e1.error));
  ok('归一后 httpStatus = 429', e1.error.httpStatus === 429);

  const e2 = await client.request('GET', '/rt/403');
  ok('FORBIDDEN 被保真归一（未被降级为 UPSTREAM_UNAVAILABLE）',
    e2.ok === false && e2.error.code === 'FORBIDDEN', JSON.stringify(e2.error));

  const e3 = await client.request('GET', '/rt/missing');
  ok('NOT_FOUND 被保真归一', e3.ok === false && e3.error.code === 'NOT_FOUND', JSON.stringify(e3.error));

  // 超时（完全静默）
  const t0 = Date.now();
  const e4 = await client.request('GET', '/rt/silent');
  const dt = Date.now() - t0;
  ok('静默服务端触发 TIMEOUT 错误码', e4.ok === false && e4.error.code === 'TIMEOUT', JSON.stringify(e4.error));
  ok('TIMEOUT 在 timeoutMs 内触发（~1.5s，实际 ' + dt + 'ms）', dt < 4000, dt);

  // 关键缺陷取证：持续吐数据的响应永不 idle → setTimeout 是「空闲超时」而非「整体超时」
  const raced = await Promise.race([
    client.request('GET', '/rt/trickle'),
    new Promise(r => setTimeout(() => r('__NEVER__'), 4000))
  ]);
  ok('整体超时对「持续吐数据」的服务端生效（请求不会永久挂起）',
    raced !== '__NEVER__', '请求在 4s 内仍未 resolve —— setTimeout 是 socket 空闲超时，不是整体截止时间');

  // 响应体上限
  const raced2 = await Promise.race([
    client.request('GET', '/rt/big'),
    new Promise(r => setTimeout(() => r('__NEVER__'), 5000))
  ]);
  ok('超过 4MB 的响应被截断并报错（而不是无限累积）',
    raced2 !== '__NEVER__', '5s 内未 resolve —— 4MB 上限分支调用 req.destroy() 但没有 resolve 该 Promise');

  await new Promise(r => { srv.close(r); if (srv.closeAllConnections) srv.closeAllConnections(); });
}

function D12() {
  section('D12 契约文档 vs runtime-client 实现');
  const docPath = path.join(ROOT, 'docs', 'CLI2MCP_RUNTIME_API.md');
  const doc = fs.readFileSync(docPath, 'utf8');
  const src = fs.readFileSync(path.join(ROOT, 'lib', 'cli', 'runtime-client.js'), 'utf8');

  const endpoints = [
    ['POST', '/rt/instances', 'provision'],
    ['DELETE', '/rt/instances/:id', 'release'],
    ['POST', '/rt/instances/:id/restart', 'restart'],
    ['GET', '/rt/instances/:id/status', 'status'],
    ['GET', '/rt/instances/:id/logs', 'logs'],
    ['POST', '/rt/instances/:id/invoke', 'invoke'],
    ['GET', '/rt/health', 'health'],
    ['POST', '/rt/builds', 'createBuild']
  ];
  const missing = endpoints.filter(([m, p]) => !src.includes(p.replace(':id', '')) && !src.includes(p));
  ok('runtime-client 覆盖契约 §3 全部 8 个端点', missing.length === 0, missing.map(x => x[1]).join(','));

  // 幂等键格式：契约 §3.0.1（权威定义）+ 架构 §8。
  // ⚠️ **行为断言，不扫源码字符串** —— 注释改成契约格式但代码没改，会让静态扫描误判为「已对齐」。
  ok('契约 §3.0.1 幂等键：provision = prov-<serverId>-<versionId>-<n>',
    doc.includes('prov-<serverId>-<versionId>-<n>'));
  ok('契约 §3.0.1 幂等键：release = rel-<serverId>-<instanceId>',
    doc.includes('rel-<serverId>-<instanceId>'));
  ok('契约 §3.0.1 幂等键：restart = rst-<instanceId>-<reason>',
    doc.includes('rst-<instanceId>-<reason>'));
  ok('契约 §3.0.1 明示「instanceId 是控制面的 i_ + 18 hex，不是 runtimeInstanceId」',
    /不是\s*`?runtimeInstanceId`?/.test(doc) || doc.includes('不是 `runtimeInstanceId`') ||
    // 契约文档若采用「实现口径说明」的写法，也必须点名 runtimeInstanceId 不可用
    (doc.includes('rel-<serverId>-<instanceId>') && doc.includes('runtimeInstanceId')));

  // 签名 canonical：契约 §1.1
  ok('契约 §1.1 canonical = METHOD\\nPATH\\nTIMESTAMP\\nNONCE\\nsha256(body)',
    doc.includes('METHOD + "\\n" + PATH + "\\n" + TIMESTAMP + "\\n" + NONCE + "\\n" + sha256hex(body)'));
  const signSrc = src.slice(src.indexOf('function sign('), src.indexOf('function sign(') + 700);
  ok('实现与契约 canonical 逐段一致（method/path/timestamp/nonce/bodyDigest）',
    signSrc.includes('h.update(String(method).toUpperCase())') &&
    signSrc.includes('h.update(String(reqPath))') &&
    signSrc.includes('h.update(String(timestamp))') &&
    signSrc.includes('h.update(String(nonce))') &&
    signSrc.includes('h.update(bodyDigest(body))'));

  // 契约 §1.1 的 PATH 口径：原先写「只含 path，不含 query」又写「query 计入 reqPath」，自相矛盾；
  // 现已统一为「PATH 取完整的 request-target（path + query）」，与实现一致。
  ok('契约 §1.1 的 PATH 口径已统一为「完整 request-target」（与实现一致，不再自相矛盾）',
    doc.includes('request-target') && !doc.includes('不含 query') &&
    /PATH`?\s*(取|用)/.test(doc.replace(/`/g, '')) ,
    '契约未同时含 request-target 口径说明，或仍残留「不含 query」的旧表述');
  ok('契约 §1.1 明确要求运行面按完整 request-target 计算签名',
    doc.includes('运行面') && doc.includes('request-target'));

  // 错误码表一致
  const docCodes = (doc.match(/`(INVALID_REQUEST|UNAUTHORIZED|FORBIDDEN|NOT_FOUND|INSTANCE_EXISTS|CONCURRENCY_LIMITED|QUOTA_EXCEEDED|RATE_LIMITED|TIMEOUT|INVOKE_TIMEOUT|INVOKE_FAILED|SANDBOX_VIOLATION|BUILD_FAILED|UPSTREAM_UNAVAILABLE)`/g) || [])
    .map(s => s.replace(/`/g, ''));
  const uniq = Array.from(new Set(docCodes));
  ok('契约错误码表 14 项全部出现在 runtime-client.ERROR_CODES',
    uniq.every(c => rt.ERROR_CODES[c] !== undefined), uniq.filter(c => rt.ERROR_CODES[c] === undefined).join(','));

  // 响应体上限：契约 §1 表格写 4MB，实现硬编码 4MB
  ok('契约请求体/响应体上限 = 4MB', doc.includes('| 请求体上限 | 4MB |') && doc.includes('| 响应体上限 | 4MB |'));
}

function D13() {
  section('D13 store.js 集合结构 vs 架构 §2.3');
  const expected = {
    servers: 'servers.json|array', versions: 'versions.json|array', instances: 'instances.json|array',
    secrets: 'secrets.json|array', sessions: 'sessions.json|array', usage: 'usage.json|object', builds: 'builds.json|array'
  };
  for (const [key, spec] of Object.entries(expected)) {
    const [f, kind] = spec.split('|');
    const def = cliStore.COLLECTIONS[key];
    ok('COLLECTIONS.' + key + ' 声明 ' + f + ' 为 ' + kind, !!def && def.file === f && def.kind === kind,
      JSON.stringify(def));
  }
  ok('集合总数 = 7（架构 §2.3.1 列 7 个文件）', Object.keys(cliStore.COLLECTIONS).length === 7,
    Object.keys(cliStore.COLLECTIONS).join(','));
  ok('CLI 目录位于 data/cli/ 子目录', cliStore.CLI_DIR.endsWith(path.join('data', 'cli')));

  // 落盘结构与 §2.3.2 的字段集一致
  const ready = mkReadyService('1'.repeat(64), mkConfig({ name: '结构核对' }));
  const srv0 = cliStore.readServers()[0];
  const srvFields = ['id', 'name', 'slug', 'ownerHash', 'apiKeyHash', 'createdAt', 'updatedAt',
    'status', 'consent', 'config', 'activeVersionId', 'inviteRequired', 'published', 'marketListingId'];
  const missSrv = srvFields.filter(f => !(f in srv0));
  ok('servers.json 记录字段与 §2.3.2 一致', missSrv.length === 0, missSrv.join(','));
  ok('servers.json 记录不含任何明文密钥字段（ct/iv/tag/plain）',
    !('ct' in srv0) && !('iv' in srv0) && !('plain' in srv0));

  const ver0 = cliStore.readVersions()[0];
  const verFields = ['id', 'serverId', 'ownerHash', 'createdAt', 'state', 'form', 'runtime',
    'imageRef', 'buildId', 'argv', 'argvSig', 'secretBindings', 'egressAllowlist', 'digest',
    'buildLogRef', 'toolCount'];
  const missVer = verFields.filter(f => !(f in ver0));
  ok('versions.json 记录字段与 §2.3.2 一致', missVer.length === 0, missVer.join(','));

  const inst0 = cliStore.readInstances()[0];
  const instFields = ['id', 'serverId', 'versionId', 'ownerHash', 'runtimeInstanceId', 'state',
    'createdAt', 'startedAt', 'lastActiveAt', 'stoppedAt', 'exitCode', 'failClass', 'stderrTail', 'usage'];
  const missInst = instFields.filter(f => !(f in inst0));
  ok('instances.json 记录字段与 §2.3.2 一致', missInst.length === 0, missInst.join(','));

  const sec0 = cliStore.readSecrets()[0];
  const secFields = ['id', 'serverId', 'ownerHash', 'name', 'scope', 'kind', 'cipher', 'iv', 'tag',
    'ct', 'keyVersion', 'hint', 'createdAt', 'rotatedAt', 'lastUsedAt', 'revoked'];
  const missSec = secFields.filter(f => !(f in sec0));
  ok('secrets.json 记录字段与 §2.3.2 一致', missSec.length === 0, missSec.join(','));
  ok('secrets.json 记录比 §2.3.2 多出 salt 字段（实现新增，契约文档未记载）',
    'salt' in sec0);

  // usage.json 结构
  usage.recordCall('2'.repeat(64), 'srv_u', 'tool', false, 5);
  const u = cliStore.readUsage();
  const key = '2'.repeat(64) + ':' + usage.currentMonth();
  ok('usage.json 以 ownerHash:YYYY-MM 为键', !!u[key], Object.keys(u).join(','));
  const bucket = u[key];
  const uFields = ['ownerHash', 'month', 'calls', 'containerSeconds', 'egressBytes', 'byServer', 'byDay', 'updatedAt'];
  const missU = uFields.filter(f => !(f in bucket));
  ok('usage.json 月桶字段与 §2.3.2 一致', missU.length === 0, missU.join(','));
  ok('usage.json 月桶按 byServer / byDay 细分', !!bucket.byServer && !!bucket.byDay);
}

function C11() {
  section('C11 admin.html 请求体序列化修复');
  const html = fs.readFileSync(path.join(ROOT, 'public', 'admin.html'), 'utf8');
  ok('admin.html 的 req() 对 body 做 JSON.stringify',
    /fetchOpts\.body\s*=\s*JSON\.stringify\(fetchOpts\.body\)/.test(html));
  ok('admin.html 未对已序列化的 body 二次序列化',
    !/JSON\.stringify\(JSON\.stringify/.test(html));
  ok('admin.html 用 !== undefined 守卫（GET 请求不会被写入 body）',
    /fetchOpts\.body\s*!==\s*undefined/.test(html));
  const bodyCallers = (html.match(/body:\s*\{/g) || []).length;
  ok('admin.html 全部 req() body 调用点均为对象字面量（' + bodyCallers + ' 处）', bodyCallers > 0);
  ok('admin.html 无 body: <string> 形式的调用点（否则会被二次序列化）',
    !/body:\s*[`'"]/.test(html));

  // admin.html 调用的端点必须在 server.js 注册（避免 404 静默失败）。
  const serverSrc = fs.readFileSync(path.join(ROOT, 'server.js'), 'utf8');
  const used = Array.from(new Set((html.match(/\/api\/admin\/[a-zA-Z0-9/:_-]*/g) || [])))
    .map(s => s.replace(/\/$/, ''));
  const missing = used.filter(u => {
    if (/\/services$/.test(u)) return !/\/api\/admin\/services\//.test(html);
    return !serverSrc.includes("'" + u + "'");
  });
  ok('admin.html 调用的 ' + used.length + ' 个 admin 端点在 server.js 均已注册',
    missing.length === 0, missing.join(','));
}

// ===========================================================================

function main() {
  // 顺序执行：各段之间有依赖（如 A2 依赖 A1 无副作用，但 B5 依赖 B4 建的实体）。
  const steps = [];
  steps.push(A1, A2, A3, B4, B5, B6, B7, B8, B9, B9b, D12, D13, C11);

  // 异步段（B8 / B9b）单独跑
  (async () => {
    for (const fn of steps) {
      if (fn === B8 || fn === B9b) await fn();
      else fn();
    }
    console.log('\n=========================================');
    console.log('结果：' + pass + '/' + (pass + fail) + ' PASS' + (fail ? '，' + fail + ' FAIL' : ''));
    if (fail) {
      console.log('\n失败明细：');
      for (const f of failures) console.log('  - ' + f.name + (f.detail ? ' | ' + f.detail : ''));
    }
    // 清理临时目录
    try { fs.rmSync(TMP_DIR, { recursive: true, force: true }); } catch (e) {}
    process.exit(fail ? 1 : 0);
  })();
}

main();
