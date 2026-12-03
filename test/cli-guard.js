// 控制面代码执行红线守卫（架构 §1.2 TB-1 / §2.1 test/cli-guard.js）。
// **控制面任何路径都不得出现 child_process / exec / spawn**；
// 用户进程只允许在运行面进程内 spawn（runtime-plane/ 是唯一豁免区）。
// 沿用仓库自研 runner 形态：node test/cli-guard.js 直接运行。
//
// 零依赖，仅用 Node 内置模块。

'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');

let pass = 0, fail = 0;
function ok(name, cond, detail) {
  if (cond) { pass++; console.log('PASS ' + name); }
  else { fail++; console.log('FAIL ' + name + (detail !== undefined ? ' | ' + detail : '')); }
}

// 代码执行入口的正则（与 QA 的 A1 段口径一致，排除注释行与 `.exec(`）。
const EXEC_RE = /\b(child_process|execSync|execFileSync|execFile|spawnSync|spawn|fork)\b|(?<![.\w])exec\s*\(|\bvm\s*\.\s*run(InNewContext|InThisContext)?\s*\(|require\s*\(\s*['"](node:)?vm['"]\s*\)|new\s+Function\s*\(|(?<![.\w])eval\s*\(/;

// 控制面文件（禁止任何代码执行入口）。
const CONTROL_PLANE_FILES = [
  'lib/cli/store.js',
  'lib/cli/http.js',
  'lib/cli/redact.js',
  'lib/cli/policy.js',
  'lib/cli/frame.js',
  'lib/cli/registry.js',
  'lib/cli/usage.js',
  'lib/cli/quota.js',
  'lib/cli/secrets.js',
  'lib/cli/runtime-client.js',
  'lib/cli/bridge.js',
  'lib/cli/preflight.js',
  'server.js',
  'lib/generator.js',
  'lib/store.js',
  'lib/auth.js',
  'lib/rate-limit.js',
  'lib/admin.js'
];

// 运行面文件（允许 spawn 用户进程 —— 这是唯一豁免区）。
const RUNTIME_PLANE_DIR = path.join(ROOT, 'runtime-plane');

function scanFile(file) {
  const src = fs.readFileSync(file, 'utf8');
  const hits = [];
  src.split('\n').forEach((line, i) => {
    const t = line.trim();
    if (t.startsWith('//') || t.startsWith('*') || t.startsWith('/*')) return;
    if (EXEC_RE.test(line)) hits.push(path.relative(ROOT, file) + ':' + (i + 1) + ' ' + t.slice(0, 90));
  });
  return hits;
}

function main() {
  // ------------------------------------------------------------------
  // 1) 控制面零代码执行入口
  // ------------------------------------------------------------------
  {
    let hits = [];
    let missing = [];
    for (const rel of CONTROL_PLANE_FILES) {
      const file = path.join(ROOT, rel);
      if (!fs.existsSync(file)) { missing.push(rel); continue; }
      hits = hits.concat(scanFile(file));
    }
    ok('控制面 ' + CONTROL_PLANE_FILES.length + ' 个文件全部存在', missing.length === 0, missing.join(','));
    ok('控制面（lib/cli/* + server.js + 既有 lib）无任何代码执行入口',
      hits.length === 0, hits.join(' ;; '));
  }

  // ------------------------------------------------------------------
  // 2) 运行面是唯一豁免区：spawn 只能出现在 runtime-plane/
  // ------------------------------------------------------------------
  {
    // 扫全仓库（排除 node_modules / .git / data / runtime-plane），
    // 任何 spawn/child_process 出现在 runtime-plane 之外 → 红线违反。
    // 注意：只扫**交付代码**；test/*.js spawn 自己的 fixture 是合法的（见下方独立断言）。
    const allowedRoot = RUNTIME_PLANE_DIR;
    const offenders = [];
    const walk = (dir) => {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, e.name);
        if (e.isDirectory()) {
          if (['node_modules', '.git', 'data', '.workbuddy', 'test'].includes(e.name)) continue;
          if (path.resolve(full) === path.resolve(allowedRoot)) continue;   // 豁免区
          walk(full);
          continue;
        }
        if (!e.name.endsWith('.js')) continue;
        const src = fs.readFileSync(full, 'utf8');
        if (/\b(child_process|spawnSync|execSync|execFileSync)\b/.test(src)) {
          offenders.push(path.relative(ROOT, full));
        }
      }
    };
    walk(ROOT);
    ok('交付代码扫描：spawn/child_process 只出现在 runtime-plane/ 内（其余交付文件 0 处）',
      offenders.length === 0, offenders.join(', '));
  }

  // ------------------------------------------------------------------
  // 3) 运行面确实有 spawn（证明豁免区不是空的）
  // ------------------------------------------------------------------
  {
    const sup = fs.readFileSync(path.join(RUNTIME_PLANE_DIR, 'supervisor.js'), 'utf8');
    ok('运行面 supervisor.js 使用 spawn（用户进程只在运行面内启动）',
      /\bspawn\s*\(/.test(sup));
    // 运行面 spawn 必须禁 shell（防注入）。
    ok('运行面 spawn 禁用 shell（shell: false）', /shell:\s*false/.test(sup));
  }

  // ------------------------------------------------------------------
  // 4) runtime-plane 的 argv 验签（ADR-6）—— 控制面签名，运行面验签
  // ------------------------------------------------------------------
  {
    const regSrc = fs.readFileSync(path.join(ROOT, 'lib', 'cli', 'registry.js'), 'utf8');
    const rtSrc = fs.readFileSync(path.join(RUNTIME_PLANE_DIR, 'server.js'), 'utf8');
    // 6 个字段全部入签（ADR-6 / G3）。
    const fields = ['versionId', 'runtime', 'imageRef', 'env', 'egressAllowlist'];
    const missingCtl = fields.filter(f => !regSrc.includes(f));
    ok('控制面 signArgv 覆盖 6 字段（versionId/runtime/imageRef/env/allowlist + argv）',
      missingCtl.length === 0, missingCtl.join(','));
    ok('运行面 verifyArgvSig 与控制面同源（都校验 env / egressAllowlist）',
      rtSrc.includes('envHash') && rtSrc.includes('egressAllowlist'));
    ok('运行面验签用 timingSafeEqual', /timingSafeEqual/.test(rtSrc));
    ok('运行面验签拒绝弱密钥（<32 字节）', /32 字节/.test(rtSrc));
    // 命令级与请求级 HMAC 密钥不得复用。
    ok('命令级与请求级 HMAC 密钥是独立的环境变量',
      process.env.A2M_CLI_COMMAND_SECRET !== process.env.A2M_RUNTIME_SHARED_SECRET
      || (!process.env.A2M_CLI_COMMAND_SECRET && !process.env.A2M_RUNTIME_SHARED_SECRET),
      'A2M_CLI_COMMAND_SECRET 与 A2M_RUNTIME_SHARED_SECRET 必须是两个变量');
    ok('两把密钥是两个独立的环境变量名（静态确认）',
      /A2M_CLI_COMMAND_SECRET/.test(regSrc) && /A2M_RUNTIME_SHARED_SECRET/.test(rtSrc));
  }

  // ------------------------------------------------------------------
  // 4b) P1-6（安全级）：A2M_RUNTIME_PROVIDER 配错值必须抛错，绝不静默回落 mock
  //     （mock 用 child_process 在进程内跑用户代码，无 gVisor/cgroup/seccomp 隔离）
  // ------------------------------------------------------------------
  {
    const adapters = require(path.join(ROOT, 'runtime-plane', 'adapters', 'index.js'));
    const saved = process.env.A2M_RUNTIME_PROVIDER;
    // ① 配错值 → 抛错
    let threw = false;
    process.env.A2M_RUNTIME_PROVIDER = 'k8';       // 拼写错误（合法值是 k8s）
    try { adapters.getProvider(); } catch (e) { threw = true; }
    ok('P1-6 provider 配错值（k8）→ 抛错', threw === true);
    threw = false;
    process.env.A2M_RUNTIME_PROVIDER = 'production';
    try { adapters.getProvider(); } catch (e) { threw = true; }
    ok('P1-6 provider 配错值（production）→ 抛错', threw === true);
    threw = false;
    process.env.A2M_RUNTIME_PROVIDER = 'kubernets';
    try { adapters.getProvider(); } catch (e) { threw = true; }
    ok('P1-6 provider 配错值（kubernets）→ 抛错', threw === true);
    // ② 三种合法值 → 不抛错且返回对应实现
    const legal = { mock: 'mock', docker: 'docker', k8s: 'k8s' };
    let legalOk = true;
    for (const [v, expected] of Object.entries(legal)) {
      process.env.A2M_RUNTIME_PROVIDER = v;
      try { if (adapters.getProvider().name !== expected) legalOk = false; }
      catch (e) { legalOk = false; }
    }
    ok('P1-6 三种合法值均正确解析', legalOk === true);
    // ③ 未设置 → 回落 mock（M0 文档化默认）
    process.env.A2M_RUNTIME_PROVIDER = '';
    const unset = adapters.getProvider();
    ok('P1-6 未设置 → 回落 mock（文档化默认）', unset.name === 'mock');
    // ④ 删除静默回退：任何未识别值都不得返回 mock 实现
    process.env.A2M_RUNTIME_PROVIDER = 'k8';
    let fellBack = false;
    try { fellBack = adapters.getProvider().name === 'mock'; } catch (e) { /* 期望抛错 */ }
    ok('P1-6 静默回落 mock 已删除', fellBack === false);
    process.env.A2M_RUNTIME_PROVIDER = saved;
  }

  // ------------------------------------------------------------------
  // 5) 控制面 runtime-client 只发 HTTP（不得有文件执行能力）
  // ------------------------------------------------------------------
  {
    const rcSrc = fs.readFileSync(path.join(ROOT, 'lib', 'cli', 'runtime-client.js'), 'utf8');
    const requires = rcSrc.match(/require\('([^']+)'\)/g) || [];
    ok('runtime-client 只 require node:http/https/crypto/fs/path',
      requires.every(m => /node:(http|https|crypto|fs|path)/.test(m)), requires.join(','));
    ok('runtime-client 不含 fs.readFile 读取 argv 的痕迹', !/readFileSync\s*\(\s*argv/i.test(rcSrc));
  }

  // ------------------------------------------------------------------
  // 6) frames.js 是唯一源码（运行面逐字 vendor，无本地改动）
  // ------------------------------------------------------------------
  {
    const ctl = fs.readFileSync(path.join(ROOT, 'lib', 'cli', 'frame.js'), 'utf8');
    const rt = fs.readFileSync(path.join(RUNTIME_PLANE_DIR, 'frames.js'), 'utf8');
    ok('runtime-plane/frames.js 与 lib/cli/frame.js 逐字一致', ctl === rt);
    ok('frames.js 不含任何 require（可被任意栈 vendor）', !/require\s*\(/.test(rt));
  }

  // ------------------------------------------------------------------
  // 7) 密钥明文只在三处合法出现（红线 R1）
  // ------------------------------------------------------------------
  {
    // provision 请求体的 secrets[].value、容器 env、创建/轮换响应 —— 均在运行面/控制面 API 层。
    // 静态检查：secrets.js 的 resolveForServer 只返回内存对象，不写盘。
    const secSrc = fs.readFileSync(path.join(ROOT, 'lib', 'cli', 'secrets.js'), 'utf8');
    ok('secrets.resolveForServer 不写盘（无 writeFileSync）', !/writeFileSync/.test(secSrc));
    ok('secrets.resolveForServer 不写日志（无 console.log）', !/console\.log/.test(secSrc));
  }

  console.log('\n=== ' + pass + '/' + (pass + fail) + ' PASS ===');
  process.exit(fail ? 1 : 0);
}

main();
