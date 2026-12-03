'use strict';

// 影子计费脚本验证（自包含）：临时 DATA_DIR + 手写 services/stats/events 模拟数据。
// 覆盖：聚合与超额/应收金额、脱敏、空数据退出码、源数据只读、UTF-8 与语法。
// 不依赖 server.js / store.js，不接触生产 data/ 目录。

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawnSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const SCRIPT = path.join(ROOT, 'scripts', 'shadow-billing.js');

let pass = 0, fail = 0;
const failures = [];
function check(name, cond, detail) {
  if (cond) { pass++; console.log('  PASS  ' + name); }
  else { fail++; failures.push(name + (detail ? ' — ' + detail : '')); console.log('  FAIL  ' + name + (detail ? ' — ' + detail : '')); }
}

const sha256 = s => crypto.createHash('sha256').update(String(s)).digest('hex');
const OWNER_A = 'owner-a-shadow';
const OWNER_B = 'owner-b-shadow';
const OWNER_C = 'owner-c-shadow';
const HASH_A = sha256(OWNER_A);
const HASH_B = sha256(OWNER_B);
const HASH_C = sha256(OWNER_C);
const API_KEY = 'ac_' + 'f'.repeat(48);
const SERVICE_A1 = 'svc-a1-shadow-id';
const SERVICE_A2 = 'svc-a2-shadow-id';
const SERVICE_B1 = 'svc-b1-shadow-id';
const TOOL_NAME = 'secret_internal_tool_name';
const MONTH = new Date().toISOString().slice(0, 7);
const NOW = new Date().toISOString();
const OLD = '2020-01T00:00:00.000Z';

function writeJson(file, val) {
  fs.writeFileSync(file, JSON.stringify(val, null, 2) + '\n', 'utf8');
}

function run(dir) {
  return spawnSync(process.execPath, [SCRIPT], {
    cwd: ROOT,
    env: Object.assign({}, process.env, { A2M_DATA_DIR: dir }),
    encoding: 'utf8'
  });
}

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'a2m-shadow-'));
const emptyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'a2m-shadow-empty-'));

try {
  // ---- 构造模拟数据 ----
  // A：本月 520 + 30 = 550 次（超额 50 → $0.0005）；含 1 次 test 调用与跨月旧数据。
  // B：本月 500 次（不超额，但触顶信号不在 B）。
  // C：只有事件，无服务与统计。
  writeJson(path.join(dir, 'services.json'), [
    {
      id: SERVICE_A1, name: 'A1', slug: 'a1', ownerHash: HASH_A,
      apiKeyHash: sha256(API_KEY), createdAt: NOW,
      config: { headers: { 'X-Secret': API_KEY } }, published: false
    },
    { id: SERVICE_A2, name: 'A2', slug: 'a2', ownerHash: HASH_A, createdAt: NOW, config: {} },
    { id: SERVICE_B1, name: 'B1', slug: 'b1', ownerHash: HASH_B, createdAt: NOW, config: {} }
  ]);

  writeJson(path.join(dir, 'stats.json'), {
    [SERVICE_A1]: {
      total: 620, success: 600, failed: 20, totalMs: 1200,
      lastCallAt: NOW, month: MONTH, monthCalls: 520,
      bySource: { mcp: 519, test: 1 },
      byTool: { [TOOL_NAME]: 519 },
      log: [
        { at: NOW, name: TOOL_NAME, source: 'mcp', ok: true, ms: 12 },
        { at: NOW, name: TOOL_NAME, source: 'mcp', ok: false, ms: 9 },
        { at: NOW, name: TOOL_NAME, source: 'test', ok: true, ms: 7 }
      ]
    },
    [SERVICE_A2]: {
      total: 30, success: 30, failed: 0, totalMs: 300,
      lastCallAt: NOW, month: MONTH, monthCalls: 30,
      bySource: { mcp: 30, test: 0 }, byTool: {},
      log: [{ at: NOW, name: TOOL_NAME, source: 'mcp', ok: true, ms: 10 }]
    },
    [SERVICE_B1]: {
      total: 500, success: 500, failed: 0, totalMs: 5000,
      lastCallAt: NOW, month: MONTH, monthCalls: 500,
      bySource: { mcp: 500, test: 0 }, byTool: {},
      log: [{ at: NOW, name: TOOL_NAME, source: 'mcp', ok: true, ms: 10 }]
    },
    // 跨月旧数据：900 次不应计入本月
    'svc-old-shadow-id': {
      total: 900, success: 900, failed: 0, totalMs: 9000,
      lastCallAt: OLD, month: '2020-01', monthCalls: 900,
      bySource: { mcp: 900, test: 0 }, byTool: {},
      log: [{ at: OLD, name: TOOL_NAME, source: 'mcp', ok: true, ms: 10 }]
    },
    // 孤立统计（services.json 中无对应 owner）：不应纳入
    'orphan-shadow-id': {
      total: 999, success: 999, failed: 0, totalMs: 9999,
      lastCallAt: NOW, month: MONTH, monthCalls: 999,
      bySource: { mcp: 999, test: 0 }, byTool: {},
      log: [{ at: NOW, name: TOOL_NAME, source: 'mcp', ok: true, ms: 10 }]
    }
  });

  writeJson(path.join(dir, 'events.json'), [
    { ts: NOW, type: 'quota_exceeded', ownerHash: HASH_A, serviceId: SERVICE_A1, meta: { used: 500, limit: 500 } },
    { ts: NOW, type: 'upgrade_intent', ownerHash: HASH_A, src: 'github', meta: {} },
    { ts: NOW, type: 'upgrade_intent', ownerHash: HASH_C, src: 'zhihu', meta: {} },
    { ts: NOW, type: 'upgrade_intent', ownerHash: HASH_C, src: 'github', meta: {} },
    { ts: NOW, type: 'generate_success', ownerHash: HASH_B, meta: {} },
    { ts: NOW, type: 'quota_exceeded', meta: {} }
  ]);

  const sourceFiles = ['services.json', 'stats.json', 'events.json'];
  const before = new Map(sourceFiles.map(f => [f, fs.readFileSync(path.join(dir, f))]));

  console.log('\n[1] 脚本执行与输出文件');
  const r = run(dir);
  check('脚本退出码 0', r.status === 0, r.stderr);
  const outFile = path.join(dir, 'shadow-billing.json');
  check('shadow-billing.json 已生成', fs.existsSync(outFile));
  const outText = fs.readFileSync(outFile, 'utf8');
  const report = JSON.parse(outText);
  check('stdout 含摘要', /有效工作区/.test(r.stdout) && /超额调用/.test(r.stdout), r.stdout.slice(0, 200));
  check('报告含草案状态与免责声明',
    report.status === 'shadow-only-not-invoiced' && /不生效/.test(report.disclaimer));
  check('价格卡片口径正确',
    report.priceCard.freeCallsPerMonth === 500 && report.priceCard.pricePer1000CallsUsd === 0.01);

  console.log('\n[2] 聚合与应收金额');
  const s = report.summary;
  check('汇总：有效工作区 = 2（A/B，C 无 mcp 调用）', s.activeWorkspaces === 2, '实际=' + s.activeWorkspaces);
  check('汇总：本月 MCP 调用 = 4（A 3 + B 1，排除 test/跨月/孤立）',
    s.totalMcpCallsThisMonth === 4, '实际=' + s.totalMcpCallsThisMonth);
  check('汇总：超额调用 = 50（550 - 500）', s.totalExcessCalls === 50, '实际=' + s.totalExcessCalls);
  check('汇总：估算应收 = $0.0005', s.estimatedDueUsd === 0.0005, '实际=' + s.estimatedDueUsd);
  check('汇总：付费意愿信号 = 4', s.willingnessSignals === 4, '实际=' + s.willingnessSignals);

  const byOwner = new Map(report.owners.map(o => [o.owner, o]));
  const a = byOwner.get('sha256:' + HASH_A.slice(0, 8));
  const b = byOwner.get('sha256:' + HASH_B.slice(0, 8));
  const c = byOwner.get('sha256:' + HASH_C.slice(0, 8));
  check('按 owner A 明细存在且 monthCalls = 550', !!a && a.monthCalls === 550, JSON.stringify(a));
  check('owner A 超额 = 50 且应收 = $0.0005', !!a && a.excessCalls === 50 && a.estimatedDueUsd === 0.0005);
  check('owner A 事件计数：quota=1 / upgrade=1',
    !!a && a.quotaExceededEvents === 1 && a.upgradeIntentEvents === 1);
  check('owner A mcpCallsThisMonth = 3（test 被排除）', !!a && a.mcpCallsThisMonth === 3);
  check('owner B 不超额：monthCalls=500 / excess=0 / due=0',
    !!b && b.monthCalls === 500 && b.excessCalls === 0 && b.estimatedDueUsd === 0);
  check('owner C 仅事件：upgrade=2 / 无调用',
    !!c && c.upgradeIntentEvents === 2 && c.monthCalls === 0 && c.mcpCallsThisMonth === 0);
  check('孤立服务不计入任何 owner 明细', report.owners.every(o => o.monthCalls !== 999));
  check('owner 明细数量 = 3', report.owners.length === 3, '实际=' + report.owners.length);

  console.log('\n[3] 脱敏');
  check('输出不含完整 ownerHash', !outText.includes(HASH_A) && !outText.includes(HASH_B) && !outText.includes(HASH_C));
  check('输出不含 service id 原值',
    !outText.includes(SERVICE_A1) && !outText.includes(SERVICE_A2) && !outText.includes(SERVICE_B1));
  check('输出不含 API Key 明文', !outText.includes(API_KEY));
  check('输出不含 byTool / log / 工具名明细',
    !outText.includes('byTool') && !outText.includes('"log"') && !outText.includes(TOOL_NAME));
  check('owner 字段为 sha256: 短哈希前缀（8 位十六进制）',
    report.owners.every(o => /^sha256:[0-9a-f]{8}(?:[0-9a-f]+-2)?$/.test(o.owner)),
    JSON.stringify(report.owners.map(o => o.owner)));

  console.log('\n[4] 源数据只读');
  const unchanged = sourceFiles.every(f => fs.readFileSync(path.join(dir, f)).equals(before.get(f)));
  check('services/stats/events 运行前后字节一致', unchanged);

  console.log('\n[5] 无数据场景');
  const er = run(emptyDir);
  check('空数据目录退出码 0', er.status === 0, er.stderr);
  const emptyOut = path.join(emptyDir, 'shadow-billing.json');
  check('空数据仍生成报告', fs.existsSync(emptyOut));
  const emptyReport = JSON.parse(fs.readFileSync(emptyOut, 'utf8'));
  check('空数据汇总全 0 且 owners 为空',
    emptyReport.summary.activeWorkspaces === 0 &&
    emptyReport.summary.totalMcpCallsThisMonth === 0 &&
    emptyReport.summary.totalExcessCalls === 0 &&
    emptyReport.summary.estimatedDueUsd === 0 &&
    emptyReport.summary.willingnessSignals === 0 &&
    Array.isArray(emptyReport.owners) && emptyReport.owners.length === 0,
    JSON.stringify(emptyReport.summary));

  console.log('\n[6] UTF-8 与语法校验');
  const files = ['scripts/shadow-billing.js', 'test/shadow-billing.js', 'docs/COMMERCIAL_RULES.md'];
  let utf8Ok = true, badFile = '';
  for (const rel of files) {
    const buf = fs.readFileSync(path.join(ROOT, rel));
    try { new TextDecoder('utf-8', { fatal: true }).decode(buf); }
    catch { utf8Ok = false; badFile = rel; break; }
  }
  check('三个新增文件 UTF-8 合法（fatal）', utf8Ok, badFile);

  let syntaxOk = true, badSyntax = '';
  for (const rel of ['scripts/shadow-billing.js', 'test/shadow-billing.js']) {
    const res = spawnSync(process.execPath, ['--check', path.join(ROOT, rel)], { encoding: 'utf8' });
    if (res.status !== 0) { syntaxOk = false; badSyntax = rel + ': ' + res.stderr; break; }
  }
  check('两个 JS 文件 node --check 通过', syntaxOk, badSyntax);

} finally {
  try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); } catch {}
  try { fs.rmSync(emptyDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); } catch {}
}

console.log('\n' + pass + '/' + (pass + fail) + ' passed');
if (fail) { console.log('失败项：'); failures.forEach(f => console.log('  - ' + f)); }
process.exit(fail ? 1 : 0);
