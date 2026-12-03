// CLI 配额 / 用量 / 计费测试。
// 沿用仓库自研 runner 形态：node test/cli-quota.js 直接运行。
// 覆盖：三口径判定、QUOTA_EXCEEDED 结构与 spec 模式对齐、阻断不计用量、
//       跨月重置、失败调用计入、用量幂等聚合、价格卡单一常量源。

'use strict';

const os = require('os');
const path = require('path');
const fs = require('fs');

const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'a2m-cli-quota-'));
process.env.A2M_DATA_DIR = path.join(TMP_DIR, 'data');
process.env.A2M_CLI_DIR = path.join(TMP_DIR, 'data', 'cli');

const quota = require(path.join(__dirname, '..', 'lib', 'cli', 'quota.js'));
const usage = require(path.join(__dirname, '..', 'lib', 'cli', 'usage.js'));
const registry = require(path.join(__dirname, '..', 'lib', 'cli', 'registry.js'));

let pass = 0, fail = 0;
function ok(name, cond, detail) {
  if (cond) { pass++; console.log('PASS ' + name); }
  else { fail++; console.log('FAIL ' + name + (detail !== undefined ? ' | ' + detail : '')); }
}

const OWNER_A = 'a'.repeat(64);
const OWNER_B = 'b'.repeat(64);
const SERVER_ID = 'srv_1';

const VALID_CONFIG = {
  name: '配额测试服务',
  form: 'npm',
  runtime: 'node18',
  command: { argv: ['npx', '-y', 'pkg@1.0.0', '--stdio'] },
  image: { ref: 'registry.internal/cli2mcp/npm-node18@sha256:' + 'c'.repeat(64) }
};

function main() {
  registry.createServer(OWNER_A, { ...VALID_CONFIG }, { accepted: true });

  // ------------------------------------------------------------------
  // 1) 价格卡单一常量源（D4/D5 建议值）
  // ------------------------------------------------------------------
  {
    ok('容器秒单价 = $0.00015（D4 建议值）', quota.PRICE_CARD.pricePerContainerSecondUsd === 0.00015);
    ok('流量单价 = $0.15/GB（D5 建议值）', quota.PRICE_CARD.pricePerGigabyteUsd === 0.15);
    ok('调用单价 = $0.002/次', quota.PRICE_CARD.pricePerCallUsd === 0.002);
    ok('cliPriceCard 与顶层同源', quota.PRICE_CARD.cliPriceCard.pricePerContainerSecondUsd === quota.PRICE_CARD.pricePerContainerSecondUsd);
    ok('spec 域价格卡字段保持不变', quota.PRICE_CARD.freeCallsPerMonth === 500 && quota.PRICE_CARD.pricePer1000CallsUsd === 0.01);
  }

  // ------------------------------------------------------------------
  // 2) 套餐限额（§6.3）
  // ------------------------------------------------------------------
  {
    const free = quota.getPlan('free');
    ok('Free：1 实例', free.instances === 1);
    ok('Free：100 次调用', free.callsPerMonth === 100);
    ok('Free：600 容器秒', free.containerSecondsPerMonth === 600);
    ok('Free：100MB 出网', free.egressBytesPerMonth === 104857600);
    ok('Free：并发 1', free.maxConcurrency === 1);
    ok('Free：无常驻', free.alwaysOn === false);
    ok('Free：超额即停（D6）', free.stopOnExceed === true);
    const pro = quota.getPlan('pro');
    ok('Pro：5 实例', pro.instances === 5);
    ok('Pro：20000 次调用', pro.callsPerMonth === 20000);
    ok('Pro：108000 容器秒（30 小时）', pro.containerSecondsPerMonth === 108000);
    ok('Pro：20GB 出网', pro.egressBytesPerMonth === 21474836480);
    ok('Pro：超额继续服务（D6）', pro.stopOnExceed === false);
    ok('未知套餐回落 free', quota.getPlan('nope').id === 'free');
  }

  // ------------------------------------------------------------------
  // 3) 三口径判定
  // ------------------------------------------------------------------
  {
    // calls
    usage.recordCall(OWNER_A, SERVER_ID, 'tool_a', false, 100);
    const c1 = quota.check(OWNER_A, 'calls', { planId: 'free' });
    ok('calls 未超限返回 ok', c1.ok === true && c1.used === 1 && c1.limit === 100);

    // 灌到超限
    for (let i = 0; i < 120; i++) usage.recordCall(OWNER_A, SERVER_ID, 'tool_a', false, 10);
    const c2 = quota.check(OWNER_A, 'calls', { planId: 'free' });
    ok('calls 超限返回 QUOTA_EXCEEDED', c2.ok === false && c2.code === 'QUOTA_EXCEEDED');
    ok('超限时 metric = calls', c2.metric === 'calls');
    ok('超限时 used > limit', c2.used > c2.limit);

    // containerSeconds
    usage.applyRuntimeUsage('i_1', SERVER_ID, OWNER_A, { containerSeconds: 700, egressBytes: 0 });
    const s1 = quota.check(OWNER_A, 'containerSeconds', { planId: 'free' });
    ok('containerSeconds 超限返回 QUOTA_EXCEEDED', s1.ok === false && s1.metric === 'containerSeconds');
    ok('containerSeconds limit = 600', s1.limit === 600);

    // egressBytes
    usage.applyRuntimeUsage('i_1', SERVER_ID, OWNER_A, { containerSeconds: 700, egressBytes: 200 * 1024 * 1024 });
    const e1 = quota.check(OWNER_A, 'egressBytes', { planId: 'free' });
    ok('egressBytes 超限返回 QUOTA_EXCEEDED', e1.ok === false && e1.metric === 'egressBytes');
    ok('egressBytes limit = 100MB', e1.limit === 104857600);
  }

  // ------------------------------------------------------------------
  // 4) QUOTA_EXCEEDED 结构与 spec 模式对齐
  // ------------------------------------------------------------------
  {
    const detail = quota.buildExceeded('containerSeconds', 612, 600, quota.getPlan('free'));
    // spec 模式（server.js handleMcpMessage）的字段集合
    ok('含 error 字段且值为 QUOTA_EXCEEDED', detail.error === 'QUOTA_EXCEEDED');
    ok('含 message 字段', typeof detail.message === 'string' && detail.message.length > 0);
    ok('含 used 字段', detail.used === 612);
    ok('含 limit 字段', detail.limit === 600);
    ok('含 resetPolicy 字段', detail.resetPolicy === '每月 1 日重置');
    ok('额外含 metric 字段（区分口径）', detail.metric === 'containerSeconds');
    ok('字段顺序与 spec 模式一致（error,message,metric,used,limit,resetPolicy）',
      Object.keys(detail).join(',') === 'error,message,metric,used,limit,resetPolicy,plan');
  }

  // ------------------------------------------------------------------
  // 5) MCP 错误包装与 spec 模式逐字同构
  // ------------------------------------------------------------------
  {
    const detail = quota.buildExceeded('calls', 150, 100, quota.getPlan('free'));
    const wrapped = quota.toMcpErrorResult(detail);
    ok('包装后 isError = true', wrapped.isError === true);
    ok('包装后 content[0].type = text', wrapped.content[0].type === 'text');
    const inner = JSON.parse(wrapped.content[0].text);
    ok('内层含 error', inner.error === 'QUOTA_EXCEEDED');
    ok('内层含 message', typeof inner.message === 'string');
    ok('内层含 metric', inner.metric === 'calls');
    ok('内层含 used/limit', inner.used === 150 && inner.limit === 100);
    ok('内层含 resetPolicy', inner.resetPolicy === '每月 1 日重置');
    // spec 模式字段集合（去掉 CLI 独有的 metric）
    ok('内层字段集合 = spec 模式字段 + metric',
      Object.keys(inner).join(',') === 'error,message,metric,used,limit,resetPolicy');
    // text 用 2 空格缩进 JSON（与 server.js JSON.stringify(x, null, 2) 一致）
    ok('text 为 2 空格缩进 JSON', wrapped.content[0].text.includes('\n  "error"'));
  }

  // ------------------------------------------------------------------
  // 6) 阻断不计用量（闸门拦下 → calls 不增加）
  // ------------------------------------------------------------------
  {
    const before = usage.ownerMonthUsage(OWNER_A).calls;
    const c = quota.check(OWNER_A, 'calls', { planId: 'free' });
    ok('当前处于超限状态', c.ok === false);
    ok('闸门拦截本身不增加用量', usage.ownerMonthUsage(OWNER_A).calls === before);
  }

  // ------------------------------------------------------------------
  // 7) 失败调用也计入（沿用 spec 模式语义）
  // ------------------------------------------------------------------
  {
    const before = usage.ownerMonthUsage(OWNER_A).calls;
    usage.recordCall(OWNER_A, SERVER_ID, 'tool_fail', true, 50);
    ok('失败调用同样计入 calls', usage.ownerMonthUsage(OWNER_A).calls === before + 1);
  }

  // ------------------------------------------------------------------
  // 8) 用量幂等聚合（同一 Usage 事件重复上报不重复计费）
  // ------------------------------------------------------------------
  {
    const before = usage.ownerMonthUsage(OWNER_A).containerSeconds;
    usage.applyRuntimeUsage('i_2', SERVER_ID, OWNER_A, { containerSeconds: 100, egressBytes: 1000 });
    const mid = usage.ownerMonthUsage(OWNER_A).containerSeconds;
    ok('首次上报累加容器秒', mid === before + 100);
    usage.applyRuntimeUsage('i_2', SERVER_ID, OWNER_A, { containerSeconds: 100, egressBytes: 1000 });
    ok('重复上报同累计值不重复计费', usage.ownerMonthUsage(OWNER_A).containerSeconds === mid);
    usage.applyRuntimeUsage('i_2', SERVER_ID, OWNER_A, { containerSeconds: 150, egressBytes: 1500 });
    ok('上报更大累计值只补差额', usage.ownerMonthUsage(OWNER_A).containerSeconds === mid + 50);
  }

  // ------------------------------------------------------------------
  // 9) 跨月重置（新桶天然归零）
  // ------------------------------------------------------------------
  {
    const cur = usage.currentMonth();
    const nextMonth = usage.monthsBetween(cur, '2099-01') >= 0 ? '2099-01' : '2098-01';
    const u = usage.ownerMonthUsage(OWNER_A, nextMonth);
    ok('未用过的月份用量为 0', u.calls === 0 && u.containerSeconds === 0 && u.egressBytes === 0);
    ok('当月用量不受其他月份影响', usage.ownerMonthUsage(OWNER_A).calls > 0);
  }

  // ------------------------------------------------------------------
  // 10) owner 隔离：owner B 的用量独立
  // ------------------------------------------------------------------
  {
    ok('owner B 用量为 0', usage.ownerMonthUsage(OWNER_B).calls === 0);
    ok('owner B 的 calls 配额检查通过', quota.check(OWNER_B, 'calls', { planId: 'free' }).ok === true);
  }

  // ------------------------------------------------------------------
  // 11) 日桶
  // ------------------------------------------------------------------
  {
    const day = usage.currentDay();
    const d = usage.ownerDayUsage(OWNER_A, day);
    ok('日桶有数据', d.calls > 0);
    ok('日桶容器秒 >= 0', d.containerSeconds >= 0);
  }

  // ------------------------------------------------------------------
  // 12) 每日容器秒熔断
  // ------------------------------------------------------------------
  {
    const cap = quota.checkDailyCap(OWNER_A, 'free');
    ok('每日熔断检查返回结构正确', cap.ok === true || cap.code === 'QUOTA_EXCEEDED');
    ok('每日熔断 limit = Free 的 300 容器秒', cap.limit === 300);
  }

  // ------------------------------------------------------------------
  // 13) 超额估算（影子计费）
  // ------------------------------------------------------------------
  {
    const est = quota.estimateOverage(OWNER_A, 'free');
    ok('超额估算含三项指标', typeof est.callsExcess === 'number'
      && typeof est.containerSecondsExcess === 'number'
      && typeof est.egressBytesExcess === 'number');
    ok('calls 超额 > 0', est.callsExcess > 0);
    ok('超额费用按价格卡计算', est.estimatedDueUsd > 0);
    const pro = quota.estimateOverage(OWNER_A, 'pro');
    ok('Pro 档超额更少或等于 Free', pro.callsExcess <= est.callsExcess);
  }

  // ------------------------------------------------------------------
  // 14) 实例数口径
  // ------------------------------------------------------------------
  {
    const c = quota.check(OWNER_A, 'instances', { planId: 'free' });
    ok('instances 口径检查返回结构正确', typeof c.used === 'number' && typeof c.limit === 'number');
    ok('Free 实例上限 = 1', c.limit === 1);
  }

  console.log('\n=== ' + pass + '/' + (pass + fail) + ' PASS ===');
  process.exit(fail ? 1 : 0);
}

main();
