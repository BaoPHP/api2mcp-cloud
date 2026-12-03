'use strict';

// CLI 配额判定与计费卡。
// 依据《架构设计》§6.2 / §6.3 / D4 / D5 / D6：
//   - 三个口径（月调用 / 月容器秒 / 月出网流量）+ 实例数口径；
//   - **QUOTA_EXCEEDED 结构化返回**：与既有 spec 模式的表达**逐字对齐**
//     （error / message / used / limit / resetPolicy），仅多一个 metric 字段；
//   - **价格卡必须是单一常量源**（本文件顶部 PRICE_CARD），影子计费脚本从此 require。
//   - D4/D5 未拍板前按建议值实现：容器秒 $0.00015/秒、流量 $0.15/GB。
// 零依赖，仅用 Node 内置模块。

const cliStore = require('./store');
const usage = require('./usage');
const baseStore = require('../store');

// ---------------------------------------------------------------------------
// PRICE_CARD —— **单一常量源**。任何地方都不得另写一份价格数字。
// ---------------------------------------------------------------------------
const PRICE_CARD = {
  currency: 'USD',
  // CLI 域价格（D4 / D5 建议值，未拍板）
  pricePerCallUsd: 0.002,
  pricePerContainerSecondUsd: 0.00015,
  pricePerGigabyteUsd: 0.15,
  // 影子计费脚本沿用的 spec 域价格（保持既有字段不变）
  freeCallsPerMonth: 500,
  pricePer1000CallsUsd: 0.01,
  billingBasis: '影子计费：按真实调用量估算，不产生账单、不扣款。',
  cliPriceCard: {
    pricePerCallUsd: 0.002,
    pricePerContainerSecondUsd: 0.00015,
    pricePerGigabyteUsd: 0.15
  }
};

// 四档限额（§6.3）。instances 为托管实例数上限。
const PLANS = {
  free: {
    id: 'free',
    name: 'Free',
    priceUsd: 0,
    instances: 1,
    callsPerMonth: 100,
    containerSecondsPerMonth: 600,
    egressBytesPerMonth: 104857600,   // 100MB
    maxConcurrency: 1,
    alwaysOn: false,
    stopOnExceed: true,              // D6 建议：Free 超额即停
    dailyContainerSecondCap: 300     // 每日容器秒熔断（§5.2）
  },
  pro: {
    id: 'pro',
    name: 'Pro',
    priceUsd: 19,
    instances: 5,
    callsPerMonth: 20000,
    containerSecondsPerMonth: 108000, // 30 小时
    egressBytesPerMonth: 21474836480, // 20GB
    maxConcurrency: 3,
    alwaysOn: true,
    alwaysOnCount: 1,
    stopOnExceed: false,             // D6 建议：Pro 超额继续服务并计费
    dailyContainerSecondCap: 3600
  },
  team: {
    id: 'team',
    name: 'Team',
    priceUsd: 49,
    instances: 20,
    callsPerMonth: 100000,
    containerSecondsPerMonth: 540000, // 150 小时
    egressBytesPerMonth: 107374182400, // 100GB
    maxConcurrency: 10,
    alwaysOn: true,
    alwaysOnCount: 3,
    stopOnExceed: false,
    dailyContainerSecondCap: 7200
  },
  enterprise: {
    id: 'enterprise',
    name: 'Enterprise',
    priceUsd: null,                  // 合同价
    instances: Infinity,
    callsPerMonth: Infinity,
    containerSecondsPerMonth: Infinity,
    egressBytesPerMonth: Infinity,
    maxConcurrency: 32,
    alwaysOn: true,
    alwaysOnCount: Infinity,
    stopOnExceed: false,
    dailyContainerSecondCap: Infinity
  }
};

// 四个计量口径（§6.2）。
const METRICS = {
  calls: { key: 'calls', label: '本月调用次数', unit: '次' },
  containerSeconds: { key: 'containerSeconds', label: '本月运行时长', unit: '容器秒' },
  egressBytes: { key: 'egressBytes', label: '本月出网流量', unit: '字节' },
  instances: { key: 'instances', label: '托管实例数', unit: '个' }
};

// 重置策略文案（与既有 spec 模式逐字一致）。
const RESET_POLICY = '每月 1 日重置';

// 取套餐（默认 free）。未知 id 回落到 free。
function getPlan(planId) {
  const key = String(planId || 'free').toLowerCase();
  return PLANS[key] || PLANS.free;
}

// 取某口径的限额。
function limitFor(plan, metric) {
  switch (metric) {
    case 'calls': return plan.callsPerMonth;
    case 'containerSeconds': return plan.containerSecondsPerMonth;
    case 'egressBytes': return plan.egressBytesPerMonth;
    case 'instances': return plan.instances;
    default: return Infinity;
  }
}

// 取某口径的已用量。
//   - calls / containerSeconds / egressBytes：读 owner 的月桶；
//   - instances：读 owner 名下的**存活**实例数（创建时判定）。
function usedFor(ownerHash, metric, plan) {
  if (metric === 'instances') {
    const instances = cliStore.filterOwned(cliStore.readInstances(), ownerHash);
    const live = instances.filter(i => i && i.state !== 'STOPPED' && i.state !== 'FAILED');
    return live.length;
  }
  const u = usage.ownerMonthUsage(ownerHash);
  return u[metric] || 0;
}

// 构造 QUOTA_EXCEEDED 结构化对象。
// 与既有 spec 模式的结构**逐字同构**（error / message / used / limit / resetPolicy），
// 仅额外增加 metric 字段以区分口径（§6.2）。
function buildExceeded(metric, used, limit, plan) {
  const def = METRICS[metric] || { label: '配额', unit: '' };
  const p = plan || PLANS.free;
  let message;
  if (metric === 'calls') {
    message = `本月调用额度（${limit} 次）已用完。升级计划以解锁更多调用，或删除闲置服务。`;
  } else if (metric === 'containerSeconds') {
    message = `本月运行时长额度（${limit} 容器秒）已用完。升级计划以解锁更多额度。`;
  } else if (metric === 'egressBytes') {
    message = `本月出网流量额度（${limit} 字节）已用完。升级计划以解锁更多额度。`;
  } else if (metric === 'instances') {
    message = `当前套餐托管实例数已达上限（${limit} 个）。升级计划以托管更多实例。`;
  } else {
    message = `配额已用完（${limit}）。升级计划以解锁更多额度。`;
  }
  return {
    error: 'QUOTA_EXCEEDED',
    message,
    metric,
    used,
    limit,
    resetPolicy: RESET_POLICY,
    plan: p.id
  };
}

// 配额判定。返回 { ok: true, metric, used, limit, plan } 或
// { ok: false, code: 'QUOTA_EXCEEDED', metric, used, limit, detail }。
function check(ownerHash, metric, options) {
  const opts = options && typeof options === 'object' ? options : {};
  const plan = getPlan(opts.planId);
  const limit = limitFor(plan, metric);
  if (!Number.isFinite(limit)) {
    return { ok: true, metric, used: usedFor(ownerHash, metric, plan), limit, plan: plan.id };
  }
  const used = usedFor(ownerHash, metric, plan);
  if (used >= limit) {
    const detail = buildExceeded(metric, used, limit, plan);
    return {
      ok: false,
      code: 'QUOTA_EXCEEDED',
      metric,
      used,
      limit,
      detail,
      plan: plan.id
    };
  }
  return { ok: true, metric, used, limit, plan: plan.id };
}

// 把 QUOTA_EXCEEDED 结果转成**与 spec 模式逐字同构**的 MCP 工具结果包装。
// spec 模式（server.js handleMcpMessage）：
//   { content: [{ type: 'text', text: JSON.stringify({error,message,used,limit,resetPolicy}, null, 2) }],
//     isError: true }
// CLI 模式仅多一个 metric 字段。
function toMcpErrorResult(detail) {
  const payload = {
    error: detail.error,
    message: detail.message,
    metric: detail.metric,
    used: detail.used,
    limit: detail.limit,
    resetPolicy: detail.resetPolicy
  };
  return {
    content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
    isError: true
  };
}

// 记录一次调用（通过闸门后才调用）。失败调用也计入。
function record(ownerHash, serverId, tool, isError, elapsedMs) {
  return usage.recordCall(ownerHash, serverId, tool, isError, elapsedMs);
}

// 估算某 owner 本月的超额账单（影子计费，不产生真实扣款）。
// 返回 { calls, containerSeconds, egressBytes, callsExcess, containerSecondsExcess,
//         egressBytesExcess, estimatedDueUsd }。
function estimateOverage(ownerHash, planId) {
  const plan = getPlan(planId);
  const u = usage.ownerMonthUsage(ownerHash);
  const callsExcess = Math.max(0, u.calls - limitFor(plan, 'calls'));
  const secExcess = Math.max(0, u.containerSeconds - limitFor(plan, 'containerSeconds'));
  const bytesExcess = Math.max(0, u.egressBytes - limitFor(plan, 'egressBytes'));
  const estimatedDueUsd =
    callsExcess * PRICE_CARD.pricePerCallUsd +
    secExcess * PRICE_CARD.pricePerContainerSecondUsd +
    (bytesExcess / (1024 * 1024 * 1024)) * PRICE_CARD.pricePerGigabyteUsd;
  return {
    calls: u.calls,
    containerSeconds: u.containerSeconds,
    egressBytes: u.egressBytes,
    callsExcess,
    containerSecondsExcess: secExcess,
    egressBytesExcess: bytesExcess,
    estimatedDueUsd: Math.round(estimatedDueUsd * 10000) / 10000,
    plan: plan.id
  };
}

// 每日容器秒熔断（§5.2 / §9.2 quota #8）：达每日上限 → 拒绝新 provision。
function checkDailyCap(ownerHash, planId) {
  const plan = getPlan(planId);
  const cap = plan.dailyContainerSecondCap;
  if (!Number.isFinite(cap)) return { ok: true, used: 0, limit: cap };
  const day = usage.currentDay();
  const used = usage.ownerDayUsage(ownerHash, day).containerSeconds;
  if (used >= cap) {
    return {
      ok: false,
      code: 'QUOTA_EXCEEDED',
      metric: 'containerSeconds',
      used,
      limit: cap,
      detail: buildExceeded('containerSeconds', used, cap, plan),
      daily: true
    };
  }
  return { ok: true, used, limit: cap };
}

// 记一条配额超限事件（复用既有 events.json 管道，type 前缀 cli_ 区分）。
// 与 spec 模式一致：quota_exceeded 是付费意愿信号。
function appendQuotaEvent(ownerHash, metric, used, limit) {
  try {
    baseStore.appendEvent({
      type: 'quota_exceeded',
      ownerHash,
      serviceId: null,
      src: 'cli',
      meta: { metric, used, limit }
    });
  } catch { /* 事件写入失败不阻塞主流程 */ }
}

module.exports = {
  PRICE_CARD,
  PLANS,
  METRICS,
  RESET_POLICY,
  getPlan,
  limitFor,
  usedFor,
  buildExceeded,
  check,
  toMcpErrorResult,
  record,
  estimateOverage,
  checkDailyCap,
  appendQuotaEvent
};
