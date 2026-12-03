#!/usr/bin/env node
'use strict';

// 影子计费（shadow billing）草案：离线测算"如果收费，应收多少"。
// 硬约束：当前无支付通道。本脚本不接入支付 SDK、不生成真实账单、不扣款，
//         也不构成任何付款请求；产物仅供内部决策，不对外宣称已支持付费。
// 纯只读：只读 services.json / stats.json / events.json，唯一写入 shadow-billing.json。
//
// 用法：node scripts/shadow-billing.js
//       A2M_DATA_DIR=/path/to/data node scripts/shadow-billing.js

const fs = require('fs');
const path = require('path');

const DATA_DIR = process.env.A2M_DATA_DIR
  ? path.resolve(process.env.A2M_DATA_DIR)
  : path.join(__dirname, '..', 'data');
const OUT_FILE = path.join(DATA_DIR, 'shadow-billing.json');

// 价格卡片（草案常量；与 docs/COMMERCIAL_RULES.md 保持一致）
const FREE_CALLS_PER_MONTH = 500;
const PRICE_PER_1000_CALLS_USD = 0.01;
const SHORT_PREFIX_LEN = 8;

function readJson(file, fallback) {
  try {
    const val = JSON.parse(fs.readFileSync(file, 'utf8'));
    return val === null || val === undefined ? fallback : val;
  } catch {
    return fallback;
  }
}

function roundUsd(v) {
  return Math.round(v * 1e6) / 1e6; // 保留 6 位小数，避免浮点尾差
}

function monthOf(v) {
  const s = String(v === null || v === undefined ? '' : v);
  return /^\d{4}-\d{2}/.test(s) ? s.slice(0, 7) : '';
}

function prefixOf(ownerHash, len) {
  const hex = ownerHash.startsWith('sha256:') ? ownerHash.slice(7) : ownerHash;
  return 'sha256:' + hex.slice(0, len);
}

function main() {
  const currentMonth = new Date().toISOString().slice(0, 7);

  const services = readJson(path.join(DATA_DIR, 'services.json'), []);
  const stats = readJson(path.join(DATA_DIR, 'stats.json'), {});
  const events = readJson(path.join(DATA_DIR, 'events.json'), []);

  const servicesList = Array.isArray(services) ? services : [];
  const statsObj = (stats && typeof stats === 'object' && !Array.isArray(stats)) ? stats : {};
  const eventsList = Array.isArray(events) ? events : [];

  // stats.json 以 service id 为键，需经 services.json 映射到 owner。
  // 只取 id 与 ownerHash 两个字段，绝不读取 config / apiKeyHash 等敏感字段。
  const ownerById = new Map();
  for (const s of servicesList) {
    if (!s || typeof s !== 'object') continue;
    if (typeof s.ownerHash !== 'string' || !s.ownerHash) continue;
    if (typeof s.id === 'string' && s.id) ownerById.set(s.id, s.ownerHash);
  }

  const byOwner = new Map();
  function bucket(ownerHash) {
    let b = byOwner.get(ownerHash);
    if (!b) {
      b = {
        monthCalls: 0,
        mcpCallsThisMonth: 0,
        hasMcpThisMonth: false,
        quotaExceeded: 0,
        upgradeIntent: 0
      };
      byOwner.set(ownerHash, b);
    }
    return b;
  }

  for (const [id, st] of Object.entries(statsObj)) {
    if (!st || typeof st !== 'object') continue;
    const ownerHash = ownerById.get(id);
    if (!ownerHash) continue; // 无 owner 归属的孤立统计不纳入计费
    const b = bucket(ownerHash);

    // 计费基数：与实际配额闸门 ownerMonthCalls() 一致——只计当月 monthCalls。
    if (monthOf(st.month) === currentMonth) {
      b.monthCalls += Math.max(0, Number(st.monthCalls) || 0);
    }

    // 本月真实 MCP 调用：来自 stats.log 的 source='mcp' 且时间落在当月。
    // 注意 log 每服务仅保留最近 50 条，超出上限时该值为可观测下限（见 priceCard.mcpCallsNote）。
    const log = Array.isArray(st.log) ? st.log : [];
    for (const entry of log) {
      if (!entry || typeof entry !== 'object') continue;
      if (entry.source !== 'mcp' || monthOf(entry.at) !== currentMonth) continue;
      b.mcpCallsThisMonth += 1;
      b.hasMcpThisMonth = true;
    }
    // log 截断兜底：不虚增次数，只确认"本月确实有过 mcp 调用"。
    if (!b.hasMcpThisMonth &&
        (Number(st.bySource && st.bySource.mcp) || 0) > 0 &&
        monthOf(st.lastCallAt) === currentMonth) {
      b.hasMcpThisMonth = true;
    }
  }

  // 事件流按 ownerHash 直接归因；无 ownerHash 的事件无法归属，忽略。
  for (const ev of eventsList) {
    if (!ev || typeof ev !== 'object') continue;
    if (typeof ev.ownerHash !== 'string' || !ev.ownerHash) continue;
    if (ev.type !== 'quota_exceeded' && ev.type !== 'upgrade_intent') continue;
    const b = bucket(ev.ownerHash);
    if (ev.type === 'quota_exceeded') b.quotaExceeded += 1;
    else b.upgradeIntent += 1;
  }

  // 脱敏：只输出短哈希前缀；前缀若撞车则延长并加序号，避免误读为同一工作区。
  const masked = new Map();
  const usedPrefixes = new Map();
  for (const ownerHash of byOwner.keys()) {
    let p = prefixOf(ownerHash, SHORT_PREFIX_LEN);
    const n = (usedPrefixes.get(p) || 0) + 1;
    usedPrefixes.set(p, n);
    if (n > 1) p = prefixOf(ownerHash, Math.min(SHORT_PREFIX_LEN + n * 4, 64)) + '-' + n;
    masked.set(ownerHash, p);
  }

  const owners = [];
  let activeWorkspaces = 0;
  let totalMcpCallsThisMonth = 0;
  let totalExcessCalls = 0;
  let estimatedDueUsd = 0;
  let willingnessSignals = 0;

  for (const [ownerHash, b] of byOwner) {
    const excessCalls = Math.max(0, b.monthCalls - FREE_CALLS_PER_MONTH);
    const due = roundUsd(excessCalls * PRICE_PER_1000_CALLS_USD / 1000);
    const signals = b.quotaExceeded + b.upgradeIntent;

    if (b.hasMcpThisMonth) activeWorkspaces += 1;
    totalMcpCallsThisMonth += b.mcpCallsThisMonth;
    totalExcessCalls += excessCalls;
    estimatedDueUsd = roundUsd(estimatedDueUsd + due);
    willingnessSignals += signals;

    owners.push({
      owner: masked.get(ownerHash),
      mcpCallsThisMonth: b.mcpCallsThisMonth,
      monthCalls: b.monthCalls,
      excessCalls,
      estimatedDueUsd: due,
      quotaExceededEvents: b.quotaExceeded,
      upgradeIntentEvents: b.upgradeIntent
    });
  }

  owners.sort((a, b) =>
    b.estimatedDueUsd - a.estimatedDueUsd ||
    b.mcpCallsThisMonth - a.mcpCallsThisMonth ||
    a.owner.localeCompare(b.owner));

  const report = {
    generatedAt: new Date().toISOString(),
    status: 'shadow-only-not-invoiced',
    disclaimer: '规则草案，不生效：当前无支付通道，本测算仅离线模拟"如果收费应收多少"，不产生账单、不扣款、不构成付款请求。',
    priceCard: {
      currency: 'USD',
      freeCallsPerMonth: FREE_CALLS_PER_MONTH,
      pricePer1000CallsUsd: PRICE_PER_1000_CALLS_USD,
      billingBasis: '按 owner 汇总的当月 monthCalls（与服务端配额闸门一致）；超额 = max(0, monthCalls - 500)',
      mcpCallsNote: "本月 mcp 调用数来自 stats.log（每服务最近 50 条），超出日志上限时为可观测下限",
      activeWorkspaceDefinition: "本月产生 ≥1 次 source='mcp' 调用（含 log 截断兜底）的 ownerHash"
    },
    summary: {
      activeWorkspaces,
      totalMcpCallsThisMonth,
      totalExcessCalls,
      estimatedDueUsd,
      willingnessSignals
    },
    owners
  };

  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(OUT_FILE, JSON.stringify(report, null, 2) + '\n', 'utf8');

  console.log('影子计费测算已生成（草案，不生效）：' + OUT_FILE);
  console.log(`  有效工作区 ${activeWorkspaces} | 本月 MCP 调用 ${totalMcpCallsThisMonth} | ` +
    `超额调用 ${totalExcessCalls} | 估算应收 $${estimatedDueUsd.toFixed(6)} | ` +
    `付费意愿信号 ${willingnessSignals}`);
  console.log('  提示：无支付通道，本测算不产生真实账单或扣款。');
}

try {
  main();
} catch (e) {
  process.stderr.write('[shadow-billing] 测算失败：' + (e && e.message ? e.message : String(e)) + '\n');
  process.exit(1);
}
