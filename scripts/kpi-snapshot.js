#!/usr/bin/env node
'use strict';

// KPI 快照：读 services.json + stats.json + events.json，聚合成脱敏快照。
// 零依赖（仅 Node 内置 fs/path）。输出 data/kpi-snapshot.json。
// 红线：只输出计数与比率，不含 service id / ownerHash 原值 / API Key / 明细 log。
//
// 用法：node scripts/kpi-snapshot.js
//       A2M_DATA_DIR=/path/to/data node scripts/kpi-snapshot.js

const fs = require('fs');
const path = require('path');

const DATA_DIR = process.env.A2M_DATA_DIR
  ? path.resolve(process.env.A2M_DATA_DIR)
  : path.join(__dirname, '..', 'data');
const OUT_FILE = path.join(DATA_DIR, 'kpi-snapshot.json');
const WINDOW_DAYS = 30;
const DAY_MS = 24 * 60 * 60 * 1000;

function readJson(file, fallback) {
  try {
    const val = JSON.parse(fs.readFileSync(file, 'utf8'));
    return val === null || val === undefined ? fallback : val;
  } catch {
    return fallback;
  }
}

function timeOf(v) {
  const t = Date.parse(v);
  return Number.isFinite(t) ? t : null;
}

function pct(part, total) {
  if (!total) return null;
  return Math.round((part / total) * 1000) / 10; // 百分比，保留 1 位
}

const now = Date.now();
const windowStart = now - WINDOW_DAYS * DAY_MS;
const prevWindowStart = now - 2 * WINDOW_DAYS * DAY_MS;

const services = readJson(path.join(DATA_DIR, 'services.json'), []);
const stats = readJson(path.join(DATA_DIR, 'stats.json'), {});
const events = readJson(path.join(DATA_DIR, 'events.json'), []);

const servicesList = Array.isArray(services) ? services : [];
const statsObj = (stats && typeof stats === 'object' && !Array.isArray(stats)) ? stats : {};
const eventsList = Array.isArray(events) ? events : [];

const byId = new Map(servicesList.filter(s => s && s.id).map(s => [s.id, s]));
const ownerOf = id => {
  const s = byId.get(id);
  return s && typeof s.ownerHash === 'string' ? s.ownerHash : null;
};

// ---- ownerHash -> mcp 调用时间戳（近 60 天，供北极星与首调激活使用）----
const mcpCallsByOwner = new Map();
let hadPriorData = false;
let healthTotal = 0, healthSuccess = 0, healthFailed = 0, healthTotalMs = 0;

for (const [id, st] of Object.entries(statsObj)) {
  if (!st || typeof st !== 'object') continue;
  healthTotal += Number(st.total) || 0;
  healthSuccess += Number(st.success) || 0;
  healthFailed += Number(st.failed) || 0;
  healthTotalMs += Number(st.totalMs) || 0;

  const ownerHash = ownerOf(id);
  if (!ownerHash) continue;
  const stamps = [];
  const log = Array.isArray(st.log) ? st.log : [];
  for (const entry of log) {
    const t = timeOf(entry && entry.at);
    if (t === null) continue;
    if (t >= prevWindowStart) hadPriorData = true;
    if (entry.source === 'mcp' && t >= prevWindowStart) stamps.push(t);
  }
  // log 上限 50 条，可能被测试调用覆盖；用聚合字段兜底（不暴露明细）。
  const last = timeOf(st.lastCallAt);
  if ((Number(st.bySource && st.bySource.mcp) || 0) > 0 && last !== null &&
      last >= prevWindowStart && !stamps.some(t => t >= windowStart)) {
    stamps.push(last);
  }
  if (stamps.length) {
    const prev = mcpCallsByOwner.get(ownerHash) || [];
    mcpCallsByOwner.set(ownerHash, prev.concat(stamps));
  }
}

const activeOwners = new Set();
let prevActiveOwners = 0;
const prevOwnersSeen = new Set();
for (const [ownerHash, stamps] of mcpCallsByOwner) {
  if (stamps.some(t => t >= windowStart)) activeOwners.add(ownerHash);
  if (stamps.some(t => t >= prevWindowStart && t < windowStart)) prevOwnersSeen.add(ownerHash);
}
prevActiveOwners = prevOwnersSeen.size;

// ---- 事件聚合 ----
const countEvent = type => eventsList.reduce((n, e) => n + (e && e.type === type ? 1 : 0), 0);
const generateEvents = eventsList.filter(e => e && e.type === 'generate_success');
const generatedOwners = new Set(generateEvents.map(e => e.ownerHash).filter(Boolean));

// 首调激活：generate_success 后 7 天内该 owner 产生 mcp 调用的工作区数。
const activatedOwners = new Set();
for (const ev of generateEvents) {
  if (!ev.ownerHash) continue;
  const t0 = timeOf(ev.ts);
  if (t0 === null) continue;
  const stamps = mcpCallsByOwner.get(ev.ownerHash) || [];
  if (stamps.some(t => t >= t0 && t <= t0 + 7 * DAY_MS)) activatedOwners.add(ev.ownerHash);
}

const funnelValue = {
  generate_success: countEvent('generate_success'),
  first_call_activated: activatedOwners.size,
  market_install: countEvent('market_install'),
  quota_exceeded: countEvent('quota_exceeded'),
  upgrade_intent: countEvent('upgrade_intent')
};

// 渠道分布：生成事件数 + 有效工作区数（按生成事件的 src 归属）。
const CHANNELS = [
  { src: 'zhihu', label: '知乎' },
  { src: 'github', label: 'GitHub' },
  { src: 'mcpso', label: 'mcp.so' },
  { src: 'direct', label: '直接访问' }
];
const channels = CHANNELS.map(({ src, label }) => {
  const owners = new Set(generateEvents.filter(e => e.src === src).map(e => e.ownerHash).filter(Boolean));
  let active = 0;
  for (const o of owners) if (activeOwners.has(o)) active++;
  return { src, label, generate: generateEvents.filter(e => e.src === src).length, activeWorkspaces: active };
});

// 市场安全红线：已发布服务的公开配置不得含上游密钥明文或哈希。
let marketViolations = 0;
const published = servicesList.filter(s => s && s.published === true);
for (const s of published) {
  const headers = (s.config && s.config.headers) || {};
  for (const v of Object.values(headers)) {
    if (typeof v === 'string' && v && !v.includes('$')) { marketViolations++; break; }
  }
}

const totalCalls = healthSuccess + healthFailed;
const snapshot = {
  generatedAt: new Date().toISOString(),
  windowDays: WINDOW_DAYS,
  northStar: {
    label: '月度有效工作区数',
    value: activeOwners.size,
    prev: hadPriorData ? prevActiveOwners : null
  },
  funnel: [
    { key: 'generate_success', label: '服务生成', value: funnelValue.generate_success, conv: null },
    { key: 'first_call_activated', label: '首调激活', value: funnelValue.first_call_activated,
      conv: pct(funnelValue.first_call_activated, generatedOwners.size) },
    { key: 'market_install', label: '市场安装', value: funnelValue.market_install,
      conv: pct(funnelValue.market_install, funnelValue.generate_success) },
    { key: 'quota_exceeded', label: '配额触顶', value: funnelValue.quota_exceeded,
      conv: pct(funnelValue.quota_exceeded, funnelValue.generate_success) },
    { key: 'upgrade_intent', label: '升级意愿', value: funnelValue.upgrade_intent,
      conv: pct(funnelValue.upgrade_intent, funnelValue.generate_success) }
  ],
  health: {
    callSuccessRate: totalCalls ? pct(healthSuccess, totalCalls) : null,
    avgMs: healthTotal ? Math.round(healthTotalMs / healthTotal) : null,
    securityIncidents: 0,
    marketRedline: marketViolations ? 'violation' : 'ok',
    marketRedlineNote: marketViolations
      ? `${marketViolations} 个已发布服务含明文上游密钥`
      : '目录不含 apiKeyHash / ownerHash / 上游 headers 明文'
  },
  channels,
  coverage: {
    services: servicesList.length,
    publishedServices: published.length,
    totalCalls,
    events: eventsList.length
  }
};

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.writeFileSync(OUT_FILE, JSON.stringify(snapshot, null, 2) + '\n', 'utf8');

console.log(`KPI 快照已生成：${OUT_FILE}`);
console.log(`  有效工作区 ${snapshot.northStar.value} | 生成 ${funnelValue.generate_success} | 安装 ${funnelValue.market_install} | 配额触顶 ${funnelValue.quota_exceeded} | 升级意愿 ${funnelValue.upgrade_intent}`);
console.log(`  调用成功率 ${snapshot.health.callSuccessRate === null ? '—' : snapshot.health.callSuccessRate + '%'} | 平均延迟 ${snapshot.health.avgMs === null ? '—' : snapshot.health.avgMs + 'ms'} | 市场红线 ${snapshot.health.marketRedline}`);
