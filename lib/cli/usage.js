'use strict';

// CLI 用量聚合与月桶。
// 依据《架构设计》§6.1 / §2.3.2：
//   - 三个采集口径：调用次数（控制面，权威）、容器秒（运行面）、出网流量（运行面）；
//   - **控制面只做聚合与判定，不做采集**；
//   - 月桶键 = `ownerHash:YYYY-MM`，跨月天然重置（与既有 stats.month 语义一致）；
//   - 桶内三维：owner × 月 × 指标，并按 **服务** 与 **日** 两个维度细分。
// 零依赖，仅用 Node 内置模块。

const cliStore = require('./store');

// 当前月份（YYYY-MM）。跨月时新桶自动创建，旧桶保留（只保留最近 3 个月）。
function currentMonth(now) {
  const d = now ? new Date(now) : new Date();
  return d.toISOString().slice(0, 7);
}

// 当前日期（YYYY-MM-DD）。
function currentDay(now) {
  const d = now ? new Date(now) : new Date();
  return d.toISOString().slice(0, 10);
}

// 空桶。
function emptyBucket(ownerHash, month) {
  return {
    ownerHash,
    month,
    calls: 0,
    containerSeconds: 0,
    egressBytes: 0,
    byServer: {},
    byDay: {},
    updatedAt: new Date().toISOString()
  };
}

// 空的三元用量。
function emptyUsage() {
  return { calls: 0, containerSeconds: 0, egressBytes: 0 };
}

// 把一个用量增量加到某个维度对象上（calls / containerSeconds / egressBytes）。
function addUsage(target, delta) {
  if (!target) return;
  if (Number.isFinite(delta.calls)) target.calls = (target.calls || 0) + delta.calls;
  if (Number.isFinite(delta.containerSeconds)) target.containerSeconds = (target.containerSeconds || 0) + delta.containerSeconds;
  if (Number.isFinite(delta.egressBytes)) target.egressBytes = (target.egressBytes || 0) + delta.egressBytes;
  return target;
}

// 桶键。
function bucketKey(ownerHash, month) {
  return `${ownerHash}:${month}`;
}

// 取（并在缺失时创建）owner 的月桶。返回可写的桶对象引用（内部使用）。
function getBucket(usageMap, ownerHash, month) {
  const key = bucketKey(ownerHash, month);
  if (!usageMap[key]) {
    usageMap[key] = emptyBucket(ownerHash, month);
  }
  const b = usageMap[key];
  if (!b.byServer || typeof b.byServer !== 'object') b.byServer = {};
  if (!b.byDay || typeof b.byDay !== 'object') b.byDay = {};
  return b;
}

// 记录一次工具调用。控制面是调用次数的唯一权威采集点（§6.1）。
// 失败调用也计入（沿用既有 spec 模式 recordCall 语义：失败也计入）。
// 返回更新后的桶。
function recordCall(ownerHash, serverId, tool, isError, elapsedMs, now) {
  if (!ownerHash) return null;
  const month = currentMonth(now);
  const day = currentDay(now);
  const res = cliStore.mutateUsage(map => {
    const b = getBucket(map, ownerHash, month);
    b.calls = (b.calls || 0) + 1;
    if (!b.byServer[serverId]) b.byServer[serverId] = emptyUsage();
    b.byServer[serverId].calls = (b.byServer[serverId].calls || 0) + 1;
    if (!b.byDay[day]) b.byDay[day] = emptyUsage();
    b.byDay[day].calls = (b.byDay[day].calls || 0) + 1;
    b.updatedAt = new Date().toISOString();
    return map;
  });
  return res.ok ? getBucket(cliStore.readUsage(), ownerHash, month) : null;
}

// 应用运行面上报的容器秒 / 出网流量。
// **幂等聚合**：运行面上报的是**累计值**，因此按 instanceId 取 max 覆盖，
// 避免重复上报导致重复计费（§3.7 控制面处理规则）。
// lastSeen 记录每个实例已计到的累计值（存于 usage 桶的 instanceCursors）。
function applyRuntimeUsage(instanceId, serverId, ownerHash, cumulative, now) {
  if (!ownerHash) return null;
  const month = currentMonth(now);
  const day = currentDay(now);
  const res = cliStore.mutateUsage(map => {
    const b = getBucket(map, ownerHash, month);
    if (!b.instanceCursors || typeof b.instanceCursors !== 'object') b.instanceCursors = {};
    const prev = b.instanceCursors[instanceId] || { containerSeconds: 0, egressBytes: 0 };
    const nextSec = Math.max(prev.containerSeconds, Number(cumulative.containerSeconds) || 0);
    const nextBytes = Math.max(prev.egressBytes, Number(cumulative.egressBytes) || 0);
    const dSec = nextSec - (prev.containerSeconds || 0);
    const dBytes = nextBytes - (prev.egressBytes || 0);
    // 累计值下降（运行面重启）→ 视为新起点，按增量 0 处理，不倒扣。
    b.containerSeconds = (b.containerSeconds || 0) + Math.max(0, dSec);
    b.egressBytes = (b.egressBytes || 0) + Math.max(0, dBytes);
    if (!b.byServer[serverId]) b.byServer[serverId] = emptyUsage();
    b.byServer[serverId].containerSeconds = (b.byServer[serverId].containerSeconds || 0) + Math.max(0, dSec);
    b.byServer[serverId].egressBytes = (b.byServer[serverId].egressBytes || 0) + Math.max(0, dBytes);
    if (!b.byDay[day]) b.byDay[day] = emptyUsage();
    b.byDay[day].containerSeconds = (b.byDay[day].containerSeconds || 0) + Math.max(0, dSec);
    b.byDay[day].egressBytes = (b.byDay[day].egressBytes || 0) + Math.max(0, dBytes);
    b.instanceCursors[instanceId] = { containerSeconds: nextSec, egressBytes: nextBytes };
    b.updatedAt = new Date().toISOString();
    return map;
  });
  return res.ok ? getBucket(cliStore.readUsage(), ownerHash, month) : null;
}

// 读取 owner 的月用量（三元）。month 缺省为当前月。
function ownerMonthUsage(ownerHash, month) {
  if (!ownerHash) return emptyUsage();
  const m = month || currentMonth();
  const map = cliStore.readUsage();
  const b = map[bucketKey(ownerHash, m)];
  if (!b) return emptyUsage();
  return {
    calls: b.calls || 0,
    containerSeconds: b.containerSeconds || 0,
    egressBytes: b.egressBytes || 0
  };
}

// 读取 owner 的日用量（三元）。用于每日容器秒熔断。
function ownerDayUsage(ownerHash, day) {
  if (!ownerHash) return emptyUsage();
  const d = day || currentDay();
  const map = cliStore.readUsage();
  const b = map[bucketKey(ownerHash, currentMonth())];
  if (!b || !b.byDay || !b.byDay[d]) return emptyUsage();
  const dayBucket = b.byDay[d];
  return {
    calls: dayBucket.calls || 0,
    containerSeconds: dayBucket.containerSeconds || 0,
    egressBytes: dayBucket.egressBytes || 0
  };
}

// 读取某服务的月用量（三元）。
function serverMonthUsage(ownerHash, serverId, month) {
  const map = cliStore.readUsage();
  const b = map[bucketKey(ownerHash, month || currentMonth())];
  if (!b || !b.byServer || !b.byServer[serverId]) {
    return emptyUsage();
  }
  const s = b.byServer[serverId];
  return {
    calls: s.calls || 0,
    containerSeconds: s.containerSeconds || 0,
    egressBytes: s.egressBytes || 0
  };
}

// 列出 owner 的全部月桶（用于账单视图）。
function ownerBuckets(ownerHash) {
  if (!ownerHash) return [];
  const map = cliStore.readUsage();
  const prefix = ownerHash + ':';
  return Object.keys(map)
    .filter(k => k.startsWith(prefix))
    .map(k => map[k])
    .sort((a, b) => (a.month < b.month ? 1 : (a.month > b.month ? -1 : 0)));
}

// 清理超过保留期的月桶（只保留最近 N 个月，默认 3）。
function pruneBuckets(ownerHash, keepMonths) {
  const keep = Number.isInteger(keepMonths) && keepMonths > 0 ? keepMonths : 3;
  const cutoff = currentMonth();
  const res = cliStore.mutateUsage(map => {
    for (const k of Object.keys(map)) {
      if (!k.startsWith(ownerHash + ':')) continue;
      const b = map[k];
      // 保留最近 keep 个月（含当月）：以月份字符串比较即可。
      if (b.month && monthsBetween(b.month, cutoff) >= keep) delete map[k];
    }
    return map;
  });
  return res.ok;
}

// 两个月份字符串之间的月数差（b >= a 时为正）。
function monthsBetween(a, b) {
  const [ay, am] = String(a).split('-').map(Number);
  const [by, bm] = String(b).split('-').map(Number);
  if (!ay || !am || !by || !bm) return 0;
  return (by - ay) * 12 + (bm - am);
}

module.exports = {
  currentMonth,
  currentDay,
  emptyBucket,
  emptyUsage,
  addUsage,
  bucketKey,
  getBucket,
  recordCall,
  applyRuntimeUsage,
  ownerMonthUsage,
  ownerDayUsage,
  serverMonthUsage,
  ownerBuckets,
  pruneBuckets,
  monthsBetween
};
