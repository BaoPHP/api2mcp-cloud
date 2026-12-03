'use strict';

// 固定窗口限流器：同一 key 在窗口内最多 limit 次。
// 关键：定期清理过期桶 + 硬上限淘汰，避免随机 key 刷量导致 Map 无限增长（内存泄漏 / DoS）。
// 零依赖，纯内存，供事件上报等副作用路径使用。

function createLimiter({ limit = 10, windowMs = 60 * 1000, maxKeys = 5000, now = () => Date.now() } = {}) {
  const buckets = new Map();
  let lastSweep = 0;

  function sweep(t) {
    for (const [k, b] of buckets) {
      if (t - b.start >= windowMs) buckets.delete(k);
    }
    lastSweep = t;
  }

  // 达到硬上限时，淘汰最早的一批桶（按窗口起点排序），保证 Map 有界。
  function evictOldest() {
    const overflow = buckets.size - maxKeys + 1;
    if (overflow <= 0) return;
    const entries = Array.from(buckets.entries())
      .sort((a, b) => a[1].start - b[1].start)
      .slice(0, overflow);
    for (const [k] of entries) buckets.delete(k);
  }

  function allow(key) {
    const t = now();
    // 每隔一个窗口做一次全量清理；不能每次都扫，否则正常请求也 O(n)。
    if (t - lastSweep >= windowMs) sweep(t);
    let b = buckets.get(key);
    if (!b || t - b.start >= windowMs) {
      evictOldest();
      b = { start: t, count: 0 };
      buckets.set(key, b);
    }
    if (b.count >= limit) return false;
    b.count += 1;
    return true;
  }

  return {
    allow,
    // 仅供测试与监控：当前保留的桶数量。
    get size() { return buckets.size; },
    // 仅供测试：手动触发清理。
    sweep
  };
}

module.exports = { createLimiter };
