// 限流器测试：验证窗口内限流、过期桶清理、硬上限淘汰（防内存泄漏 / DoS）。
// 零依赖，node test/rate-limit.js 直接运行。

'use strict';

const path = require('node:path');
const { createLimiter } = require(path.join(__dirname, '..', 'lib', 'rate-limit.js'));

let pass = 0, fail = 0;
function ok(name, cond, detail) {
  if (cond) { pass++; console.log('PASS ' + name); }
  else { fail++; console.log('FAIL ' + name + (detail !== undefined ? ' | ' + detail : '')); }
}

function main() {
  // 1) 窗口内限流：前 limit 次通过，第 limit+1 次拒绝
  {
    let t = 1000;
    const lim = createLimiter({ limit: 3, windowMs: 1000, now: () => t });
    ok('窗口内第 1 次通过', lim.allow('a') === true);
    ok('窗口内第 2 次通过', lim.allow('a') === true);
    ok('窗口内第 3 次通过', lim.allow('a') === true);
    ok('第 4 次被限流', lim.allow('a') === false);
    ok('不同 key 不受影响', lim.allow('b') === true);
  }

  // 2) 窗口过期后自动重置计数
  {
    let t = 1000;
    const lim = createLimiter({ limit: 2, windowMs: 1000, now: () => t });
    lim.allow('a'); lim.allow('a');
    ok('窗口内耗尽后拒绝', lim.allow('a') === false);
    t += 1001; // 跨过窗口
    ok('新窗口重置后可再次通过', lim.allow('a') === true);
  }

  // 3) 过期桶被清理（核心修复）：时间推进后 Map 不再无限增长
  {
    let t = 1000;
    const lim = createLimiter({ limit: 10, windowMs: 1000, now: () => t });
    for (let i = 0; i < 100; i++) lim.allow('key-' + i);
    ok('100 个不同 key 保留 100 个桶', lim.size === 100, lim.size);
    t += 1001;
    lim.allow('trigger'); // 触发 sweep
    ok('过期后桶被清理（size 归零）', lim.size === 1, lim.size);
  }

  // 4) 硬上限淘汰：短时间内海量随机 key 不会撑爆内存
  {
    let t = 1000;
    const lim = createLimiter({ limit: 5, windowMs: 60000, maxKeys: 50, now: () => t });
    for (let i = 0; i < 1000; i++) lim.allow('spam-' + i);
    ok('桶数量被硬上限约束 <= 50', lim.size <= 50, lim.size);
    ok('硬上限下服务仍可用（新 key 可进入）', lim.allow('fresh') === true);
  }

  // 5) 边界：maxKeys=1 的极端配置不崩
  {
    let t = 1000;
    const lim = createLimiter({ limit: 1, windowMs: 5000, maxKeys: 1, now: () => t });
    for (let i = 0; i < 10; i++) lim.allow('k' + i);
    ok('maxKeys=1 时 size 不超 1', lim.size <= 1, lim.size);
  }

  console.log('\n=== ' + pass + '/' + (pass + fail) + ' PASS ===');
  process.exit(fail ? 1 : 0);
}

main();
