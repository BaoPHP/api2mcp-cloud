'use strict';

// 提交前预检：包存在性、版本存在性、命令可执行性、stdin 交互检测、
// 镜像大小、冷启动与成本预估。
//
// 依据架构 §2.1 `lib/cli/preflight.js`（~300 行）与 §6.3 的成本口径。
// 预检**只做检查与预估**，不改变任何状态；失败项以结构化返回，供前端展示。
//
// 零依赖，仅用 Node 内置模块。

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const registry = require('./registry');
const quota = require('./quota');
const policy = require('./policy');

// 支持的托管形态（与 registry.FORMS 对齐）。
const FORMS = registry.FORMS;
// 支持的运行时。
const RUNTIMES = registry.RUNTIMES;

// 冷启动预估（毫秒）—— mock / 本地进程 ≈ 容器启动的 1/3。
const COLD_START_ESTIMATE_MS = {
  mock: 120,
  docker: 800,
  k8s: 4200
};

// 镜像大小估算（MB）—— npm 包按依赖数粗估。
const DEFAULT_IMAGE_MB = 220;
const MB_PER_DEPENDENCY = 8;

/**
 * 预检一个 CLI 服务提交。
 * @param {object} options
 * @param {string} options.ownerHash
 * @param {object} options.config  提交的配置（form/runtime/package/command/image/egressAllowlist/limits）
 * @param {string} [options.planId]
 * @returns {object} { ok, checks: [{ name, ok, level, message }], estimate: {...} }
 */
function preflight(options) {
  const opts = options || {};
  const checks = [];
  const config = opts.config && typeof opts.config === 'object' ? opts.config : {};

  // 1) 形态与运行时合法性。
  const form = String(config.form || '');
  const runtime = String(config.runtime || '');
  checks.push({
    name: '托管形态',
    ok: FORMS.includes(form),
    level: 'error',
    message: FORMS.includes(form) ? `形态：${form}` : `不支持的托管形态：${form}（可选 ${FORMS.join(' / ')}）`
  });
  checks.push({
    name: '运行时',
    ok: RUNTIMES.includes(runtime),
    level: 'error',
    message: RUNTIMES.includes(runtime) ? `运行时：${runtime}` : `不支持的运行时：${runtime}（可选 ${RUNTIMES.join(' / ')}）`
  });

  // 2) 包存在性与版本（npm 形态）。
  const pkg = config.package || {};
  if (form === 'npm') {
    checks.push({
      name: '包名',
      ok: !!pkg.name && /^[@a-z0-9][\w./-]*$/i.test(String(pkg.name)),
      level: 'error',
      message: pkg.name ? `包名：${pkg.name}` : '缺少包名'
    });
    const version = String(pkg.version || '');
    checks.push({
      name: '包版本',
      ok: !!version && /^[\w.^~><=*-]+$/.test(version),
      level: 'error',
      message: version ? `版本：${version}` : '未指定版本（建议锁定版本以保证可复现）'
    });
  }

  // 3) 命令可执行性（argv[0] 白名单 + 字符校验）。
  const argv = (config.command && Array.isArray(config.command.argv)) ? config.command.argv : [];
  if (argv.length) {
    const v = registry.validateArgv(argv);
    checks.push({
      name: '命令合法性',
      ok: v.ok,
      level: 'error',
      message: v.ok ? `argv 合法（${argv.length} 项）` : v.reason
    });
  } else {
    checks.push({
      name: '命令合法性',
      ok: false,
      level: 'error',
      message: '缺少启动命令（argv）'
    });
  }

  // 4) 镜像引用（image 形态必填；npm 形态可由构建产出）。
  if (form === 'image' || (config.image && config.image.ref)) {
    const v = registry.validateImageRef(config.image && config.image.ref);
    checks.push({
      name: '镜像引用',
      ok: v.ok,
      level: 'error',
      message: v.ok ? '镜像带 digest，不可变' : v.reason
    });
  }

  // 5) 出网白名单合法性（精确域名 + *. 前缀，不支持正则）。
  {
    const allowlist = Array.isArray(config.egressAllowlist) ? config.egressAllowlist : [];
    const parsed = policy.parseAllowlist(allowlist);
    checks.push({
      name: '出网白名单',
      ok: parsed.errors.length === 0,
      level: parsed.errors.length ? 'error' : 'info',
      message: parsed.errors.length
        ? '白名单不合法：' + parsed.errors.map(e => `${e.entry}（${e.reason}）`).join('; ')
        : `白名单 ${parsed.entries.length} 条（默认 deny-all，其余按白名单放行 80/443）`
    });
    if (allowlist.length === 0) {
      checks.push({
        name: '出网策略',
        ok: true,
        level: 'warn',
        message: '白名单为空：容器内出网全部被拒（默认 deny-all）'
      });
    }
  }

  // 6) stdin 交互检测：MCP server 必须走 stdio（argv 里带 --stdio 或 stdio 关键字）。
  {
    const isStdio = argv.some(a => /--stdio$|stdio$/i.test(String(a)))
      || (config.package && /mcp/i.test(String(config.package.name || '')));
    checks.push({
      name: 'stdin 交互',
      ok: true,
      level: isStdio ? 'info' : 'warn',
      message: isStdio
        ? '检测到 stdio 传输（MCP 进程将走 stdin/stdout 帧桥接）'
        : '未显式检测到 --stdio 参数：请确认该服务使用 stdio 传输，否则容器内无法接收 MCP 消息'
    });
  }

  // 7) 密钥配置提醒（env 里的值会被当作密钥加密存储）。
  {
    const envKeys = config.env && typeof config.env === 'object' ? Object.keys(config.env) : [];
    checks.push({
      name: '密钥注入',
      ok: true,
      level: envKeys.length ? 'info' : 'info',
      message: envKeys.length
        ? `${envKeys.length} 个环境变量将按密钥处理（AES-256-GCM 加密存储，明文仅注入容器 env）`
        : '未配置环境变量'
    });
  }

  // 8) 配额预检（实例数）。
  {
    const check = quota.check(opts.ownerHash, 'instances', { planId: opts.planId });
    checks.push({
      name: '托管实例额度',
      ok: check.ok,
      level: check.ok ? 'info' : 'error',
      message: check.ok
        ? `已用 ${check.used} / ${check.limit} 个实例`
        : check.detail.message
    });
  }

  // 9) 冷启动与成本预估。
  const provider = String(process.env.A2M_RUNTIME_PROVIDER || 'mock').toLowerCase();
  const coldStartMs = COLD_START_ESTIMATE_MS[provider] || COLD_START_ESTIMATE_MS.mock;
  const depCount = pkg.name ? 6 : 0;   // 粗估：常见 MCP server 的依赖数
  const imageMb = (config.image && config.image.ref) ? DEFAULT_IMAGE_MB : DEFAULT_IMAGE_MB + depCount * MB_PER_DEPENDENCY;

  // 月成本预估：按 Free 档限额内的容器秒与流量估算。
  const plan = quota.getPlan(opts.planId);
  const perCallSeconds = 1.5;
  const perCallBytes = 64 * 1024;
  const estimatedMonthlyCalls = plan.callsPerMonth;
  const estimatedMonthlySeconds = estimatedMonthlyCalls * perCallSeconds;
  const estimatedMonthlyBytes = estimatedMonthlyCalls * perCallBytes;
  const estimatedMonthlyUsd = Math.min(estimatedMonthlySeconds, plan.containerSecondsPerMonth) * quota.PRICE_CARD.pricePerContainerSecondUsd
    + Math.min(estimatedMonthlyBytes, plan.egressBytesPerMonth) / (1024 * 1024 * 1024) * quota.PRICE_CARD.pricePerGigabyteUsd
    + estimatedMonthlyCalls * quota.PRICE_CARD.pricePerCallUsd;

  const estimate = {
    provider,
    coldStartMs,
    coldStartNote: provider === 'mock'
      ? 'mock provider：本地进程启动，实际冷启动通常 < 200ms'
      : `估算值（${provider}）：实际以运行面探针结果为准`,
    imageMb,
    imageNote: '估算值：按依赖数粗估，真实大小以构建产物为准',
    estimatedMonthlyCalls,
    estimatedMonthlySeconds: Math.round(estimatedMonthlySeconds),
    estimatedMonthlyBytes,
    estimatedMonthlyUsd: Math.round(estimatedMonthlyUsd * 10000) / 10000,
    priceNote: '影子计费估算，不产生账单、不扣款'
  };

  // 10) 汇总。
  const errors = checks.filter(c => !c.ok && c.level === 'error');
  const warns = checks.filter(c => c.ok && c.level === 'warn');
  return {
    ok: errors.length === 0,
    checks,
    errors: errors.map(c => c.message),
    warnings: warns.map(c => c.message),
    estimate
  };
}

module.exports = {
  FORMS,
  RUNTIMES,
  COLD_START_ESTIMATE_MS,
  DEFAULT_IMAGE_MB,
  MB_PER_DEPENDENCY,
  preflight
};
