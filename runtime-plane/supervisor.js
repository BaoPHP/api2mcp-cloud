'use strict';

// 运行面 supervisor：spawn 用户进程 → stdio 帧桥接 → 超时/大小限制 → 优雅停机。
//
// 这是**运行面**里唯一允许 spawn 用户进程的地方（控制面永远不 spawn）。
// 关键设计（对齐架构 §4.2 / §4.5 / §4.6）：
//   - stdout 独占用于协议：逐字节缓冲 → 换行分帧 → JSON-RPC 校验；
//   - stderr 单独收集到日志通道（tail 保留最后 N 字节），**绝不与 stdout 混流**；
//   - 写入 stdin 时用**单次 write()** 写入 `json + "\n"`，保证一次原子写入；
//   - pending 按 JSON-RPC `id` 配对，乱序响应允许；
//   - 未知 id 的响应丢弃（记 ORPHAN_RESPONSE），不崩溃；
//   - 单次调用超时 → reject(INVOKE_TIMEOUT)，**但超时调用仍计入用量**（进程确实在耗算力）；
//   - 优雅停机：SIGTERM → 等待 graceSec → SIGKILL；
//   - 单帧上限 4MB（复用 vendored frames.js 的 MAX_MESSAGE_BYTES）。
//
// 零依赖，仅用 Node 内置模块。

const { spawn } = require('node:child_process');
const path = require('node:path');
const frames = require('./frames.js');

// stderr 尾部保留字节数（契约 §3.6：单条 text 截断 4KB；此处保留更长便于排障）。
const STDERR_TAIL_BYTES = 16 * 1024;

// 默认调用超时（ms）。
const DEFAULT_CALL_TIMEOUT_MS = 30000;

// 优雅停机默认宽限期（秒）。
const DEFAULT_GRACE_SEC = 10;

// 单个用户进程的 supervisor。
class Supervisor {
  /**
   * @param {object} options
   * @param {string[]} options.argv      用户进程 argv（已由调用方验签）
   * @param {object} options.env         环境变量（含密钥明文，仅注入进程 env）
   * @param {string} [options.cwd]        工作目录
   * @param {number} [options.callTimeoutMs]
   * @param {number} [options.graceSec]
   * @param {number} [options.maxBytes]   单帧上限
   */
  constructor(options) {
    const opts = options || {};
    this.argv = Array.isArray(opts.argv) ? opts.argv.map(String) : [];
    this.env = opts.env && typeof opts.env === 'object' ? opts.env : {};
    this.cwd = opts.cwd || process.cwd();
    this.callTimeoutMs = Number(opts.callTimeoutMs) > 0 ? Number(opts.callTimeoutMs) : DEFAULT_CALL_TIMEOUT_MS;
    this.graceSec = Number(opts.graceSec) >= 0 ? Number(opts.graceSec) : DEFAULT_GRACE_SEC;
    this.maxBytes = Number(opts.maxBytes) > 0 ? Number(opts.maxBytes) : frames.MAX_MESSAGE_BYTES;

    this.proc = null;
    this.decoder = frames.createFrameDecoder({ maxBytes: this.maxBytes });
    /** @type {Map<string, {resolve: Function, reject: Function, timer: any, startedAt: number}>} */
    this.pending = new Map();
    this.stderrChunks = [];
    this.stderrBytes = 0;
    this.exited = false;
    this.exitCode = null;
    this.exitSignal = null;
    this.failClass = null;
    this.startedAt = null;
    this.lastActiveAt = null;
    this.callCount = 0;
    this.protocolViolations = 0;
    this.orphanResponses = 0;
    this.frameTooLarge = 0;
    this.listeners = { exit: [], stderr: [] };
  }

  // 启动用户进程。
  start() {
    if (this.proc) return this;
    if (!this.argv.length) throw new Error('argv 为空，拒绝启动用户进程');
    // 安全：不继承 shell（避免注入）、不分配 TTY、管道分离。
    this.proc = spawn(this.argv[0], this.argv.slice(1), {
      cwd: this.cwd,
      env: Object.assign({}, process.env, this.env),
      stdio: ['pipe', 'pipe', 'pipe'],
      shell: false,
      windowsHide: true
    });
    this.startedAt = Date.now();
    this.lastActiveAt = this.startedAt;

    this.proc.stdout.on('data', (chunk) => this._onStdout(chunk));
    this.proc.stderr.on('data', (chunk) => this._onStderr(chunk));
    this.proc.on('error', (err) => {
      this.failClass = 'SPAWN_FAILED';
      this._rejectAllPending(err);
      this._emit('exit');
    });
    this.proc.on('exit', (code, signal) => {
      this.exited = true;
      this.exitCode = code;
      this.exitSignal = signal;
      if (!this.failClass) this.failClass = code === 0 ? null : 'EXITED';
      this._rejectAllPending(new Error(`用户进程已退出（code=${code} signal=${signal}）`));
      this._emit('exit');
    });
    return this;
  }

  // stdout：逐字节缓冲 → 分帧 → JSON-RPC 校验 → 按 id 配对。
  _onStdout(chunk) {
    const result = this.decoder.push(chunk);
    for (const err of result.errors || []) {
      if (err.code === frames.ERR_FRAME_TOO_LARGE) this.frameTooLarge++;
      else this.protocolViolations++;
      this._emit('stderr', { protocolError: err });
    }
    for (const raw of result.frames) {
      let msg;
      try { msg = JSON.parse(raw); }
      catch { this.protocolViolations++; continue; }
      this._dispatch(msg);
    }
  }

  // stderr：收集到 tail（不与 stdout 混流）。
  _onStderr(chunk) {
    this.stderrChunks.push(chunk);
    this.stderrBytes += chunk.length;
    while (this.stderrBytes > STDERR_TAIL_BYTES && this.stderrChunks.length > 1) {
      const dropped = this.stderrChunks.shift();
      this.stderrBytes -= dropped.length;
    }
    this._emit('stderr', { text: chunk.toString('utf8') });
  }

  // 按 JSON-RPC id 配对响应。
  _dispatch(msg) {
    if (!msg || typeof msg !== 'object') return;
    const id = msg.id;
    if (id === undefined || id === null) {
      // 通知（无 id）：用户进程不该向控制面发通知，忽略。
      return;
    }
    const key = String(id);
    const entry = this.pending.get(key);
    if (!entry) {
      // 未知 id 的响应：丢弃，不崩溃（架构 §4.5「ORPHAN_RESPONSE」）。
      this.orphanResponses++;
      return;
    }
    this.pending.delete(key);
    if (entry.timer) clearTimeout(entry.timer);
    this.lastActiveAt = Date.now();
    entry.resolve(msg);
  }

  _rejectAllPending(err) {
    for (const [, entry] of this.pending) {
      if (entry.timer) clearTimeout(entry.timer);
      entry.reject(err);
    }
    this.pending.clear();
  }

  _emit(name, payload) {
    const list = this.listeners[name] || [];
    for (const fn of list) {
      try { fn(payload); } catch { /* 监听器异常不影响主流程 */ }
    }
  }

  on(event, fn) {
    if (!this.listeners[event]) this.listeners[event] = [];
    this.listeners[event].push(fn);
    return this;
  }

  // 发送一次 JSON-RPC 请求并等待响应。
  // 返回 { rpc } 或抛错（超时 / 进程退出）。
  invoke(rpc, timeoutMs) {
    if (!this.proc || this.exited) {
      return Promise.reject(new Error('用户进程未运行'));
    }
    const timeout = Number(timeoutMs) > 0 ? Number(timeoutMs) : this.callTimeoutMs;
    const id = rpc && rpc.id !== undefined && rpc.id !== null ? rpc.id : this.callCount + 1;
    const message = Object.assign({}, rpc, { id });

    return new Promise((resolve, reject) => {
      const key = String(id);
      const timer = setTimeout(() => {
        this.pending.delete(key);
        // 超时 → reject。注意：**超时调用仍计入用量**（架构 §4.5 决策）。
        const e = new Error(`工具调用超时（${timeout}ms）`);
        e.code = 'INVOKE_TIMEOUT';
        reject(e);
      }, timeout);
      if (timer.unref) timer.unref();
      this.pending.set(key, { resolve, reject, timer, startedAt: Date.now() });

      try {
        // 单次 write() 写入 `json + "\n"`，保证一次原子写入（防半帧）。
        this.proc.stdin.write(frames.encodeFrame(message));
      } catch (e) {
        this.pending.delete(key);
        clearTimeout(timer);
        reject(e);
      }
    });
  }

  // 优雅停机：SIGTERM → 等待 graceSec → SIGKILL。
  async stop(graceSec) {
    const grace = Number(graceSec) >= 0 ? Number(graceSec) : this.graceSec;
    if (!this.proc || this.exited) return { ok: true, exitCode: this.exitCode, signal: this.exitSignal };
    const proc = this.proc;
    try { proc.kill('SIGTERM'); } catch { /* 已退出 */ }

    const exited = await new Promise((resolve) => {
      if (this.exited) { resolve(true); return; }
      const timer = setTimeout(() => resolve(false), grace * 1000);
      if (timer.unref) timer.unref();
      this.on('exit', () => { clearTimeout(timer); resolve(true); });
    });

    if (!exited) {
      try { proc.kill('SIGKILL'); } catch { /* 已退出 */ }
      await new Promise((resolve) => {
        const timer = setTimeout(resolve, 500);
        if (timer.unref) timer.unref();
        this.on('exit', () => { clearTimeout(timer); resolve(); });
      });
    }
    this._rejectAllPending(new Error('用户进程已停止'));
    return { ok: true, exitCode: this.exitCode, signal: this.exitSignal, forced: !exited };
  }

  // stderr 尾部（≤ STDERR_TAIL_BYTES）。
  stderrTail() {
    return Buffer.concat(this.stderrChunks).toString('utf8').slice(-STDERR_TAIL_BYTES);
  }

  // 状态快照（对应契约 §3.4 的 status 响应体）。
  status() {
    return {
      state: this.exited ? 'STOPPED' : (this.proc ? 'RUNNING' : 'PROVISIONING'),
      startedAt: this.startedAt ? new Date(this.startedAt).toISOString() : null,
      lastActiveAt: this.lastActiveAt ? new Date(this.lastActiveAt).toISOString() : null,
      uptimeMs: this.startedAt ? Date.now() - this.startedAt : 0,
      exitCode: this.exitCode,
      exitSignal: this.exitSignal,
      failClass: this.failClass,
      stderrTail: this.stderrTail(),
      concurrency: this.pending.size,
      metrics: {
        calls: this.callCount,
        protocolViolations: this.protocolViolations,
        orphanResponses: this.orphanResponses,
        frameTooLarge: this.frameTooLarge
      }
    };
  }
}

module.exports = {
  Supervisor,
  STDERR_TAIL_BYTES,
  DEFAULT_CALL_TIMEOUT_MS,
  DEFAULT_GRACE_SEC
};
