'use strict';

// stdio 分帧编解码器（**纯函数，零 IO，无依赖**）。
// 这是《架构设计》ADR-3 指定的**唯一一份源码**：控制面 lib/cli/frame.js，
// 运行面 runtime-plane/frames.js 逐字 vendor（单文件复制，无同步成本）。
//
// 分帧规则（§4.2）：
//   - 分隔符 \n（LF）；不使用 \r\n，但对行尾单个 \r 宽容剥离；
//   - UTF-8 **逐字节**缓冲，不做字符串拼接（避免多字节字符被切断）；
//   - 空行忽略（容错）；
//   - 单条上限 4MB（MAX_MESSAGE_BYTES）；超限丢弃该条 + 记 FRAME_TOO_LARGE；
//   - 用户 stdout 上出现非 JSON 行 → 记 PROTOCOL_VIOLATION 并丢弃该行（不崩溃）。
//
// 注意：本文件**不得** require 任何模块（保持可被任意栈 vendor）。

'use strict';

// 单条消息上限：4MB。
const MAX_MESSAGE_BYTES = 4 * 1024 * 1024;

// 错误码。
const ERR_FRAME_TOO_LARGE = 'FRAME_TOO_LARGE';
const ERR_INVALID_JSON = 'INVALID_JSON';
const ERR_PROTOCOL_VIOLATION = 'PROTOCOL_VIOLATION';
const ERR_FRAME_INCOMPLETE = 'FRAME_INCOMPLETE';

// 编码一个 JSON-RPC 消息：JSON.stringify(obj) + '\n'，UTF-8。
// 单次写入保证原子性（防半帧）——写入方必须一次 write() 整个 Buffer。
function encodeFrame(obj) {
  return Buffer.from(JSON.stringify(obj) + '\n', 'utf8');
}

// 校验一个对象是否为合法的 JSON-RPC 2.0 消息（request / notification / response）。
// 返回 { ok: true } 或 { ok: false, reason: '...' }。
function validateJsonRpc(obj) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    return { ok: false, reason: '消息必须是 JSON 对象' };
  }
  if (obj.jsonrpc !== '2.0') {
    return { ok: false, reason: 'jsonrpc 字段必须是 "2.0"' };
  }
  const hasMethod = typeof obj.method === 'string' && obj.method.length > 0;
  const hasResult = Object.prototype.hasOwnProperty.call(obj, 'result');
  const hasError = Object.prototype.hasOwnProperty.call(obj, 'error');
  if (hasMethod) {
    if (hasResult || hasError) {
      return { ok: false, reason: 'request 不能同时携带 result / error' };
    }
    if (Object.prototype.hasOwnProperty.call(obj, 'id')) {
      const id = obj.id;
      if (id !== null && typeof id !== 'string' && typeof id !== 'number') {
        return { ok: false, reason: 'id 必须是字符串、数字或 null' };
      }
    }
    return { ok: true };
  }
  if (hasResult && hasError) {
    return { ok: false, reason: 'response 不能同时携带 result 与 error' };
  }
  if (hasResult || hasError) return { ok: true };
  return { ok: false, reason: '消息既不是 request/notification 也不是 response' };
}

// 解析一行：先 JSON.parse，再 JSON-RPC 校验。
// 返回 { ok: true, obj } 或 { ok: false, code, reason }。
function parseFrameLine(line) {
  let obj;
  try {
    obj = JSON.parse(line);
  } catch (e) {
    return { ok: false, code: ERR_INVALID_JSON, reason: 'JSON 解析失败：' + e.message, raw: line };
  }
  const v = validateJsonRpc(obj);
  if (!v.ok) {
    return { ok: false, code: ERR_PROTOCOL_VIOLATION, reason: v.reason, raw: line };
  }
  return { ok: true, obj };
}

// 创建分帧解码器。
// push(chunk: Buffer) -> { frames: string[], errors: [{code, raw?, reason?}], error? }
//   frames 为**原始 JSON 文本**（逐行，已剥离行尾 \r，已忽略空行）。
//   errors 为本次产生的所有问题（非法 JSON / 非 JSON-RPC / 超限）。
//   error 为 errors[0]（与《架构设计》§4.2 的单error 形状兼容）。
// flush() -> 同上；缓冲区残留的不完整帧记 FRAME_INCOMPLETE。
function createFrameDecoder(options) {
  const opts = options || {};
  const maxBytes = typeof opts.maxBytes === 'number' && opts.maxBytes > 0
    ? Math.floor(opts.maxBytes)
    : MAX_MESSAGE_BYTES;

  let buffer = Buffer.alloc(0);

  function makeResult(frames, errors) {
    return {
      frames,
      errors,
      error: errors.length ? errors[0] : undefined
    };
  }

  // 处理一行完整文本。
  function handleLine(line, frames, errors) {
    // 宽容剥离行尾单个 \r（Windows 生态）。
    let s = line;
    if (s.length > 0 && s.charCodeAt(s.length - 1) === 13) s = s.slice(0, -1);
    if (s.length === 0) return;            // 空行忽略
    if (Buffer.byteLength(s, 'utf8') > maxBytes) {
      errors.push({ code: ERR_FRAME_TOO_LARGE, reason: `帧超过 ${maxBytes} 字节上限` });
      return;
    }
    const parsed = parseFrameLine(s);
    if (!parsed.ok) {
      errors.push({ code: parsed.code, reason: parsed.reason, raw: parsed.raw });
      return;
    }
    frames.push(s);
  }

  function push(chunk) {
    const frames = [];
    const errors = [];
    let buf;
    if (Buffer.isBuffer(chunk)) buf = chunk;
    else if (typeof chunk === 'string') buf = Buffer.from(chunk, 'utf8');
    else if (chunk === undefined || chunk === null) buf = Buffer.alloc(0);
    else buf = Buffer.from(chunk);

    buffer = buffer.length === 0 ? buf : Buffer.concat([buffer, buf]);

    // 逐个 \n 切分；注意必须按字节找 \n，不能先 toString（多字节字符会被切断）。
    let start = 0;
    for (;;) {
      const idx = buffer.indexOf(0x0a, start); // 0x0a = '\n'
      if (idx < 0) break;
      const lineBuf = buffer.slice(start, idx);
      start = idx + 1;
      handleLine(lineBuf.toString('utf8'), frames, errors);
    }
    buffer = start > 0 ? Buffer.from(buffer.slice(start)) : buffer;

    // 残留字节超过上限 → 该条已不可救，丢弃并记 FRAME_TOO_LARGE。
    if (buffer.length > maxBytes) {
      errors.push({ code: ERR_FRAME_TOO_LARGE, reason: `帧超过 ${maxBytes} 字节上限` });
      buffer = Buffer.alloc(0);
    }

    return makeResult(frames, errors);
  }

  // 流结束：残留的不完整帧视为协议错误（而不是静默丢弃）。
  function flush() {
    const frames = [];
    const errors = [];
    if (buffer.length > 0) {
      const s = buffer.toString('utf8');
      if (s.length > 0) {
        errors.push({ code: ERR_FRAME_INCOMPLETE, reason: '流结束时仍有未完成的帧', raw: s });
      }
      buffer = Buffer.alloc(0);
    }
    return makeResult(frames, errors);
  }

  return {
    push,
    flush,
    get maxBytes() { return maxBytes; },
    get pendingBytes() { return buffer.length; }
  };
}

module.exports = {
  MAX_MESSAGE_BYTES,
  ERR_FRAME_TOO_LARGE,
  ERR_INVALID_JSON,
  ERR_PROTOCOL_VIOLATION,
  ERR_FRAME_INCOMPLETE,
  encodeFrame,
  validateJsonRpc,
  parseFrameLine,
  createFrameDecoder
};
