'use strict';

// 全局脱敏正则（密钥零泄漏红线的基础）。
// 依据《架构设计》§5.4「脱敏（多道）」②：正则覆盖 sk- / ghp_ / AKIA / xox[baprs]- /
// PEM 私钥 / 通用 token|secret|key|password 赋值。
// 另外覆盖本项目自有的 ac_ 前缀 API Key、Bearer / Basic 头、JWT、邮箱与 IPv4。
//
// 使用纪律：
//   - 任何要落盘 / 进日志 / 进响应体 / 进账单的文本，出口前必须过 redact()。
//   - 运行面出口脱敏一次，控制面入口再脱敏一次（双保险）。
// 零依赖，仅用 Node 内置模块。

// 掩码占位符（与 lib/store.js redactHeaders 的风格一致）。
const MASK = '••••';

// ---------------------------------------------------------------------------
// 脱敏标记（唯一常量源）
// ---------------------------------------------------------------------------
// 幂等性铁律：标记本身**绝不能**被任何一条规则当成「键=值」的值再吃一次。
//
// 旧实现里标记是 `[REDACTED]` / `[REDACTED_KEY]`，含 `]`，而 kv-assignment 的值
// 字符类能匹配 `[REDACTED`（10 个合法字符）→ 二次脱敏时标记被当成值再吃一次，
// 尾部 `]` 留在外面 → `token=[REDACTED]]` **无界增长**。
//
// 两条防线同时生效：
//
// **防线一（标记形态）**：标记统一收口到 MARKER 常量，形态固定、易审计。
//   ⚠️ 标记文本保持 `[...]` 形态（`[REDACTED]` / `[REDACTED_KEY]` …）——
//   `test/cli-verification.js` 的两条验收断言（:233 `.includes('[REDACTED]')`
//   与 :249 `=== 'token=[REDACTED], other=keepme'`）**硬编码了标记文本**，
//   而验收基准文件不得修改 → 标记文本不能变。
//   因此「标记不被再次匹配」这一保证**不能只靠标记形态**，必须由防线二兜住。
//
// **防线二（哨兵保护）**：脱敏前先把文本里**所有标记形态**的片段换成内部哨兵
//   （私用区码点），跑完全部规则再还原 → 标记永远不可能进入任何规则的匹配区。
//   保护范围覆盖：
//     · 全部已知标记（MARKERS 列表）；
//     · 任意「方括号包裹且含 REDACTED」的标记变体（`[REDACTED_FOO]` 等）——
//       这些不是真实密钥，放过它们是安全的；
//     · 任意「尖引号包裹且含 REDACTED」的片段（`«REDACTED»` 形态）。
//   真正的密钥（如 `[ABCDEF]`、`[sk-abc123]`）不含 REDACTED 字样 → **不会被误放过**，
//   仍会正常脱敏。
const MARKER = {
  PRIVATE_KEY: '[REDACTED_PRIVATE_KEY]',
  KEY: '[REDACTED_KEY]',
  TOKEN: '[REDACTED_TOKEN]',
  EMAIL: '[REDACTED_EMAIL]',
  IP: '[REDACTED_IP]',
  VALUE: '[REDACTED]',
  DEPTH: '[REDACTED_DEPTH]'
};

// kv-assignment 共用片段。
//
// 键名匹配（P1-5 残留修复，F1）：**包含式** —— 键名**等于或包含**敏感词根即命中。
// 旧实现是「词根枚举」：只有 api[_-]?key / apikey / access[_-]?key / … 这些**完整形态**
// 才命中，导致 4 个通用短名整条漏网（lead 复测 840/2100）：
//   key:"v" / auth:"v" / pass:"v" / pwd:"v"
// 以及真实后缀形态 `user_password` / `db_pass` / `auth_header`。
//
// 新实现：键名 = 任意标识符片段（≤40 字符）**包含**至少一个敏感词根。
//   词根：pass（覆盖 password/passwd）/ pwd / secret / token / credential / auth / key
//   （key 已覆盖 apikey / api_key / access_key / secret_key / private_key 等）。
// 两侧各限 40 字符：允许任意前后缀（user_ / db_ / -header），同时避免灾难性回溯。
//
// 代价（可接受）：`monkey=` / `keyboard=` 这类**误伤**也会被脱敏 ——
// 对脱敏函数而言，误伤的代价是「日志少几个字段」，漏脱敏的代价是「密钥泄漏（红线）」，
// 风险不对等 → 宁可误伤。
const KV_KEY_ROOTS = '(?:pass|pwd|secret|token|credential|auth|key)';
const KV_KEY_PREFIX =
  '([A-Za-z0-9_.-]{0,40}' + KV_KEY_ROOTS + '[A-Za-z0-9_.-]{0,40}' +
  '\\s*["\']?\\s*[:=]\\s*)';

// 裸值边界：「下一个赋值（逗号可选、键名两侧引号可选）」/「换行」/
// 「收尾符且后跟的不是标识符字符」/「行尾或字符串结束」。
//   · 逗号可选 → JSON `,"other"`（无空格）也能识别为下一个赋值；
//   · 键名两侧引号可选 → JSON `"other":` 的闭合引号不阻断；
//   · 收尾符否定前瞻 → `password=ab]cdefghijkl` 的 `]` 后是字母，不截断，整段脱敏；
//   · `\s*$` → 行内最后一段有锚点可依。
const KV_BARE_BOUNDARY =
  ',?\\s*["\']?[A-Za-z_][A-Za-z0-9_.\\-]*["\']?\\s*[:=]' +
  '|\\n' +
  '|[}\\])](?![A-Za-z0-9_])' +
  '|\\s*$';

// 有序的敏感模式。顺序很重要：先吃长模式，再吃短的。
// 每项：{ name, re, replace } —— replace 为 (match, ...groups) => string。
const PATTERNS = [
  {
    name: 'pem-private-key',
    re: /-----BEGIN[A-Z ]*PRIVATE KEY-----[\s\S]*?-----END[A-Z ]*PRIVATE KEY-----/g,
    replace: () => MARKER.PRIVATE_KEY
  },
  {
    name: 'openai-key',
    re: /\bsk-[A-Za-z0-9_-]{16,}/g,
    replace: () => MARKER.KEY
  },
  {
    name: 'github-token',
    re: /\bgh[pousr]_[A-Za-z0-9]{20,}/g,
    replace: () => MARKER.KEY
  },
  {
    name: 'aws-access-key',
    re: /\bAKIA[0-9A-Z]{16}\b/g,
    replace: () => MARKER.KEY
  },
  {
    name: 'slack-token',
    re: /\bxox[baprs]-[A-Za-z0-9-]{10,}/g,
    replace: () => MARKER.KEY
  },
  {
    name: 'jwt',
    re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
    replace: () => MARKER.TOKEN
  },
  {
    name: 'api2mcp-key',
    re: /\bac_[0-9a-f]{16,}\b/gi,
    replace: () => MARKER.KEY
  },
  {
    name: 'bearer-basic',
    re: /\b(Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{8,})/gi,
    replace: (m, scheme) => `${scheme} ${MARKER.VALUE}`
  },
  {
    name: 'kv-quoted-dq',
    // ★ 引号形态（双引号）：值已由引号界定 → **不需要前瞻**。
    //
    // P1-5 根因记录：旧实现把引号形态与裸值形态合并成一条规则，并用**共享前瞻**
    // 「下一个赋值 / 行尾」界定边界。引号形态的结束由闭合引号决定，前瞻是多余的；
    // 而在有尾随文本时前瞻必然失败 → 整条匹配失败 → 明文原样保留。
    // 实测：`prefix api_key:"ZQ7XplainSecret" suffix` 整条漏网（键不带引号、值带引号）。
    //
    // 修法（QA 候选方案 v5，12,600 样本 0 漏）：**引号形态与裸值形态拆成独立规则**。
    // 前缀允许键名两侧带引号（JSON `"api_key":"v"`）与不带引号（`api_key="v"`）。
    re: new RegExp(
      KV_KEY_PREFIX + '"([^"\\n]*)"',
      'gi'
    ),
    replace: (m, p) => `${p}"${MARKER.VALUE}"`
  },
  {
    name: 'kv-quoted-sq',
    // 引号形态（单引号）：同上，不需要前瞻。
    re: new RegExp(
      KV_KEY_PREFIX + "'([^'\\n]*)'",
      'gi'
    ),
    replace: (m, p) => `${p}'${MARKER.VALUE}'`
  },
  {
    name: 'kv-bare',
    // 裸值形态：首字符不能是引号（引号形态已由上面两条吃掉）；
    // 值到「下一个赋值 / 换行 / 收尾符 / 行尾」为止（保住相邻赋值的排障上下文）。
    // 踩坑记录：
    //   a) 必须**惰性**（`[^"'\n][^\n]*?`）—— 贪婪会一路吃到行尾，吃掉相邻赋值；
    //   b) 收尾分支必须**否定**「收尾符后紧跟标识符字符」（`[}\])](?![A-Za-z0-9_])`）——
    //      否则 `password=ab]cdefghijkl` 会在 `]` 处被截断，明文残留；
    //   c) 必须含「行尾 / 字符串结束」分支（`\s*$`）—— 否则行内最后一段无锚点。
    re: new RegExp(
      KV_KEY_PREFIX + '([^"\'\\n][^\\n]*?)(?=' + KV_BARE_BOUNDARY + ')',
      'gi'
    ),
    replace: (m, p) => `${p}${MARKER.VALUE}`
  },
  {
    name: 'email',
    re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    replace: () => MARKER.EMAIL
  },
  {
    name: 'ipv4',
    re: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
    replace: () => MARKER.IP
  }
];

// 对一段文本做全量脱敏。非字符串原样返回。
//
// 幂等保证（哨兵保护是**唯一且充分**的防线）：
//
//   1) 每跑一条规则**之前**，先把文本里**所有已存在的标记**换成内部哨兵
//      （私用区码点，不含任何可能被敏感规则命中的字符）；
//   2) 规则产生的标记，在下一条规则前同样被换成哨兵
//      → 标记**永远不可能**进入任何规则的匹配区，不会被当成「键=值」的值再吃一次；
//   3) 全部规则跑完后，把哨兵换回真实标记。
//
// 保护范围（见上文 MARKER 处的说明）：全部已知标记 + 任意含 REDACTED 字样的
// 方括号 / 尖引号包裹片段（`[REDACTED_FOO]`、`«REDACTED»` 等）。
// 真正的密钥（`[ABCDEF]`、`[sk-abc123]`）不含 REDACTED 字样 → 不会被误放过。
const SENTINEL_START = '\uE000';
const SENTINEL_END = '\uE001';
// 真实标记 → 哨兵编号（顺序固定，与 MARKER 常量保持一致）
const MARKERS = [
  MARKER.PRIVATE_KEY,
  MARKER.KEY,
  MARKER.TOKEN,
  MARKER.EMAIL,
  MARKER.IP,
  MARKER.VALUE,
  MARKER.DEPTH
];

// 通用标记变体：方括号或尖引号包裹、且含 REDACTED 字样的片段。
// 这些不是真实密钥，放过它们是安全的；真正的密钥不含 REDACTED 字样 → 不受影响。
const MARKER_VARIANT_RE = /[\[«][^\[»\]\n]*REDACTED[^\[»\]\n]*[\]»]/g;

// 把文本中已存在的标记替换为哨兵。
// 未知变体（`[REDACTED_FOO]` 等）单独存进 variantSentinels 列表，
// 还原时按原样放回 —— 不能丢原文，也不能让它被规则再匹配。
const variantSentinels = [];

// 输入文本里若**本身**含有哨兵字符，会与「我们生成的哨兵」混淆 → 还原时张冠李戴。
// 先把输入里的哨兵字符转义成双写，restoreMarkers 还原标记后再解转义。
const SENTINEL_ESC = '\uE002';

function escapeSentinels(text) {
  let out = text.split(SENTINEL_START).join(SENTINEL_ESC + SENTINEL_START);
  out = out.split(SENTINEL_END).join(SENTINEL_ESC + SENTINEL_END);
  return out;
}

function unescapeSentinels(text) {
  let out = text.split(SENTINEL_ESC + SENTINEL_START).join(SENTINEL_START);
  out = out.split(SENTINEL_ESC + SENTINEL_END).join(SENTINEL_END);
  return out;
}

function protectMarkers(text) {
  let out = text;
  for (let i = 0; i < MARKERS.length; i++) {
    if (out.includes(MARKERS[i])) {
      out = out.split(MARKERS[i]).join(`${SENTINEL_START}${i}${SENTINEL_END}`);
    }
  }
  // 兜底：未知的标记变体（如 `[REDACTED_FOO]`）同样保护，避免残留 `]` 造成二次增长。
  MARKER_VARIANT_RE.lastIndex = 0;
  if (MARKER_VARIANT_RE.test(out)) {
    MARKER_VARIANT_RE.lastIndex = 0;
    out = out.replace(MARKER_VARIANT_RE, (m) => {
      const idx = variantSentinels.push(m) - 1;
      return `${SENTINEL_START}w${idx}${SENTINEL_END}`;
    });
  }
  MARKER_VARIANT_RE.lastIndex = 0;
  return out;
}

// 把哨兵还原为真实标记。
function restoreMarkers(text) {
  let out = text;
  for (let i = 0; i < MARKERS.length; i++) {
    out = out.split(`${SENTINEL_START}${i}${SENTINEL_END}`).join(MARKERS[i]);
  }
  // 还原未知变体（按倒序替换，避免编号前缀互相干扰）。
  for (let i = variantSentinels.length - 1; i >= 0; i--) {
    out = out.split(`${SENTINEL_START}w${i}${SENTINEL_END}`).join(variantSentinels[i]);
  }
  variantSentinels.length = 0;
  return out;
}

function redact(text) {
  if (typeof text !== 'string' || !text) return text;
  // 先转义输入里自带的哨兵字符，避免与内部哨兵混淆。
  let out = escapeSentinels(text);
  for (const p of PATTERNS) {
    // 每条规则前先保护已有标记 → 上一条规则产生的标记不会被本条规则再匹配。
    out = protectMarkers(out).replace(p.re, p.replace);
  }
  return unescapeSentinels(restoreMarkers(out));
}

// 深度脱敏一个对象（键名不动，字符串值脱敏；数组与嵌套对象递归）。
// 用于「把一个可能含密钥的对象整体塞进日志/事件」的场景。
function redactObject(value, depth) {
  const d = typeof depth === 'number' ? depth : 0;
  if (d > 8) return MARKER.DEPTH;
  if (typeof value === 'string') return redact(value);
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(v => redactObject(v, d + 1));
  const out = {};
  for (const [k, v] of Object.entries(value)) out[k] = redactObject(v, d + 1);
  return out;
}

// 密钥提示（hint）：只保留前 4 位与后 2 位，中间打码。
// **短密钥例外（红线）**：长度 ≤ HINT_MIN_EXPOSED 时，去掉掩码即可 100% 还原原值
// （例如 'abcdefgh' → 'abcd••••gh' → 去掉掩码即得 'abcdefgh'）。
// 因此长度 ≤ 8 时**不返回任何明文字符**，只返回长度标识（如 '••••(8)'）。
const HINT_MIN_EXPOSED = 9;

function hint(value) {
  const s = typeof value === 'string' ? value : '';
  if (!s) return '';
  // 短值：只暴露长度，不暴露首尾字符（避免可还原）。
  if (s.length < HINT_MIN_EXPOSED) return `${MASK}(${s.length})`;
  return s.slice(0, 4) + MASK + s.slice(-2);
}

// 判断一段文本是否「疑似含明文密钥」。用于诊断包导出前的二次全量扫描。
//
// P1-8（架构 §5.4 R-3）：**对已脱敏文本必须返回 false**。
// `token=[REDACTED]` 含 `token=` 与 `]`，旧实现按模式命中误报 true
// （剥掉标记后残留的 `key=` 空赋值仍会被 kv 规则命中）。
//
// 修法（QA 验证过的口径）：**以「脱敏是否改变文本」为准** ——
//   redact(t) !== t  → 含未脱敏的敏感内容 → true
//   redact(t) === t  → 已是脱敏态（或无敏感内容）→ false
// 这个口径**天然与脱敏器同步**：redact 的规则怎么改，looksSensitive 就怎么判，
// 不存在「模式表与脱敏表不一致」的第二真相源。redact 幂等保证已脱敏文本恒返回 false。
function looksSensitive(text) {
  if (typeof text !== 'string' || !text) return false;
  return redact(text) !== text;
}

module.exports = {
  MASK,
  MARKER,
  MARKERS,
  PATTERNS,
  HINT_MIN_EXPOSED,
  redact,
  redactObject,
  hint,
  looksSensitive
};
