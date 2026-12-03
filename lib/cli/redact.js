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

// 有序的敏感模式。顺序很重要：先吃长模式，再吃短的。
// 每项：{ name, re, replace } —— replace 为 (match, ...groups) => string。
const PATTERNS = [
  {
    name: 'pem-private-key',
    re: /-----BEGIN[A-Z ]*PRIVATE KEY-----[\s\S]*?-----END[A-Z ]*PRIVATE KEY-----/g,
    replace: () => '[REDACTED_PRIVATE_KEY]'
  },
  {
    name: 'openai-key',
    re: /\bsk-[A-Za-z0-9_-]{16,}/g,
    replace: () => '[REDACTED_KEY]'
  },
  {
    name: 'github-token',
    re: /\bgh[pousr]_[A-Za-z0-9]{20,}/g,
    replace: () => '[REDACTED_KEY]'
  },
  {
    name: 'aws-access-key',
    re: /\bAKIA[0-9A-Z]{16}\b/g,
    replace: () => '[REDACTED_KEY]'
  },
  {
    name: 'slack-token',
    re: /\bxox[baprs]-[A-Za-z0-9-]{10,}/g,
    replace: () => '[REDACTED_KEY]'
  },
  {
    name: 'jwt',
    re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
    replace: () => '[REDACTED_TOKEN]'
  },
  {
    name: 'api2mcp-key',
    re: /\bac_[0-9a-f]{16,}\b/gi,
    replace: () => '[REDACTED_KEY]'
  },
  {
    name: 'bearer-basic',
    re: /\b(Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{8,})/gi,
    replace: (m, scheme) => `${scheme} [REDACTED]`
  },
  {
    name: 'kv-assignment',
    // 通用赋值形态：token / secret / password / api_key 等后跟 : 或 = 与取值。
    //
    // P1-3 修复要点（三个缺陷一起解）：
    //   1. **值字符类不排除特殊字符**。旧版 `[^\s"',;}\]]{8,}` 把 ] } , ; 空白 引号
    //      全部排除在外，且要求「连续 8 个合法字符」—— 当特殊字符落在值的前 8 字符内时
    //      整条匹配失败 → **明文原样保留**。例：`password=ab]cdefghijkl` 完全漏网，
    //      `token=sk-Abc]DEF-GHIJKLMNOPQRST` 也因 openai-key 规则不含 `]` 而漏网。
    //      现在：引号形态取「引号内整段」；裸值形态取到**下一个赋值或行尾**，
    //      `]` `}` `,` `;` 空格 一律包含在内（宁可多脱敏，绝不漏）。
    //   2. **下限从 8 降到 1**：不再要求「前 N 个字符全是合法字符」。
    //   3. **键名后允许可选引号**：兼容 JSON 形态 `"api_key": "..."`。
    //   4. **幂等**：替换结果与输入逐字相同 → redact(redact(x)) === redact(x)，
    //      「入库 + 出库」双过 redact 不会让 stderrTail 逐次变长。
    //      （旧版的 `[REDACTED]` 尾括号落在值字符类外，二次脱敏会再吃出一个 `]`。）
    //
    // 裸值边界：遇到「下一个 key=value 赋值」或行尾/换行即停，
    // 这样 `token=abc, other=keepme` 不会把 other 一起吃掉（保住排障上下文），
    // 而 `password=ab]cdefghijkl` 会整段吃掉（不漏）。
    //   5. **键名两侧的引号要吃掉**（JSON 形态 `"api_key":"abc"`），
    //      否则前缀里的 `"` 让后续分支对不上，整条 JSON 形态漏网。
    //      前缀 = 键名 + 可选引号 + 冒号 + 空白；**值是否带引号由值分支自己判断**，
    //      避免前缀把引号提前吃掉导致引号分支失效。
    //   6. **引号形态优先**（正则交替按序尝试）：值以引号开头时走引号分支，
    //      保留 JSON 结构；裸值分支**不允许以引号开头**（`[^"'\n]`），
    //      否则惰性裸值分支会抢先把 `"abc"` 整段吃掉（JSON 结构被破坏）。
    //      裸值内部仍允许出现引号（`password=ab"cdefghijkl` 必须被吃掉）。
    //   7. **前瞻要认闭合符**：JSON 形态的值后面跟着 `}` / `]` / `)`，
    //      前瞻必须接受这些收尾符（否则 `{"api_key":"abc"}` 整条匹配失败 → 漏网）。
    //   8. **裸值分支以「下一个赋值或行尾」为界**：既保住 `token=abc, other=keepme`
    //      里的排障上下文，又保证 `password=ab]cdefghijkl` 整段被吃掉（不漏）。
    //      裸值分支的**首字符不能是引号**（否则会抢在引号分支前面把 JSON 的
    //      闭合引号吃掉，破坏 JSON 结构），但**后续可以含引号**
    //      （`password=ab"cdefghijkl` 必须被吃掉）→ 首字符 `[^"'\n]`，
    //      其余部分 `[^\n]*?` **只排除换行**（排除引号会让值在引号处断掉 → 漏脱敏）。
    //      哨兵字符（私用区码点）允许出现在值里：它是「已脱敏内容」，
    //      让它参与匹配才能让值延伸到行尾；哨兵最终由 restoreMarkers 还原。
    re: /((?:api[_-]?key|apikey|access[_-]?key|secret[_-]?key|private[_-]?key|secret|password|passwd|token|credential)\s*["']?\s*[:=]\s*)(?:"([^"\n]*)"|'([^'\n]*)'|([^"'\n][^\n]*?))(?=[,;}\])]?\s+[A-Za-z_][A-Za-z0-9_.\-]*\s*[:=]|\n|[,;}\])]?$)/gi,
    replace: (m, prefix, dq, sq) => {
      // 引号形态：保留引号结构（便于日志阅读与 JSON 可解析性）。
      if (dq !== undefined) return `${prefix}"[REDACTED]"`;
      if (sq !== undefined) return `${prefix}'[REDACTED]'`;
      return `${prefix}[REDACTED]`;
    }
  },
  {
    name: 'email',
    re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    replace: () => '[REDACTED_EMAIL]'
  },
  {
    name: 'ipv4',
    re: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
    replace: () => '[REDACTED_IP]'
  }
];

// 对一段文本做全量脱敏。非字符串原样返回。
//
// P1-3 幂等保证：所有替换标记（`[REDACTED]`、`[REDACTED_KEY]` 等）本身都含有
// `]` 等字符。若直接留在文本里，下一轮脱敏会把标记当成「键=值」的**值**再吃一次
// （`token=[REDACTED_KEY]` → 吃成 `token=[REDACTED` + 残留 `]` → `token=[REDACTED]]`），
// 造成**无界增长**。
//
// 解法：**哨兵保护**。
//   1) 每跑一条规则**之前**，先把文本里已有的标记换成内部哨兵（私用区码点，
//      不含任何可能被敏感规则命中的字符）；
//   2) 规则产生的标记，在下一条规则前同样被换成哨兵 → 永远不会被后续规则再匹配；
//   3) 全部规则跑完后，把哨兵换回真实标记。
// 因为哨兵字符被显式排除在「值」字符类之外（见下方 kv-assignment 的裸值分支），
// 哨兵既不会被当成值吃掉，也不会被误判为敏感内容 → redact(redact(x)) === redact(x)。
const SENTINEL_START = '\uE000';
const SENTINEL_END = '\uE001';
// 真实标记 → 哨兵编号（顺序固定）
const MARKERS = [
  '[REDACTED_PRIVATE_KEY]',
  '[REDACTED_TOKEN]',
  '[REDACTED_KEY]',
  '[REDACTED_EMAIL]',
  '[REDACTED_IP]',
  '[REDACTED]',
  '[REDACTED_DEPTH]'
];

// 把文本中已存在的标记替换为哨兵。
function protectMarkers(text) {
  let out = text;
  for (let i = 0; i < MARKERS.length; i++) {
    if (out.includes(MARKERS[i])) {
      out = out.split(MARKERS[i]).join(`${SENTINEL_START}${i}${SENTINEL_END}`);
    }
  }
  return out;
}

// 把哨兵还原为真实标记。
function restoreMarkers(text) {
  let out = text;
  for (let i = 0; i < MARKERS.length; i++) {
    out = out.split(`${SENTINEL_START}${i}${SENTINEL_END}`).join(MARKERS[i]);
  }
  return out;
}

function redact(text) {
  if (typeof text !== 'string' || !text) return text;
  let out = text;
  for (const p of PATTERNS) {
    // 每条规则前先保护已有标记 → 上一条规则产生的标记不会被本条规则再匹配。
    out = protectMarkers(out).replace(p.re, p.replace);
  }
  return restoreMarkers(out);
}

// 深度脱敏一个对象（键名不动，字符串值脱敏；数组与嵌套对象递归）。
// 用于「把一个可能含密钥的对象整体塞进日志/事件」的场景。
function redactObject(value, depth) {
  const d = typeof depth === 'number' ? depth : 0;
  if (d > 8) return '[REDACTED_DEPTH]';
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
// 命中任意一条敏感模式即返回 true。
function looksSensitive(text) {
  if (typeof text !== 'string' || !text) return false;
  for (const p of PATTERNS) {
    const re = new RegExp(p.re.source, p.re.flags.replace('g', ''));
    if (re.test(text)) return true;
  }
  return false;
}

module.exports = {
  MASK,
  PATTERNS,
  HINT_MIN_EXPOSED,
  redact,
  redactObject,
  hint,
  looksSensitive
};
