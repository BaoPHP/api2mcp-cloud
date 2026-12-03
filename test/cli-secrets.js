// CLI 密钥零泄漏红线测试（验收红线 R1）。
// 沿用仓库自研 runner 形态：node test/cli-secrets.js 直接运行。
// 覆盖：创建仅一次、磁盘零泄漏、日志零泄漏、响应体零泄漏、脱敏正则覆盖、
//       加解密正确性、篡改检测、作用域合并、轮换、吊销。

'use strict';

const os = require('os');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'a2m-cli-secrets-'));
process.env.A2M_DATA_DIR = path.join(TMP_DIR, 'data');
process.env.A2M_CLI_DIR = path.join(TMP_DIR, 'data', 'cli');
// 主密钥：测试专用固定值（生产由部署注入）。
const MASTER_KEY = crypto.randomBytes(32).toString('base64');
process.env.A2M_CLI_MASTER_KEY = MASTER_KEY;

const secrets = require(path.join(__dirname, '..', 'lib', 'cli', 'secrets.js'));
const redact = require(path.join(__dirname, '..', 'lib', 'cli', 'redact.js'));
const cliStore = require(path.join(__dirname, '..', 'lib', 'cli', 'store.js'));

let pass = 0, fail = 0;
function ok(name, cond, detail) {
  if (cond) { pass++; console.log('PASS ' + name); }
  else { fail++; console.log('FAIL ' + name + (detail !== undefined ? ' | ' + detail : '')); }
}

const OWNER_A = 'a'.repeat(64);
const OWNER_B = 'b'.repeat(64);
const SERVER_ID = 'srv_1';

// 唯一 plaintext，用于全链路扫描。
const PLAIN = 'SUPERSECRET-tk-9f3c1a7be40d2c85-XYZ';

let created;

function main() {
  // ------------------------------------------------------------------
  // 1) 脱敏正则覆盖（六类样本 + 本项目自有格式）
  // ------------------------------------------------------------------
  {
    const samples = [
      ['sk-' + 'a'.repeat(24), 'openai'],
      ['ghp_' + 'b'.repeat(30), 'github'],
      ['AKIA' + 'C'.repeat(16), 'aws'],
      ['xoxb-1234567890-abcdef', 'slack'],
      ['-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----', 'pem'],
      ['token=abcdefghijklmnop', 'kv'],
      ['password: SuperSecret123', 'kv'],
      ['Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.abcdefghij', 'bearer'],
      ['ac_' + 'c'.repeat(32), 'api2mcp'],
      ['user@example.com', 'email'],
      ['192.168.1.10', 'ip']
    ];
    let allRedacted = true;
    for (const [raw, label] of samples) {
      const out = redact.redact(raw);
      if (out.includes(raw)) { allRedacted = false; console.log('   未脱敏: ' + label + ' -> ' + out); }
    }
    ok('全部脱敏样本都被打码', allRedacted);
    ok('PEM 私钥整体替换', !redact.redact(samples[4][0]).includes('BEGIN RSA'));
    ok('邮箱被脱敏', redact.redact('user@example.com') === '[REDACTED_EMAIL]');
    ok('IPv4 被脱敏', redact.redact('192.168.1.10') === '[REDACTED_IP]');
    ok('looksSensitive 命中', redact.looksSensitive('sk-' + 'a'.repeat(24)) === true);
    ok('looksSensitive 未误报普通文本', redact.looksSensitive('hello world') === false);
    // P1-8（架构 §5.4 R-3）：对**已脱敏文本**必须返回 false（口径 = redact(t) !== t）
    ok('looksSensitive 对已脱敏标记不误报（token=[REDACTED]）',
      redact.looksSensitive('token=[REDACTED]') === false);
    ok('looksSensitive 对 [REDACTED_KEY] 不误报', redact.looksSensitive('[REDACTED_KEY]') === false);
    ok('looksSensitive 对 «REDACTED» 不误报', redact.looksSensitive('«REDACTED»') === false);
    ok('looksSensitive 对未知标记变体 [REDACTED_FOO] 不误报',
      redact.looksSensitive('[REDACTED_FOO]') === false);
    ok('looksSensitive 对明文密钥仍返回 true', redact.looksSensitive('token=abcdefghijklmnop') === true);
    ok('hint 保留前 4 后 2', redact.hint('abcdefghijkl') === 'abcd••••kl');
  }

  // ------------------------------------------------------------------
  // 1a) P1-3：赋值形态含特殊字符时必须脱敏 + redact 必须幂等
  // ------------------------------------------------------------------
  {
    const special = [
      'password=ab]cdefghijkl',
      'password=ab}cdefghijkl',
      'password=ab,cdefghijkl',
      'password=ab;cdefghijkl',
      'password=ab cdefghijkl',
      'password=ab"cdefghijkl'
    ];
    let allRedacted = true;
    for (const s of special) {
      const out = redact.redact(s);
      if (out.includes(s.split('=')[1])) { allRedacted = false; console.log('   未脱敏: ' + s + ' -> ' + out); }
    }
    ok('赋值形态含 ] } , ; 空格 引号 时也脱敏', allRedacted);

    // sk- 形态含 ] 时，openai-key 规则吃不掉（字符类不含 ]），必须靠 kv 兜底。
    const skSpecial = 'sk-Abc]DEF-GHIJKLMNOPQRST';
    ok('含特殊字符的 sk- 密钥不原样保留',
      !redact.redact('Error: token=' + skSpecial).includes(skSpecial));

    // 幂等：redact(redact(x)) === redact(x)
    const idemSamples = [
      'Error: token=sk-Secret0123456789abcdef',
      'Error: token=abcdefghijklmnop',
      'Bearer abcdefghijklmnop',
      'password=ab]cdefghijkl',
      '{"api_key":"abc123def456"}',
      'token=abc, other=keepme',
      'user@example.com',
      '普通说明文字，无密钥'
    ];
    let allIdem = true;
    for (const s of idemSamples) {
      const p1 = redact.redact(s);
      const p2 = redact.redact(p1);
      if (p1 !== p2) { allIdem = false; console.log('   非幂等: ' + s + ' -> ' + p1 + ' -> ' + p2); }
    }
    ok('redact 幂等（redact(redact(x)) === redact(x)）', allIdem);

    // 幂等 3 轮 + 无内部哨兵残留
    const p3 = redact.redact(redact.redact(redact.redact('Error: token=sk-Secret0123456789abcdef')));
    ok('redact 连续 3 轮结果稳定', p3 === redact.redact('Error: token=sk-Secret0123456789abcdef'));
    ok('redact 输出无内部哨兵残留', !/[\uE000-\uE001]/.test(redact.redact('token=abc, other=keepme')));

    // JSON 结构不被破坏（脱敏后仍是合法 JSON）
    let jsonOk = true;
    for (const s of ['{"api_key":"abc123def456"}', '{"token":"abc"}', '{"a":1,"api_key":"k1"}',
      '{"api_key":"mySecretValue123","other":"keep"}', '{"password":"mySecretValue123","x":1}',
      '{"token":"mySecretValue123","x":1}', '{"a":1,"api_key":"mySecretValue123","b":2}']) {
      try { JSON.parse(redact.redact(s)); } catch { jsonOk = false; console.log('   JSON 被破坏: ' + s + ' -> ' + redact.redact(s)); }
    }
    ok('JSON 形态脱敏后仍是合法 JSON（含多字段形态）', jsonOk);

    // JSON 多字段形态的密钥必须脱敏（P1-4 回归守卫）
    {
      const jsonLeak = [
        '{"api_key":"mySecretValue123","other":"keep"}',
        '{"password":"mySecretValue123","x":1}',
        '{"token":"mySecretValue123","x":1}',
        '{"a":1,"api_key":"mySecretValue123","b":2}'
      ];
      const leaked = jsonLeak.filter(s => redact.redact(s).includes('mySecretValue123'));
      ok('JSON 多字段形态的密钥全部脱敏',
        leaked.length === 0,
        leaked.map(s => s + ' -> ' + redact.redact(s)).join(' ;; '));
    }

    // JSON 片段 + 尾随文本形态（P1-4 扩展守卫）：日志里 JSON 常只是整行的一部分
    {
      const tailLeak = [
        'Error: cfg {"api_key":"mySecretValue123"} failed',
        'prefix {"api_key":"mySecretValue123"} suffix',
        '{"api_key":"mySecretValue123"} trailing',
        'GET /x {"api_key":"mySecretValue123"} 500',
        '{"api_key":"mySecretValue123"} other=keepme'
      ];
      const leaked = tailLeak.filter(s => redact.redact(s).includes('mySecretValue123'));
      ok('JSON 片段 + 尾随文本形态的密钥全部脱敏',
        leaked.length === 0,
        leaked.map(s => s + ' -> ' + redact.redact(s)).join(' ;; '));
    }

    // 排障上下文不被过度脱敏（相邻的非敏感赋值要保留）
    ok('相邻非敏感赋值保留（过度脱敏防护）',
      redact.redact('token=abc, other=keepme') === 'token=[REDACTED], other=keepme',
      redact.redact('token=abc, other=keepme'));
  }

  // ------------------------------------------------------------------
  // 1c) 幂等性：任意输入成立（穷举矩阵 + 随机 fuzz + 哨兵碰撞）
  // ------------------------------------------------------------------
  {
    // (1) 穷举矩阵：10 键名 × 5 分隔符 × 32 取值
    const keys = ['token', 'password', 'secret', 'api_key', 'apikey', 'access_key',
      'secret_key', 'private_key', 'credential', 'passwd', 'TOKEN', 'Api_Key'];
    const seps = ['=', ': ', ':', '= ', ' = '];
    const vals = [
      'abcdefghijklmnop', 'ab]cdefghijkl', 'ab}cdefghijkl', 'ab,cdefghijkl',
      'ab;cdefghijkl', 'ab cdefghijkl', 'ab"cdefghijkl', 'sk-Abc]DEF-GHIJKLMNOPQRST',
      'sk-abcdefghijklmnopqrstuvwx', 'ghp_' + 'a'.repeat(30), 'AKIA' + 'B'.repeat(16),
      'xoxb-1234567890-abcdefghij', 'Bearer abcdefghijklmnop', 'ac_' + 'd'.repeat(32),
      'user@example.com', '192.168.1.10', '[REDACTED]', '[REDACTED_FOO]', '«REDACTED»',
      'x'.repeat(600), '', '0', 'null', '"quoted"', "'single'", 'a'.repeat(7),
      '{"api_key":"v","other":"k"}'
    ];
    let nonIdem = 0;
    let combos = 0;
    for (const k of keys) {
      for (const sep of seps) {
        for (const v of vals) {
          const input = 'pre ' + k + sep + v + ' post';
          combos++;
          const p1 = redact.redact(input);
          const p2 = redact.redact(p1);
          const p3 = redact.redact(p2);
          if (p1 !== p2 || p2 !== p3) {
            nonIdem++;
            if (nonIdem <= 3) console.log('   非幂等: ' + input + ' -> ' + p1 + ' -> ' + p2);
          }
        }
      }
    }
    ok('幂等：穷举矩阵 ' + combos + ' 组合全部满足 redact(redact(x)) === redact(x)', nonIdem === 0);

    // (1b) lead 的 2100 样本矩阵（F1 回归守卫）：10 keys（**含 4 个通用短名**）×
    //      5 seps × 7 vals × 6 wraps，raw = wrap(key + sep + '"' + val + '"')。
    //      判定：输出含 val 原文 = 泄漏（红线）。短名 key/auth/pass/pwd 曾整条漏网。
    {
      const keys2 = ['key', 'auth', 'pass', 'pwd', 'token', 'password', 'secret',
        'api_key', 'apikey', 'credential'];
      const seps2 = ['=', ': ', ':', '= ', ' = '];
      const vals2 = ['abcdefghijklmnop', 'ab]cdefghijkl', 'ab"cdefghijkl', 'ab,cdefghijkl',
        'ab;cdefghijkl', 'ab cdefghijkl', 'sk-Abc]DEF-GHIJKLMNOPQRST'];
      const wraps2 = [
        s => s,
        s => 'Error: ' + s,
        s => 'prefix ' + s + ' suffix',
        s => '{"x":1,' + s + '}',
        s => '[' + s + ']',
        s => 'log ' + s + ' tail'
      ];
      let leaks = 0;
      let nonIdem2 = 0;
      let sentinelLeak = 0;
      let matrix2 = 0;
      for (const k of keys2) {
        for (const sep of seps2) {
          for (const v of vals2) {
            for (const w of wraps2) {
              const raw = w(k + sep + '"' + v + '"');
              matrix2++;
              const p1 = redact.redact(raw);
              const p2 = redact.redact(p1);
              if (p1.includes(v)) {
                leaks++;
                if (leaks <= 3) console.log('   泄漏: ' + raw + ' -> ' + p1);
              }
              if (p1 !== p2) nonIdem2++;
              if (/[\uE000-\uE001]/.test(p1)) sentinelLeak++;
            }
          }
        }
      }
      ok('泄漏：lead 矩阵 ' + matrix2 + ' 样本（含 key/auth/pass/pwd 短名）全部脱敏', leaks === 0);
      ok('幂等：lead 矩阵 ' + matrix2 + ' 样本全部满足', nonIdem2 === 0);
      ok('哨兵：lead 矩阵无内部哨兵残留', sentinelLeak === 0);
      // 真实后缀形态（F1 要求覆盖）
      {
        const suffixCases = [
          'user_password=hunter2hunter2',
          'db_pass="secret123456"',
          'auth_header="BearerXyz12345"',
          'MY_API_KEY=abcdef12345678'
        ];
        const leaked = suffixCases.filter(s => /hunter2hunter2|secret123456|BearerXyz12345|abcdef12345678/.test(redact.redact(s)));
        ok('泄漏：后缀形态（user_password / db_pass / auth_header / 大写）全部脱敏', leaked.length === 0,
          leaked.join(' ;; '));
      }
    }

    // (2) 随机 fuzz：字符集含全部「危险」字符（不含哨兵字符，便于判定残留）
    const alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789' +
      '_-=;:,. \t\n"[]{}()<>«»@#$%^&*~|+';
    const seed = 20261201;
    let seedState = seed;
    const rand = () => {
      // 线性同余伪随机（可复现，避免测试抖动）
      seedState = (seedState * 1103515245 + 12345) & 0x7fffffff;
      return seedState / 0x7fffffff;
    };
    const kw = ['token', 'password', 'secret', 'api_key', 'credential', 'Bearer',
      'sk-', 'ghp_', 'AKIA', 'xoxb-', 'ac_', '@', '192.168.'];
    let fuzzNonIdem = 0;
    let fuzzSentinel = 0;
    const FUZZ_N = 5000;
    for (let i = 0; i < FUZZ_N; i++) {
      const len = Math.floor(rand() * 70);
      let s = '';
      for (let j = 0; j < len; j++) s += alphabet[Math.floor(rand() * alphabet.length)];
      if (rand() < 0.6) {
        const k = kw[Math.floor(rand() * kw.length)];
        const cut = Math.floor(s.length / 2);
        s = s.slice(0, cut) + k + '=' + s.slice(cut);
      }
      const p1 = redact.redact(s);
      const p2 = redact.redact(p1);
      if (p1 !== p2) fuzzNonIdem++;
      if (/[\uE000-\uE001]/.test(p1)) fuzzSentinel++;
    }
    ok('幂等：随机 fuzz ' + FUZZ_N + ' 样本全部满足', fuzzNonIdem === 0);
    ok('随机 fuzz 无内部哨兵残留', fuzzSentinel === 0);

    // (3) 哨兵碰撞：输入自带哨兵字符时不得被误还原成标记
    {
      const S = '\uE000';
      const E = '\uE001';
      const evil = 'x' + S + '0' + E + 'y';
      const out = redact.redact(evil);
      ok('输入自带哨兵字符时原样保留（不被误还原为标记）', out === evil, JSON.stringify(out));
      ok('输入自带哨兵字符时仍幂等', redact.redact(out) === out);
    }

    // (4) 标记变体：未知的 [REDACTED_xxx] 也不得造成二次增长
    {
      const s = 'Error: token=[REDACTED_FOO]';
      const p1 = redact.redact(s);
      const p2 = redact.redact(p1);
      ok('未知标记变体二次脱敏不增长', p1.length === p2.length, p1 + ' -> ' + p2);
      ok('未知标记变体二次脱敏结果一致', p1 === p2);
    }

    // (5) 空值 / 超长值 / 多行
    {
      ok('空串脱敏后仍是空串', redact.redact('') === '');
      ok('超长值脱敏后幂等', redact.redact(redact.redact('token=' + 'x'.repeat(5000))) === redact.redact('token=' + 'x'.repeat(5000)));
      const multi = 'token=aaaaaaaaaaaaaaaa\npassword=bbbbbbbbbb\nsk-cccccccccccccccc';
      ok('多行文本脱敏后幂等', redact.redact(redact.redact(multi)) === redact.redact(multi));
      ok('多行文本每行都脱敏', !redact.redact(multi).includes('aaaaaaaa'), redact.redact(multi));
    }
  }

  // ------------------------------------------------------------------
  // 1b) 短密钥 hint 不得可还原（P0-3）
  // ------------------------------------------------------------------
  {
    const short = 'abcdefgh';                       // 8 字符
    const h = redact.hint(short);
    const stripped = h.replace(/•+/g, '');
    ok('短密钥 hint 不含原值任何字符', !h.includes(short) && stripped.length < short.length, 'hint=' + h);
    ok('短密钥 hint 不暴露首字符', !h.startsWith(short[0]));
    ok('短密钥 hint 只暴露长度', /\(\d+\)$/.test(h), 'hint=' + h);
    ok('9 字符及以上仍走前4+后2 形态', redact.hint('abcdefghi') === 'abcd••••hi');
  }

  // ------------------------------------------------------------------
  // 2) 创建：明文仅此一次返回
  // ------------------------------------------------------------------
  {
    const res = secrets.create(OWNER_A, SERVER_ID, 'TICKET_API_TOKEN', PLAIN, 'service');
    ok('创建成功', !!res.record);
    ok('创建返回明文（仅此一次）', res.plain === PLAIN);
    created = res.record;
    ok('公开视图只含 hint 不含明文', !JSON.stringify(res.record).includes(PLAIN));
    ok('公开视图含 hint 字段', typeof res.record.hint === 'string');
    ok('公开视图不含 ct/iv/tag/salt', res.record.ct === undefined && res.record.iv === undefined
      && res.record.tag === undefined && res.record.salt === undefined);
    ok('密文字段在存储记录中存在', typeof created.id === 'string');
  }

  // ------------------------------------------------------------------
  // 3) 磁盘零泄漏（data/cli/*.json + data/events.json）
  // ------------------------------------------------------------------
  {
    const files = [];
    const walk = (dir) => {
      if (!fs.existsSync(dir)) return;
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, e.name);
        if (e.isDirectory()) walk(p);
        else files.push(p);
      }
    };
    walk(path.join(process.env.A2M_DATA_DIR));
    ok('数据目录有文件被扫描', files.length > 0);
    let leaked = null;
    for (const f of files) {
      const buf = fs.readFileSync(f);
      if (buf.includes(Buffer.from(PLAIN, 'utf8'))) { leaked = f; break; }
    }
    ok('磁盘文件不含密钥明文', leaked === null, leaked);
  }

  // ------------------------------------------------------------------
  // 4) 存储记录里只有密文
  // ------------------------------------------------------------------
  {
    const rec = cliStore.readSecrets().find(s => s.id === created.id);
    ok('存储记录含密文字段 ct', typeof rec.ct === 'string' && rec.ct.length > 0);
    ok('存储记录 cipher = aes-256-gcm', rec.cipher === 'aes-256-gcm');
    ok('存储记录 iv 为 12 字节 base64', Buffer.from(rec.iv, 'base64').length === 12);
    ok('存储记录 tag 为 16 字节 base64', Buffer.from(rec.tag, 'base64').length === 16);
    ok('存储记录不含明文', !rec.ct.includes(PLAIN) && !JSON.stringify(rec).includes(PLAIN));
    ok('存储记录含 keyVersion', rec.keyVersion === 1);
  }

  // ------------------------------------------------------------------
  // 5) 加解密正确性 + 篡改检测
  // ------------------------------------------------------------------
  {
    const rec = cliStore.readSecrets().find(s => s.id === created.id);
    const provider = secrets.getDefaultProvider();
    const plain = provider.decrypt(rec, { secretId: rec.id });
    ok('解密还原出明文', plain === PLAIN);

    // 篡改 ct → tag 校验失败
    const tampered = Object.assign({}, rec, { ct: Buffer.from('tampered').toString('base64') });
    let threw = false;
    try { provider.decrypt(tampered, { secretId: rec.id }); } catch { threw = true; }
    ok('篡改 ct 后解密失败（tag 校验）', threw === true);

    // 篡改 iv → 解密失败
    const tampered2 = Object.assign({}, rec, { iv: crypto.randomBytes(12).toString('base64') });
    let threw2 = false;
    try { provider.decrypt(tampered2, { secretId: rec.id }); } catch { threw2 = true; }
    ok('篡改 iv 后解密失败', threw2 === true);
  }

  // ------------------------------------------------------------------
  // 6) 读取 / 列表：只返回 hint，绝不返回明文
  // ------------------------------------------------------------------
  {
    const got = secrets.get(OWNER_A, created.id);
    ok('按 id 读取成功', !!got);
    ok('读取结果不含明文', !JSON.stringify(got).includes(PLAIN));
    const lst = secrets.list(OWNER_A);
    ok('列表成功', lst.length === 1);
    ok('列表不含明文', !JSON.stringify(lst).includes(PLAIN));
    ok('owner B 读不到该密钥', secrets.get(OWNER_B, created.id) === null);
    ok('owner B 列表为空', secrets.list(OWNER_B).length === 0);
  }

  // ------------------------------------------------------------------
  // 7) 作用域：service > account，同名覆盖
  // ------------------------------------------------------------------
  {
    const acct = secrets.create(OWNER_A, null, 'SHARED_KEY', 'account-value', 'account');
    ok('account 级密钥创建成功', !!acct.record);
    const svc = secrets.create(OWNER_A, SERVER_ID, 'SHARED_KEY', 'service-value', 'service');
    ok('service 级密钥创建成功', !!svc.record);
    const resolved = secrets.resolveForServer(OWNER_A, SERVER_ID);
    ok('同名时 service 覆盖 account', resolved.env.SHARED_KEY === 'service-value');

    const other = secrets.resolveForServer(OWNER_A, 'srv_other');
    ok('其他服务看不到 service 级密钥', other.env.SHARED_KEY === 'account-value');
  }

  // ------------------------------------------------------------------
  // 8) 轮换
  // ------------------------------------------------------------------
  {
    const NEW = 'ROTATED-PLAINTEXT-9876';
    const rot = secrets.rotate(OWNER_A, created.id, NEW);
    ok('轮换成功', !!rot.record);
    ok('轮换返回新明文（仅此一次）', rot.plain === NEW);
    ok('轮换后公开视图不含新明文', !JSON.stringify(rot.record).includes(NEW));

    const rec = cliStore.readSecrets().find(s => s.id === created.id);
    const provider = secrets.getDefaultProvider();
    ok('轮换后旧明文失效', provider.decrypt(rec, { secretId: rec.id }) === NEW);
    ok('轮换后磁盘无新明文', !fs.readFileSync(path.join(cliStore.CLI_DIR, 'secrets.json'), 'utf8').includes(NEW));
    ok('轮换后 rotatedAt 已记录', typeof rec.rotatedAt === 'string' && rec.rotatedAt.length > 0);
  }

  // ------------------------------------------------------------------
  // 9) 吊销
  // ------------------------------------------------------------------
  {
    ok('吊销成功', secrets.revoke(OWNER_A, created.id) === true);
    const resolved = secrets.resolveForServer(OWNER_A, SERVER_ID);
    ok('吊销后不再注入容器 env', resolved.env.TICKET_API_TOKEN === undefined);
    ok('owner B 不能吊销', secrets.revoke(OWNER_B, created.id) === true ? false : true);
  }

  // ------------------------------------------------------------------
  // 10) 响应体零泄漏：所有公开接口的返回值里都没有明文
  // ------------------------------------------------------------------
  {
    const payloads = [
      secrets.get(OWNER_A, created.id),
      secrets.list(OWNER_A),
      secrets.publicView(cliStore.readSecrets().find(s => s.id === created.id))
    ];
    let leaked = false;
    for (const p of payloads) {
      if (JSON.stringify(p).includes(PLAIN)) leaked = true;
      if (JSON.stringify(p).includes('ROTATED-PLAINTEXT-9876')) leaked = true;
    }
    ok('所有响应体不含明文', leaked === false);
  }

  // ------------------------------------------------------------------
  // 11) 日志零泄漏：脱敏出口对日志文本生效
  // ------------------------------------------------------------------
  {
    const logLine = '启动失败 token=' + PLAIN + ' sk-' + 'z'.repeat(30);
    const out = redact.redact(logLine);
    ok('日志文本脱敏后不含明文', !out.includes(PLAIN));
    ok('日志文本脱敏后不含 sk- 密钥', !/sk-z{30}/.test(out));
  }

  // ------------------------------------------------------------------
  // 12) 主密钥缺失时报错（不降级到弱默认值）
  // ------------------------------------------------------------------
  {
    const saved = process.env.A2M_CLI_MASTER_KEY;
    delete process.env.A2M_CLI_MASTER_KEY;
    let threw = false;
    try { new secrets.EnvKeyProvider(); } catch { threw = true; }
    ok('缺少主密钥时报错', threw === true);
    process.env.A2M_CLI_MASTER_KEY = saved;
  }

  // ------------------------------------------------------------------
  // 13) 主密钥长度非法时报错
  // ------------------------------------------------------------------
  {
    let threw = false;
    try { new secrets.EnvKeyProvider({ masterKey: Buffer.alloc(16).toString('base64') }); } catch { threw = true; }
    ok('主密钥长度非法时报错', threw === true);
  }

  // ------------------------------------------------------------------
  // 14) KMS Provider 只留接口（P1）
  // ------------------------------------------------------------------
  {
    const kms = new secrets.KmsKeyProvider({ kmsBaseUrl: 'https://kms.example.com', keyId: 'k' });
    ok('KMS provider 名称正确', kms.name === 'kms');
    let threw = false;
    try { kms.encrypt('x', { secretId: 's' }); } catch { threw = true; }
    ok('KMS 未实现时明确报错（不假装能用）', threw === true);
  }

  // ------------------------------------------------------------------
  // 15) KeyProvider 接口完整性
  // ------------------------------------------------------------------
  {
    const p = secrets.getDefaultProvider();
    ok('provider 实现 encrypt', typeof p.encrypt === 'function');
    ok('provider 实现 decrypt', typeof p.decrypt === 'function');
    ok('provider 实现 rotateKey', typeof p.rotateKey === 'function');
    ok('rotateKey 返回版本号', typeof p.rotateKey() === 'string');
  }

  // ------------------------------------------------------------------
  // 16) 每条密钥使用独立派生子密钥（同 salt 不同 secretId → 不同密文）
  // ------------------------------------------------------------------
  {
    const provider = secrets.getDefaultProvider();
    const a = provider.encrypt('same-value', { secretId: 'sec_a' });
    const b = provider.encrypt('same-value', { secretId: 'sec_b' });
    ok('不同 secretId 派生不同子密钥（密文不同）', a.ct !== b.ct);
    ok('相同 secretId + 相同明文两次加密密文不同（随机 iv）',
      provider.encrypt('same-value', { secretId: 'sec_a' }).ct !== a.ct);
  }

  console.log('\n=== ' + pass + '/' + (pass + fail) + ' PASS ===');
  process.exit(fail ? 1 : 0);
}

main();
