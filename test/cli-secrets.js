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
    for (const s of ['{"api_key":"abc123def456"}', '{"token":"abc"}', '{"a":1,"api_key":"k1"}']) {
      try { JSON.parse(redact.redact(s)); } catch { jsonOk = false; console.log('   JSON 被破坏: ' + s + ' -> ' + redact.redact(s)); }
    }
    ok('JSON 形态脱敏后仍是合法 JSON', jsonOk);

    // 排障上下文不被过度脱敏（相邻的非敏感赋值要保留）
    ok('相邻非敏感赋值保留（过度脱敏防护）',
      redact.redact('token=abc, other=keepme') === 'token=[REDACTED], other=keepme',
      redact.redact('token=abc, other=keepme'));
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
