// CLI 存储层 + 出网策略 + 分帧器测试。
// 沿用仓库自研 runner 形态：node test/cli-store.js 直接运行。
// 覆盖：原子写、owner 隔离、集合损坏降级、白名单拒绝私网/正则/非法端口、
//       分帧边界（4MB 上限、超长行、非 JSON、跨包 UTF-8）。

'use strict';

const os = require('os');
const path = require('path');
const fs = require('fs');

// 必须在 require 存储层之前设置数据目录（lib/store.js 在 require 时解析 DATA_DIR）。
const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'a2m-cli-store-'));
process.env.A2M_DATA_DIR = path.join(TMP_DIR, 'data');
process.env.A2M_CLI_DIR = path.join(TMP_DIR, 'data', 'cli');

const cliStore = require(path.join(__dirname, '..', 'lib', 'cli', 'store.js'));
const policy = require(path.join(__dirname, '..', 'lib', 'cli', 'policy.js'));
const frame = require(path.join(__dirname, '..', 'lib', 'cli', 'frame.js'));

let pass = 0, fail = 0;
function ok(name, cond, detail) {
  if (cond) { pass++; console.log('PASS ' + name); }
  else { fail++; console.log('FAIL ' + name + (detail !== undefined ? ' | ' + detail : '')); }
}

const OWNER_A = 'a'.repeat(64);
const OWNER_B = 'b'.repeat(64);

function main() {
  // ------------------------------------------------------------------
  // 1) 集合读写 + 原子写（tmp + rename）
  // ------------------------------------------------------------------
  {
    const list = cliStore.readServers();
    ok('初始 servers 为空数组', Array.isArray(list) && list.length === 0);

    cliStore.writeServers([{ id: 's1', ownerHash: OWNER_A }]);
    const raw = fs.readFileSync(path.join(cliStore.CLI_DIR, 'servers.json'), 'utf8');
    ok('servers.json 落盘为合法 JSON', JSON.parse(raw).length === 1);
    ok('写入后无残留 .tmp 文件', !fs.existsSync(path.join(cliStore.CLI_DIR, 'servers.json.tmp')));

    // 读-改-写：mutate 是原子的
    const r = cliStore.mutateServers(l => { l.push({ id: 's2', ownerHash: OWNER_B }); return l; });
    ok('mutateServers 成功', r.ok === true);
    ok('mutateServers 后有 2 条', cliStore.readServers().length === 2);
  }

  // ------------------------------------------------------------------
  // 2) owner 隔离
  // ------------------------------------------------------------------
  {
    const owned = cliStore.filterOwned(cliStore.readServers(), OWNER_A);
    ok('owner A 只看到自己 1 条', owned.length === 1 && owned[0].id === 's1');
    const mine = cliStore.findOwned(cliStore.readServers(), OWNER_A, 's2');
    ok('owner A 取不到 owner B 的记录（返回 null，不泄露存在性）', mine === null);
    const none = cliStore.findOwned(cliStore.readServers(), '', 's1');
    ok('无 owner 身份时取不到任何记录', none === null);
    ok('assertOwner 判定正确', cliStore.assertOwner({ ownerHash: OWNER_A }, OWNER_A) === true
      && cliStore.assertOwner({ ownerHash: OWNER_A }, OWNER_B) === false);
  }

  // ------------------------------------------------------------------
  // 3) 集合损坏降级（不崩服务）
  // ------------------------------------------------------------------
  {
    fs.writeFileSync(path.join(cliStore.CLI_DIR, 'versions.json'), '{ 坏掉的 JSON', 'utf8');
    const v = cliStore.readVersions();
    ok('损坏的集合降级为空数组', Array.isArray(v) && v.length === 0);
    // 修复后能正常写回
    cliStore.writeVersions([{ id: 'v1' }]);
    ok('损坏修复后可正常读写', cliStore.readVersions().length === 1);
  }

  // ------------------------------------------------------------------
  // 4) 私网地址判定（IPv4 全部段 + IPv6）
  // ------------------------------------------------------------------
  {
    const privates = [
      '0.0.0.0', '10.1.2.3', '127.0.0.1', '169.254.169.254', '172.16.0.1', '172.31.255.255',
      '192.168.1.1', '100.64.0.1', '224.0.0.1', '255.255.255.255', '::', '::1',
      'fe80::1', 'fc00::1', 'fd12:3456::1', '::ffff:127.0.0.1', 'ff02::1'
    ];
    let allPriv = true;
    for (const ip of privates) {
      if (!policy.isPrivateAddress(ip)) { allPriv = false; console.log('   漏判私网地址: ' + ip); }
    }
    ok('全部私网/特殊地址被判定为私网', allPriv);
    ok('公网地址不被误判', policy.isPrivateAddress('8.8.8.8') === false);
    ok('公网 IPv6 不被误判', policy.isPrivateAddress('2606:4700:4700::1111') === false);
    ok('无法识别的输入保守判为私网', policy.isPrivateAddress('not-an-ip') === true);
    ok('空输入保守判为私网', policy.isPrivateAddress('') === true);
  }

  // ------------------------------------------------------------------
  // 5) 白名单解析：精确域名 + *. 前缀，**拒绝正则**
  // ------------------------------------------------------------------
  {
    const exact = policy.parseAllowEntry('api.example.com');
    ok('精确域名解析成功', exact.ok === true && exact.suffix === false && exact.host === 'api.example.com');

    const wild = policy.parseAllowEntry('*.example.com');
    ok('*. 前缀解析成功', wild.ok === true && wild.suffix === true && wild.host === 'example.com');

    const re = policy.parseAllowEntry('.*example.com');
    ok('拒绝正则形态', re.ok === false, JSON.stringify(re));

    const re2 = policy.parseAllowEntry('api.*.example.com');
    ok('拒绝中间通配', re2.ok === false);

    const re3 = policy.parseAllowEntry('^(api|web)\\.example\\.com$');
    ok('拒绝正则锚点写法', re3.ok === false);

    const ip = policy.parseAllowEntry('8.8.8.8');
    ok('拒绝 IP 字面量', ip.ok === false);

    const local = policy.parseAllowEntry('foo.internal');
    ok('拒绝内网后缀域名', local.ok === false);

    const badPort = policy.parseAllowEntry('api.example.com:22');
    ok('拒绝 22 端口', badPort.ok === false);

    const okPort = policy.parseAllowEntry('api.example.com:443');
    ok('显式端口 443 解析成功', okPort.ok === true && okPort.port === 443);

    const badPort2 = policy.parseAllowEntry('api.example.com:8443');
    ok('拒绝 8443（端口白名单仅 80/443）', badPort2.ok === false);

    const localhost = policy.parseAllowEntry('localhost');
    ok('拒绝 localhost', localhost.ok === false);
  }

  // ------------------------------------------------------------------
  // 6) 白名单匹配 + 默认 deny-all
  // ------------------------------------------------------------------
  {
    const empty = policy.createEgressPolicy({ allowlist: [] });
    ok('空白名单 = 默认 deny-all', empty.defaultDeny === true);
    ok('空白名单下任何域名都不放行', empty.isHostAllowed('api.example.com', 443) === false);
    const denied = empty.assertAllowed('api.example.com', 443);
    ok('空白名单 assertAllowed 返回拒绝', denied.ok === false);

    const p = policy.createEgressPolicy({ allowlist: ['api.example.com', '*.cdn.example.com'] });
    ok('精确域名命中', p.isHostAllowed('api.example.com', 443) === true);
    ok('精确域名不误伤子域', p.isHostAllowed('x.api.example.com', 443) === false);
    ok('*. 前缀命中子域', p.isHostAllowed('a.cdn.example.com', 443) === true);
    ok('*. 前缀不命中裸域', p.isHostAllowed('cdn.example.com', 443) === false);
    ok('无关域名被拒', p.isHostAllowed('evil.com', 443) === false);
    ok('非法端口被拒', p.assertAllowed('api.example.com', 22).ok === false);
    ok('端口不匹配被拒', p.assertAllowed('api.example.com', 8443).ok === false);
  }

  // ------------------------------------------------------------------
  // 7) DNS 重解析防 rebinding（注入 lookup，不依赖真实网络）
  // ------------------------------------------------------------------
  {
    const p = policy.createEgressPolicy({ allowlist: ['evil.example.com'] });
    const toPrivate = async (host) => [{ address: '169.254.169.254', family: 4 }];
    const toLoopback = async () => [{ address: '127.0.0.1', family: 4 }];
    const toUla = async () => [{ address: 'fc00::1', family: 6 }];
    const toPublic = async () => [{ address: '8.8.8.8', family: 4 }];
    const mixed = async () => [
      { address: '8.8.8.8', family: 4 },
      { address: '10.0.0.1', family: 4 }
    ];

    return Promise.all([
      p.resolveAndCheck('evil.example.com', 443, toPrivate).then(r => {
        ok('解析到云元数据地址被拒', r.ok === false);
      }),
      p.resolveAndCheck('evil.example.com', 443, toLoopback).then(r => {
        ok('解析到回环地址被拒', r.ok === false);
      }),
      p.resolveAndCheck('evil.example.com', 443, toUla).then(r => {
        ok('解析到 IPv6 ULA 被拒', r.ok === false);
      }),
      p.resolveAndCheck('evil.example.com', 443, mixed).then(r => {
        ok('多条记录中含一条私网即被拒（不只看第一条）', r.ok === false);
      }),
      p.resolveAndCheck('evil.example.com', 443, toPublic).then(r => {
        ok('全部公网地址放行', r.ok === true);
      }),
      p.resolveAndCheck('notallowed.example.com', 443, toPublic).then(r => {
        ok('不在白名单的域名在 DNS 阶段即被拒', r.ok === false);
      })
    ]).then(() => frameTests());
  }
}

// ---------------------------------------------------------------------------
// 分帧器边界
// ---------------------------------------------------------------------------
function frameTests() {
  const PING = '{"jsonrpc":"2.0","id":1,"method":"ping"}';

  // 1) 单帧
  {
    const d = frame.createFrameDecoder();
    const r = d.push(Buffer.from(PING + '\n', 'utf8'));
    ok('单帧解析成功', r.frames.length === 1 && r.frames[0] === PING);
    ok('无错误', r.errors.length === 0);
  }

  // 2) 半包
  {
    const d = frame.createFrameDecoder();
    const a = d.push(Buffer.from(PING.slice(0, 10), 'utf8'));
    ok('半包时无完整帧', a.frames.length === 0);
    ok('半包时 pendingBytes > 0', d.pendingBytes === 10, d.pendingBytes);
    const b = d.push(Buffer.from(PING.slice(10) + '\n', 'utf8'));
    ok('补齐后得到 1 帧', b.frames.length === 1 && b.frames[0] === PING);
    ok('补齐后 pendingBytes 归零', d.pendingBytes === 0);
  }

  // 3) 一包多帧
  {
    const d = frame.createFrameDecoder();
    const r = d.push(Buffer.from(PING + '\n' + PING + '\n', 'utf8'));
    ok('一包两帧得到 2 帧', r.frames.length === 2);
  }

  // 4) 跨包 UTF-8 多字节字符不被切断
  {
    const payload = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping', params: { text: '中文测试😀' } });
    const buf = Buffer.from(payload + '\n', 'utf8');
    const cut = buf.length - 5;   // 切断在多字节字符中间
    const d = frame.createFrameDecoder();
    const a = d.push(buf.slice(0, cut));
    const b = d.push(buf.slice(cut));
    ok('跨包 UTF-8 仍得到 1 帧', b.frames.length === 1, JSON.stringify(b.errors));
    ok('多字节字符未被破坏', b.frames.length === 1 && b.frames[0].includes('中文测试😀'));
    void a;
  }

  // 5) 空行忽略 + \r\n 宽容
  {
    const d = frame.createFrameDecoder();
    const r = d.push(Buffer.from('\n\n' + PING + '\r\n', 'utf8'));
    ok('空行被忽略、\\r 被剥离', r.frames.length === 1 && r.frames[0] === PING, JSON.stringify(r.errors));
  }

  // 6) 非 JSON 行
  {
    const d = frame.createFrameDecoder();
    const r = d.push(Buffer.from('hello world\n' + PING + '\n', 'utf8'));
    ok('非 JSON 行被丢弃', r.frames.length === 1);
    ok('非 JSON 行记 INVALID_JSON', r.errors.some(e => e.code === 'INVALID_JSON'));
  }

  // 7) JSON 但非 JSON-RPC
  {
    const d = frame.createFrameDecoder();
    const r = d.push(Buffer.from('{"a":1}\n', 'utf8'));
    ok('非 JSON-RPC 消息被丢弃', r.frames.length === 0);
    ok('非 JSON-RPC 记 PROTOCOL_VIOLATION', r.errors.some(e => e.code === 'PROTOCOL_VIOLATION'));
  }

  // 8) 4MB 上限
  {
    const d = frame.createFrameDecoder();
    const big = '{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"' + 'a'.repeat(frame.MAX_MESSAGE_BYTES) + '"}}';
    const r = d.push(Buffer.from(big + '\n', 'utf8'));
    ok('超 4MB 的帧被拒', r.frames.length === 0);
    ok('超 4MB 记 FRAME_TOO_LARGE', r.errors.some(e => e.code === 'FRAME_TOO_LARGE'));
    ok('超限后解码器不崩溃（仍可继续用）', typeof d.push === 'function');
  }

  // 9) 自定义上限
  {
    const d = frame.createFrameDecoder({ maxBytes: 64 });
    const r = d.push(Buffer.from('x'.repeat(100) + '\n', 'utf8'));
    ok('自定义上限生效', r.errors.some(e => e.code === 'FRAME_TOO_LARGE'));
  }

  // 10) flush 报不完整帧
  {
    const d = frame.createFrameDecoder();
    d.push(Buffer.from('{"jsonrpc":"2.0"', 'utf8'));
    const r = d.flush();
    ok('flush 报 FRAME_INCOMPLETE', r.errors.some(e => e.code === 'FRAME_INCOMPLETE'));
  }

  // 11) encodeFrame 单次原子写入
  {
    const buf = frame.encodeFrame({ jsonrpc: '2.0', id: 1, method: 'ping' });
    ok('encodeFrame 以 \\n 结尾', buf[buf.length - 1] === 0x0a);
    ok('encodeFrame 是合法 UTF-8 JSON', JSON.parse(buf.toString('utf8').trim()).method === 'ping');
  }

  // 12) validateJsonRpc
  {
    ok('合法 request 通过', frame.validateJsonRpc({ jsonrpc: '2.0', id: 1, method: 'ping' }).ok === true);
    ok('合法 notification 通过', frame.validateJsonRpc({ jsonrpc: '2.0', method: 'notifications/initialized' }).ok === true);
    ok('合法 response 通过', frame.validateJsonRpc({ jsonrpc: '2.0', id: 1, result: {} }).ok === true);
    ok('jsonrpc 版本错被拒', frame.validateJsonRpc({ jsonrpc: '1.0', method: 'ping' }).ok === false);
    ok('数组被拒', frame.validateJsonRpc([]).ok === false);
    ok('request 同时带 result 被拒', frame.validateJsonRpc({ jsonrpc: '2.0', id: 1, method: 'x', result: {} }).ok === false);
  }

  // 13) frame.js 是纯函数（不 require 任何模块）—— 运行面要 vendor 它
  {
    const src = fs.readFileSync(path.join(__dirname, '..', 'lib', 'cli', 'frame.js'), 'utf8');
    ok('frame.js 不含 require(', !/require\s*\(/.test(src));
    ok('frame.js 不含 child_process', !/child_process/.test(src));
  }

  console.log('\n=== ' + pass + '/' + (pass + fail) + ' PASS ===');
  process.exit(fail ? 1 : 0);
}

main();
