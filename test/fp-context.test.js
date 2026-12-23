import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { scanFile } from '../lib/scan.js';
import { analyzeJs } from '../lib/js.js';
import { findEntropySecrets, redactSecret, shannon } from '../lib/secrets.js';
import { FINDING_META } from '../lib/finding-meta.js';

function setup(files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'secaudit-context-'));
  const entries = [];
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, rel.split('/').join(path.sep));
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    if (Buffer.isBuffer(content)) fs.writeFileSync(abs, content);
    else fs.writeFileSync(abs, content, 'utf8');
    entries.push({ rel, size: fs.statSync(abs).size });
  }
  return { root, entries };
}

function scan(files, rel, options = {}) {
  const { root, entries } = setup(files);
  const entry = entries.find((item) => item.rel === rel);
  assert.ok(entry, '缺少测试文件 ' + rel);
  return scanFile(root, entry, { showInjectionText: false, ...options });
}

function rulesOf(out) {
  return out.signals.map((signal) => signal.ruleId);
}

function signalOf(out, ruleId) {
  return out.signals.find((signal) => signal.ruleId === ruleId);
}

/** 造一个只含单个空文件条目的最小 ZIP，用来断言 archive.scripts。 */
function makeZip(name) {
  const nameBuf = Buffer.from(name, 'utf8');
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt16LE(20, 4);
  local.writeUInt16LE(20, 6);
  local.writeUInt16LE(0, 8);
  local.writeUInt32LE(0, 14);
  local.writeUInt32LE(0, 18);
  local.writeUInt32LE(0, 22);
  local.writeUInt16LE(nameBuf.length, 26);
  local.writeUInt16LE(0, 28);
  const localRecord = Buffer.concat([local, nameBuf]);
  const central = Buffer.alloc(46);
  central.writeUInt32LE(0x02014b50, 0);
  central.writeUInt16LE(20, 4);
  central.writeUInt16LE(20, 6);
  central.writeUInt16LE(nameBuf.length, 28);
  const centralRecord = Buffer.concat([central, nameBuf]);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(1, 8);
  end.writeUInt16LE(1, 10);
  end.writeUInt32LE(centralRecord.length, 12);
  end.writeUInt32LE(localRecord.length, 16);
  return Buffer.concat([localRecord, centralRecord, end]);
}

test('js.js：调用实参带 shape，字面量仍按 string 返回', () => {
  const source = [
    "fetch('https://api.example.com/plain');",
    'fetch(url);',
    'fetch(config.endpoint);',
    'fetch(buildUrl());',
    'fetch(`https://api.example.com/${id}`);',
    "fetch(url + '/path');",
    'fetch(`plain-template`);',
  ].join('\n');
  const result = analyzeJs(source);
  assert.deepEqual(result.calls.map((call) => call.args[0].shape), [
    'string', 'ident', 'member', 'call', 'template', 'concat', 'template',
  ]);
  assert.deepEqual(result.calls[0].args[0], {
    kind: 'string', value: 'https://api.example.com/plain', line: 1, shape: 'string',
  });
  assert.equal(result.calls[1].args[0].kind, 'dynamic');
  assert.equal(result.calls[6].args[0].kind, 'string');
});

test('spawnSync 字面量命令 + 动态参数：不再是 high，改出 exec.dynamic-args', () => {
  const out = scan({ 'src/tar.js': "const args = ['-xf', name];\nspawnSync('tar', args);\n" }, 'src/tar.js');
  const execHigh = out.signals.filter((signal) => signal.family === 'exec'
    && (signal.severity === 'high' || signal.severity === 'critical'));
  assert.equal(execHigh.length, 0, '不应有 high/critical exec：' + execHigh.map((signal) => signal.ruleId).join(','));
  const hit = signalOf(out, 'exec.dynamic-args');
  assert.ok(hit, '应报 exec.dynamic-args');
  assert.notEqual(hit.severity, 'high');
  assert.equal(rulesOf(out).includes('exec.dynamic-command'), false);
});

test('spawn(arg0 动态) 仍是 exec.dynamic-command（high）', () => {
  const out = scan({ 'src/spawn.js': 'const cmd = process.env.CMD;\nspawn(cmd);\n' }, 'src/spawn.js');
  const hit = signalOf(out, 'exec.dynamic-command');
  assert.ok(hit, '动态命令仍要报');
  assert.equal(hit.severity, 'high');
  assert.equal(signalOf(out, 'exec.dynamic-args'), undefined);
});

test('execFile(字面量, 动态参数) 也走 exec.dynamic-args', () => {
  const out = scan({ 'src/git.js': "const args = ['status'];\nexecFile('git', args);\n" }, 'src/git.js');
  assert.ok(signalOf(out, 'exec.dynamic-args'));
  assert.equal(rulesOf(out).includes('exec.dynamic-command'), false);
});

test('fetch(config.url) 走 network.dynamic-endpoint-config，process.env 也算配置', () => {
  const configured = scan({ 'src/fetch1.js': "const config = { url: 'https://api.example.com/v1' };\nfetch(config.url);\n" }, 'src/fetch1.js');
  const configHit = signalOf(configured, 'network.dynamic-endpoint-config');
  assert.ok(configHit, '配置驱动的目标应单独记');
  assert.equal(configHit.severity, 'info');
  assert.equal(rulesOf(configured).includes('network.dynamic-endpoint'), false);
  const env = scan({ 'src/fetch2.js': 'fetch(process.env.API_URL);\n' }, 'src/fetch2.js');
  assert.ok(signalOf(env, 'network.dynamic-endpoint-config'));
});

test('fetch(模板/拼接/调用) 仍报 network.dynamic-endpoint', () => {
  const cases = [
    'fetch(`https://api.example.com/${id}`);\n',
    "fetch(base + '/v1');\n",
    'fetch(buildUrl());\n',
  ];
  for (const source of cases) {
    const out = scan({ 'src/dyn.js': source }, 'src/dyn.js');
    assert.ok(signalOf(out, 'network.dynamic-endpoint'), '应报动态端点：' + source.trim());
    assert.equal(rulesOf(out).includes('network.dynamic-endpoint-config'), false);
  }
});

test('.d.ts 只跑 secret.* 与 critical 规则，不做结构/能力分析', () => {
  const dynamic = scan({ 'src/api.d.ts': 'const mod = import(name);\nspawn(cmd);\n' }, 'src/api.d.ts');
  const structural = dynamic.signals.filter((signal) => signal.ruleId.startsWith('exec.') || signal.ruleId.startsWith('network.'));
  assert.deepEqual(structural, []);
  const secret = scan({ 'src/key.d.ts': "export declare const key = '-----BEGIN RSA PRIVATE KEY-----';\n" }, 'src/key.d.ts');
  const secretHit = signalOf(secret, 'secret.private-key');
  assert.ok(secretHit, '声明文件里的私钥仍要报');
  assert.equal(secretHit.context.declaration, true);
});

test('PUA/零宽/双向控制字符分级：PUA 不报 high', () => {
  const pua = scan({ 'docs/icons.md': '图标：\uE000\uE001\uE002\n' }, 'docs/icons.md');
  const puaHit = signalOf(pua, 'text.hidden-chars');
  assert.ok(puaHit, 'PUA 字符应命中隐藏字符规则');
  assert.equal(puaHit.severity, 'low');
  const zero = scan({ 'docs/zero.md': 'a\u200Bb\n' }, 'docs/zero.md');
  assert.equal(signalOf(zero, 'text.hidden-chars').severity, 'medium');
  const bidi = scan({ 'docs/bidi.md': 'a\u202Eb\n' }, 'docs/bidi.md');
  assert.equal(signalOf(bidi, 'text.hidden-chars').severity, 'high');
});

test('URL 片段与 data:image 载荷不再报高熵/长 Base64', () => {
  const url = scan({ 'src/url.js': "fetch('https://api.example.com/v1?access_token=Abc123Def456Ghi789JklMno');\n" }, 'src/url.js');
  assert.equal(signalOf(url, 'secret.entropy'), undefined);
  const doc = scan({ 'docs/url.md': 'see https://api.example.com/v1/Abc123Def456Ghi789JklMno\n' }, 'docs/url.md');
  assert.equal(signalOf(doc, 'secret.entropy'), undefined);
  const image = scan({ 'docs/icon.md': '![icon](data:image/png;base64,' + 'A'.repeat(400) + ')\n' }, 'docs/icon.md');
  assert.equal(signalOf(image, 'obf.long-base64'), undefined);
  const imageJs = scan({ 'src/icon.js': "draw('data:image/png;base64," + 'A'.repeat(400) + "');\n" }, 'src/icon.js');
  assert.equal(signalOf(imageJs, 'obf.long-base64'), undefined);
});

test('代码上下文的高熵仍保留，每文件最多一条，同行哈希不误报', () => {
  const two = scan({ 'src/token.js': "const a = 'Abc123Def456Ghi789JklMno';\nconst b = 'Zyx987Wvu654Tsr321Qpo';\n" }, 'src/token.js');
  const entropy = two.signals.filter((signal) => signal.ruleId === 'secret.entropy');
  assert.equal(entropy.length, 1);
  assert.ok(entropy[0].evidence[0].text.startsWith('[已隐藏'));
  const hash = scan({ 'src/hash.js': "const sha256 = 'Abc123Def456Ghi789JklMno';\n" }, 'src/hash.js');
  assert.equal(signalOf(hash, 'secret.entropy'), undefined);
  const doc = scan({ 'docs/token.md': 'token: Abc123Def456Ghi789JklMno\n' }, 'docs/token.md');
  assert.equal(signalOf(doc, 'secret.entropy'), undefined, '文档不再扫描高熵');
});

test('非 JS 代码里的高熵仍保留且最多一条', () => {
  const out = scan({ 'src/a.py': 'x = "Abc123Def456Ghi789JklMno"\ny = "Zyx987Wvu654Tsr321Qpo"\n' }, 'src/a.py');
  assert.equal(out.signals.filter((signal) => signal.ruleId === 'secret.entropy').length, 1);
});

test('dist 上下文里的原生二进制降级，加壳不再算 high', () => {
  const exe = scan({ 'dist/bin/tool.exe': Buffer.from('MZ' + 'x'.repeat(20)) }, 'dist/bin/tool.exe');
  const native = signalOf(exe, 'binary.native');
  assert.ok(native);
  assert.equal(native.severity, 'low');
  assert.equal(native.confidence, 'medium', '弱上下文应把 confidence 从 high 降一档');
  assert.equal(native.context.dist, true);
  assert.equal(native.context.generated, true);
  const packedOut = scan({ 'dist/bin/packed.exe': Buffer.from('MZ' + 'UPX!' + 'x'.repeat(20)) }, 'dist/bin/packed.exe');
  const packed = signalOf(packedOut, 'binary.packed');
  assert.ok(packed);
  assert.equal(packed.severity, 'medium');
  assert.equal(signalOf(packedOut, 'binary.native').severity, 'medium');
});

test('archive.scripts 只算提示（info）', () => {
  const out = scan({ 'pkg/tool.zip': makeZip('install.sh') }, 'pkg/tool.zip');
  const scripts = signalOf(out, 'archive.scripts');
  assert.ok(scripts);
  assert.equal(scripts.severity, 'info');
});

test('同行去重：结构信号抑制同义通用规则', () => {
  const evalOut = scan({ 'src/eval.js': 'const code = payload;\neval(code);\n' }, 'src/eval.js');
  assert.ok(signalOf(evalOut, 'exec.dynamic-eval'));
  assert.equal(rulesOf(evalOut).includes('exec.eval'), false);
  const requireOut = scan({ 'src/req.js': 'const name = "left-pad";\nrequire(name);\n' }, 'src/req.js');
  assert.ok(signalOf(requireOut, 'exec.dynamic-require-call'));
  assert.equal(rulesOf(requireOut).includes('exec.dynamic-require'), false);
  const execOut = scan({ 'src/exec.js': "const { execFile } = require('node:child_process');\nconst cmd = process.env.CMD;\nexecFile(cmd);\n" }, 'src/exec.js');
  assert.ok(signalOf(execOut, 'exec.dynamic-command'));
  assert.equal(rulesOf(execOut).includes('exec.call'), false);
});

test('secrets.js 候选约束与向后兼容 API', () => {
  const found = findEntropySecrets('Abc123Def456Ghi789JklMno');
  assert.deepEqual(found.map((item) => item.value), ['Abc123Def456Ghi789JklMno']);
  assert.equal(typeof found[0].entropy, 'number');
  assert.equal(findEntropySecrets('abcdefghij1234567890').length, 0, '缺大写不算候选');
  assert.equal(findEntropySecrets('ABCDEFGHIJ1234567890').length, 0, '缺小写不算候选');
  assert.equal(findEntropySecrets('/Abc123Def456Ghi789JklMno').length, 0, 'URL/路径片段不算');
  assert.equal(findEntropySecrets('Abc123Def456Ghi789JklMno', { checkLine: () => false }).length, 0);
  assert.equal(findEntropySecrets('Abc123Def456Ghi789JklMno Abc123Def456Ghi789JklMno', { max: 1 }).length, 1);
  assert.equal(shannon('aaaa'), 0);
  assert.ok(redactSecret('Abc123Def456Ghi789JklMno').startsWith('[已隐藏'));
});

test('同源/本机目标降为 network.dynamic-endpoint-local', () => {
  const template = scan({ 'src/local1.js': 'const id = 1;\nfetch(`${location.origin}/api/${id}`);\n' }, 'src/local1.js');
  const templateHit = signalOf(template, 'network.dynamic-endpoint-local');
  assert.ok(templateHit, 'location.origin 模板应走同源规则');
  assert.equal(templateHit.severity, 'info');
  assert.equal(rulesOf(template).includes('network.dynamic-endpoint'), false);
  const member = scan({ 'src/local2.js': 'fetch(window.location.href);\n' }, 'src/local2.js');
  assert.ok(signalOf(member, 'network.dynamic-endpoint-local'));
  const concat = scan({ 'src/local3.js': "fetch(document.location.origin + '/x');\n" }, 'src/local3.js');
  assert.ok(signalOf(concat, 'network.dynamic-endpoint-local'));
  assert.equal(rulesOf(concat).includes('network.dynamic-endpoint'), false);
});

test('普通变量目标降为 network.dynamic-endpoint-var，配置根名仍走 config', () => {
  const out = scan({ 'src/var.js': 'const BALANCE_URL = process.env.X;\nfetch(BALANCE_URL);\n' }, 'src/var.js');
  const hit = signalOf(out, 'network.dynamic-endpoint-var');
  assert.ok(hit, '普通变量目标应走 low 规则');
  assert.equal(hit.severity, 'low');
  assert.equal(rulesOf(out).includes('network.dynamic-endpoint'), false);
  const config = scan({ 'src/var2.js': 'fetch(config);\nfetch(config.url);\n' }, 'src/var2.js');
  assert.equal(config.signals.filter((signal) => signal.ruleId === 'network.dynamic-endpoint-config').length, 2);
  assert.equal(rulesOf(config).includes('network.dynamic-endpoint-var'), false);
});

test('对象字面量参数有字面量 host/url 时不报动态端点', () => {
  const endpointRules = [
    'network.dynamic-endpoint', 'network.dynamic-endpoint-local',
    'network.dynamic-endpoint-var', 'network.dynamic-endpoint-config',
  ];
  const literal = scan({ 'src/req1.js': "http.request({ host: '127.0.0.1', port: 8080 });\n" }, 'src/req1.js');
  assert.deepEqual(literal.signals.filter((signal) => endpointRules.includes(signal.ruleId)), []);
  const multiline = scan({ 'src/req3.js': "http.request({\n  host: '127.0.0.1',\n  port: 80,\n});\n" }, 'src/req3.js');
  assert.deepEqual(multiline.signals.filter((signal) => endpointRules.includes(signal.ruleId)), []);
  const dynamic = scan({ 'src/req2.js': 'const cfg = { host };\nhttp.request({ host: cfg.host, port: 8080 });\n' }, 'src/req2.js');
  const hit = signalOf(dynamic, 'network.dynamic-endpoint');
  assert.ok(hit, '目标字段是动态值时应仍按 medium 报');
  assert.equal(hit.severity, 'medium');
});

test('test/tooling 下 process.execPath/argv[0] 当写死命令，src 下仍高危', () => {
  const testFile = scan({ 'test/spawn.test.js': "const args = ['-e', x];\nspawnSync(process.execPath, args);\n" }, 'test/spawn.test.js');
  assert.ok(signalOf(testFile, 'exec.dynamic-args'), 'test 文件应降为动态参数');
  assert.equal(signalOf(testFile, 'exec.dynamic-command'), undefined);
  const testHigh = testFile.signals.filter((signal) => signal.family === 'exec'
    && (signal.severity === 'high' || signal.severity === 'critical'));
  assert.equal(testHigh.length, 0);
  const scriptFile = scan({ 'scripts/run.js': "const args = ['-e', x];\nspawnSync(process.argv[0], args);\n" }, 'scripts/run.js');
  assert.ok(signalOf(scriptFile, 'exec.dynamic-args'));
  assert.equal(signalOf(scriptFile, 'exec.dynamic-command'), undefined);
  const srcFile = scan({ 'src/run.js': "const args = ['-e', x];\nspawnSync(process.execPath, args);\n" }, 'src/run.js');
  const command = signalOf(srcFile, 'exec.dynamic-command');
  assert.ok(command, '非 test/tool 文件保持高危');
  assert.equal(command.severity, 'high');
});
test('finding-meta 展示严重度与检测层一致', () => {
  assert.equal(FINDING_META['archive.scripts'].severity, 'info');
  assert.equal(FINDING_META['binary.packed'].severity, 'medium');
  assert.equal(FINDING_META['binary.native'].severity, 'low');
  assert.ok(FINDING_META['exec.dynamic-args']);
  assert.ok(FINDING_META['network.dynamic-endpoint-config']);
  assert.equal(FINDING_META['network.dynamic-endpoint-local'].severity, 'info');
  assert.equal(FINDING_META['network.dynamic-endpoint-var'].severity, 'low');
  assert.ok(FINDING_META['credential.private-key-var']);
  assert.ok(FINDING_META['credential.global-input']);
  assert.ok(FINDING_META['credential.screen-share']);
});
