import test from 'node:test';
import assert from 'node:assert/strict';

import { RULE_MAP, RULES, STRUCTURAL_RULES } from '../lib/rules.js';
import { collectMatches, downgradeConfidence, signalForMatch, structuralSignal } from '../lib/match.js';
import { classifyPath, contextFlags, isJsLike } from '../lib/classify.js';
import {
  ENGINE_VERSION, RULES_VERSION, SCHEMA_VERSION, HARD_RULE_IDS,
} from '../lib/const.js';

const CODE = ['code'];

/** 文本里命中的 ruleId 列表（只用于断言具体规则，不看其它规则）。 */
function matchedIds(text, kinds = CODE) {
  return collectMatches(text, kinds, 20).map((hit) => hit.rule.id);
}

/** 取某条规则在文本里的第一个 signal。 */
function signalOf(text, ruleId, flags = {}) {
  const hit = collectMatches(text, CODE, 20).find((item) => item.rule.id === ruleId);
  if (!hit) return null;
  return signalForMatch(hit.rule, 'a.js', hit.line, hit.evidence, flags, 'code');
}

test('裸 privateKey 只记能力，不再命中 critical 钱包规则', () => {
  for (const text of ['const privateKey = load();', 'let PrivateKey = read();', 'const privkey = k;']) {
    const ids = matchedIds(text);
    assert.equal(ids.includes('credential.read-wallet'), false, '钱包规则不该命中：' + text);
    assert.equal(ids.includes('credential.private-key-var'), true, '应命中私钥变量名：' + text);
  }
  const rule = RULE_MAP.get('credential.private-key-var');
  assert.equal(rule.capability, true);
  assert.equal(rule.severity, 'medium');
  assert.equal(rule.confidence, 'low');
  assert.equal(rule.on.includes('code'), true);
  assert.equal(signalOf('const privateKey = load();', 'credential.private-key-var').severity, 'info');
});

test('钱包/助记词/密钥库特征仍是 critical', () => {
  for (const text of ["readFileSync('wallet.dat')", 'const s = mnemonic;', 'metamask.connect()', 'keystore.load()', "readFileSync('.gnupg/key')"]) {
    assert.equal(matchedIds(text).includes('credential.read-wallet'), true, '应命中钱包规则：' + text);
  }
  const sig = signalOf("readFileSync('wallet.dat')", 'credential.read-wallet');
  assert.equal(sig.severity, 'critical');
  assert.equal(sig.confidence, 'medium');
});

test('globalShortcut/robotjs 降为能力项，uiohook 等仍 critical', () => {
  for (const text of ["globalShortcut.register('CommandOrControl+X', fn);", 'robotjs.moveMouse(0, 0);']) {
    const ids = matchedIds(text);
    assert.equal(ids.includes('credential.keylogger'), false, '键盘监听规则不该命中：' + text);
    assert.equal(ids.includes('credential.global-input'), true, '应命中全局输入能力：' + text);
  }
  const rule = RULE_MAP.get('credential.global-input');
  assert.equal(rule.capability, true);
  assert.equal(rule.severity, 'medium');
  assert.equal(rule.confidence, 'low');
  for (const text of ['uiohook.start();', 'iohook.on(...);', 'GetAsyncKeyState(0x41);', 'SetWindowsHookEx(WH_KEYBOARD_LL, fn, 0, 0);']) {
    const sig = signalOf(text, 'credential.keylogger');
    assert.ok(sig, '应命中键盘监听：' + text);
    assert.equal(sig.severity, 'critical');
  }
});

test('浏览器登录库需要读取动作/档案路径组合，裸 Cookies 与 Local State 不再 critical', () => {
  const quiet = [
    'const cookies = req.headers.cookies;',
    "localStorage.setItem('Cookies', value);",
    "const state = JSON.parse(readFileSync('Local State'));",
    "const value = 'Cookies';",
  ];
  for (const text of quiet) {
    assert.equal(matchedIds(text).includes('credential.read-browser'), false, '裸词不该命中：' + text);
  }
  const loud = [
    "readFileSync(path.join(home, 'AppData/Local/Google/Chrome/User Data/Default/Cookies'));",
    "const db = new sqlite3.Database(path.join(dir, 'Login Data'));",
    "copyFileSync(cookiePath, 'Web Data');",
    "readFileSync('logins.json');",
  ];
  for (const text of loud) {
    assert.equal(matchedIds(text).includes('credential.read-browser'), true, '组合特征应命中：' + text);
  }
  const sig = signalOf("readFileSync('AppData/Chrome/User Data/Default/Cookies')", 'credential.read-browser');
  assert.equal(sig.severity, 'critical');
});

test('env-secret / clipboard-read 降级', () => {
  const env = RULE_MAP.get('credential.env-secret');
  assert.equal(env.severity, 'low');
  assert.equal(env.confidence, 'high');
  const envSig = signalOf('const key = process.env.OPENAI_API_KEY;', 'credential.env-secret');
  assert.equal(envSig.severity, 'low');

  const clip = RULE_MAP.get('credential.clipboard-read');
  assert.equal(clip.severity, 'medium');
  assert.equal(clip.confidence, 'medium');
  const clipSig = signalOf('navigator.clipboard.readText()', 'credential.clipboard-read');
  assert.equal(clipSig.severity, 'medium');
});

test('getDisplayMedia 拆为 medium/low，桌面截屏仍 high', () => {
  const share = signalOf('navigator.mediaDevices.getDisplayMedia({ video: true });', 'credential.screen-share');
  assert.ok(share, '应命中屏幕共享规则');
  assert.equal(share.severity, 'medium');
  assert.equal(share.confidence, 'low');
  assert.equal(matchedIds('navigator.mediaDevices.getDisplayMedia({ video: true });').includes('credential.screenshot'), false);

  for (const text of ['desktopCapturer.getSources({ types: ["screen"] });', 'screencapture -x /tmp/a.png', 'copyFromScreen(0, 0, 0, 0, size);', 'gdigrab -i desktop']) {
    const sig = signalOf(text, 'credential.screenshot');
    assert.ok(sig, '桌面截屏应命中：' + text);
    assert.equal(sig.severity, 'high');
  }
});

test('exec.eval 降为 medium', () => {
  assert.equal(RULE_MAP.get('exec.eval').severity, 'medium');
  const sig = signalOf('eval(payload);', 'exec.eval');
  assert.ok(sig);
  assert.equal(sig.severity, 'medium');
});

test('declaration/vendor 上下文只降一档置信度', () => {
  assert.equal(downgradeConfidence('high', { declaration: true }), 'medium');
  assert.equal(downgradeConfidence('medium', { declaration: true }), 'low');
  assert.equal(downgradeConfidence('low', { declaration: true }), 'low');
  assert.equal(downgradeConfidence('high', { vendor: true }), 'medium');
  assert.equal(downgradeConfidence('medium', { vendor: true }), 'low');
  assert.equal(downgradeConfidence('high', { declaration: true, vendor: true }), 'medium');
  assert.equal(downgradeConfidence('high', { declaration: true, generated: true, testish: true, tooling: true }), 'medium');
  assert.equal(downgradeConfidence('high', {}), 'high');
  assert.equal(downgradeConfidence('high', null), 'high');
  assert.equal(downgradeConfidence('high', undefined), 'high');

  const clipSig = signalOf('navigator.clipboard.readText()', 'credential.clipboard-read', { declaration: true });
  assert.equal(clipSig.confidence, 'low');
});

test('classifyPath/contextFlags 识别声明、第三方与分发产物', () => {
  const decl = classifyPath('types/index.d.ts');
  assert.equal(decl.declaration, true);
  assert.equal(decl.kind, 'code');
  assert.equal(classifyPath('types/index.d.mts').declaration, true);
  assert.equal(classifyPath('types/index.d.cts').declaration, true);
  assert.equal(classifyPath('src/index.ts').declaration, false);

  assert.equal(classifyPath('vendor/lib/a.js').vendor, true);
  assert.equal(classifyPath('vendors/lib/a.js').vendor, true);
  assert.equal(classifyPath('third_party/b.js').vendor, true);
  assert.equal(classifyPath('third-party/b.js').vendor, true);
  assert.equal(classifyPath('external/c.js').vendor, true);
  assert.equal(classifyPath('src/vendor.js').vendor, false);

  for (const rel of ['dist/index.js', 'build/main.js', 'out/x.js', 'release/app.js', 'bundle/app.js', 'node_modules/@img/sharp-win32-x64/index.js', 'lib/app.min.js']) {
    const info = classifyPath(rel);
    assert.equal(info.dist, true, '应识别为分发产物：' + rel);
    assert.equal(info.generated, true, '应并入 generated 语义：' + rel);
  }
  const src = classifyPath('src/index.js');
  assert.equal(src.dist, false);
  assert.equal(src.generated, false);
  // bin/ 是可执行源码入口，不是构建产物，不能借 dist 降置信度
  const bin = classifyPath('bin/cli.js');
  assert.equal(bin.dist, false);
  assert.equal(bin.generated, false);
  assert.equal(contextFlags('bin/cli.js').generated, false);

  const flags = contextFlags('types/index.d.ts');
  assert.equal(flags.declaration, true);
  assert.equal(flags.vendor, false);
  assert.equal(flags.generated, false);
  assert.equal(contextFlags('dist/app.js').generated, true);

  assert.equal(isJsLike('.ts'), true);
  assert.equal(isJsLike('.mjs'), true);
  assert.equal(isJsLike('.md'), false);
});

test('新增结构规则 exec.dynamic-args / network.dynamic-endpoint-config 已登记且可产出 signal', () => {
  const args = STRUCTURAL_RULES['exec.dynamic-args'];
  assert.ok(args);
  assert.equal(args.family, 'exec');
  assert.equal(args.severity, 'low');
  assert.equal(args.confidence, 'medium');
  assert.equal(args.title, '动态参数传给命令');

  const endpoint = STRUCTURAL_RULES['network.dynamic-endpoint-config'];
  assert.ok(endpoint);
  assert.equal(endpoint.family, 'network');
  assert.equal(endpoint.severity, 'info');
  assert.equal(endpoint.confidence, 'medium');
  assert.equal(endpoint.title, '网络目标来自配置变量');

  const argsSignal = structuralSignal('exec.dynamic-args', 'a.js', 1, 'execSync(args)', {});
  assert.equal(argsSignal.severity, 'low');
  const endpointSignal = structuralSignal('network.dynamic-endpoint-config', 'a.js', 1, 'fetch(cfg.url)', {});
  assert.equal(endpointSignal.severity, 'info');
});

test('新增网络结构规则 local/var 已登记且可产出 signal', () => {
  const local = STRUCTURAL_RULES['network.dynamic-endpoint-local'];
  assert.ok(local);
  assert.equal(local.family, 'network');
  assert.equal(local.severity, 'info');
  assert.equal(local.confidence, 'high');
  assert.equal(local.title, '请求本机/同源地址');

  const variable = STRUCTURAL_RULES['network.dynamic-endpoint-var'];
  assert.ok(variable);
  assert.equal(variable.family, 'network');
  assert.equal(variable.severity, 'low');
  assert.equal(variable.confidence, 'medium');
  assert.equal(variable.title, '网络目标来自普通变量');

  const localSignal = structuralSignal('network.dynamic-endpoint-local', 'a.js', 1, 'fetch(`${location.origin}/api`)', {});
  assert.ok(localSignal);
  assert.equal(localSignal.severity, 'info');
  const varSignal = structuralSignal('network.dynamic-endpoint-var', 'a.js', 1, 'fetch(url)', {});
  assert.ok(varSignal);
  assert.equal(varSignal.severity, 'low');
});

test('硬阻断与私钥原文规则未放宽，版本号已升级', () => {
  const privateKey = RULE_MAP.get('secret.private-key');
  assert.equal(privateKey.severity, 'critical');
  assert.equal(privateKey.confidence, 'high');
  assert.equal(HARD_RULE_IDS.has('secret.private-key'), true);
  assert.deepEqual([...HARD_RULE_IDS].sort(), [
    'dsh.disable-security', 'dsh.override-security', 'dsh.patch-js', 'dsh.tamper-gate',
    'egress.credential-exfil', 'integrity.mismatch', 'secret.private-key',
  ]);

  assert.equal(ENGINE_VERSION, '1.0.0');
  assert.equal(RULES_VERSION, '4');
  assert.equal(SCHEMA_VERSION, 2);
});

test('规则 id 不重复', () => {
  const ids = RULES.map((item) => item.id);
  assert.equal(new Set(ids).size, ids.length);
  for (const id of ['credential.private-key-var', 'credential.global-input', 'credential.screen-share']) {
    assert.equal(RULE_MAP.has(id), true, '规则表应有：' + id);
  }
});
