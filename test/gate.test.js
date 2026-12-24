import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';

import { digestDirectory } from '../lib/content-digest.js';
import { withFileLock } from '../lib/file-lock.js';

process.env.DSH_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'secaudit-gate-home-'));
const { recordPass, revokePass, gateCheck, gateStatus, clearGatePasses } = await import('../lib/gate.js');

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(HERE, '..');

function makeDir(files = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'secaudit-gate-'));
  const defaults = { 'package.json': JSON.stringify({ name: 'gate-demo', version: '1.0.0' }) };
  for (const [rel, content] of Object.entries({ ...defaults, ...files })) {
    const abs = path.join(root, rel.split('/').join(path.sep));
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, 'utf8');
  }
  return root;
}

const localSpec = (root) => ({ kind: 'local', dir: root, label: root });
const execution = (target, extra = {}) => ({ name: 'plugin_manager', arguments: { action: 'install_bundle', target, ...extra } });
const scanOf = (root) => ({ contentHash: digestDirectory(root).hash, gaps: [], truncated: false, errors: [] });
const validDecision = { level: 'allowed' };
const SHA = 'a'.repeat(40);

function clearLockBlockers() {
  const data = path.join(process.env.DSH_HOME, 'secaudit');
  for (const file of ['gate.json.lock']) {
    const abs = path.join(data, file);
    try {
      if (fs.statSync(abs).isDirectory()) fs.rmSync(abs, { recursive: true, force: true });
      else fs.rmSync(abs, { force: true });
    } catch { /* ignore */ }
  }
}

test.beforeEach(() => {
  clearLockBlockers();
  clearGatePasses();
});

function issueLocal(root, overrides = {}) {
  return recordPass({
    spec: localSpec(root),
    origin: { meta: {} },
    scan: scanOf(root),
    decision: validDecision,
    coverage: 'full',
    scanId: 'scan-local-0001',
    ttlMinutes: 10,
    ...overrides,
  });
}

function issueNpm(overrides = {}) {
  const spec = { kind: 'npm', pkg: 'demo', version: null, label: 'demo' };
  const origin = { meta: { version: '1.0.0', integrity: 'sha512-demo-integrity', tarball: 'https://registry.npmjs.org/demo/-/demo-1.0.0.tgz' } };
  return recordPass({
    spec, origin,
    scan: { contentHash: 'b'.repeat(64), gaps: [], truncated: false, errors: [] },
    decision: validDecision,
    coverage: 'full',
    scanId: 'scan-npm-0001',
    ...overrides,
  });
}

test('没有通行证时拦截；只处理 plugin_manager 安装类动作', () => {
  assert.match(gateCheck(execution('never-scanned@1.0.0')), /安装闸门/);
  assert.equal(gateCheck({ name: 'other_tool', arguments: { action: 'install_bundle', target: 'never-scanned@1.0.0' } }), undefined);
  assert.equal(gateCheck({ name: 'plugin_manager', arguments: { action: 'list_plugins' } }), undefined);
  assert.equal(gateCheck(execution('never-scanned@1.0.0')).includes('没有有效的审查通行证'), true);
});

test('本地扫描签票、消费一次后作废，并校验完整内容摘要', () => {
  const root = makeDir({ 'a.js': 'const x = 1;\n' });
  const pass = issueLocal(root);
  assert.ok(pass && pass.ttlMinutes === 10 && pass.version === 2);
  assert.equal(gateStatus().passes, 1);
  assert.equal(gateCheck(execution(root)), undefined);
  assert.equal(gateStatus().passes, 0);
  assert.match(gateCheck(execution(root)), /没有有效的审查通行证/);
});

test('等长改写并恢复 mtime 仍被完整摘要拦截', () => {
  const root = makeDir({ 'a.js': 'const x = 1;\n' });
  const file = path.join(root, 'a.js');
  const before = fs.statSync(file);
  issueLocal(root);
  fs.writeFileSync(file, 'const x = 2;\n', 'utf8');
  fs.utimesSync(file, before.atime, before.mtime);
  const message = gateCheck(execution(root));
  assert.match(message, /发生了变化|完整内容摘要不一致/);
  // 内容没恢复前票不会被消费掉；恢复为扫描时的字节后才重新可用。
  assert.equal(gateStatus().passes, 1);
  fs.writeFileSync(file, 'const x = 1;\n', 'utf8');
  assert.equal(gateCheck(execution(root)), undefined);
});

test('签票使用扫描时快照，不在签发时重算目录摘要', () => {
  const root = makeDir({ 'a.js': 'const x = 1;\n' });
  const snapshot = scanOf(root);
  fs.writeFileSync(path.join(root, 'a.js'), 'const x = 2;\n', 'utf8');
  const pass = recordPass({
    spec: localSpec(root), origin: { meta: {} }, scan: snapshot,
    decision: validDecision, coverage: 'full', scanId: 'scan-local-0002',
  });
  assert.ok(pass, '旧快照可以签票，但只绑定旧字节');
  assert.match(gateCheck(execution(root)), /发生了变化/);
});

test('blocked / needs-approval / partial / gaps / 非法摘要都会撤销旧票', () => {
  const root = makeDir({ 'a.js': 'const x = 1;\n' });
  const cases = [
    { label: 'blocked', overrides: { decision: { level: 'blocked' } } },
    { label: 'needs-approval', overrides: { decision: { level: 'needs-approval' } } },
    { label: 'coverage partial', overrides: { coverage: 'partial' } },
    { label: 'gaps even if full', overrides: { scan: { ...scanOf(root), gaps: [{ kind: 'read-limit' }] } } },
    { label: 'missing content hash', overrides: { scan: { ...scanOf(root), contentHash: 'abc' } } },
  ];
  for (const item of cases) {
    clearGatePasses();
    assert.ok(issueLocal(root), item.label + ' 前置允许票应存在');
    assert.equal(gateStatus().passes, 1);
    const result = issueLocal(root, item.overrides);
    assert.equal(result, null, item.label + ' 不应签新票');
    assert.equal(gateStatus().passes, 0, item.label + ' 必须撤销旧票');
    assert.match(gateCheck(execution(root)), /没有有效的审查通行证|安装闸门/, item.label);
  }
});

test('只豁免精确 @ugoiaxnuhc/dsh-plugin-secaudit 或当前包根，不用 basename 通配', () => {
  assert.equal(gateCheck(execution('@ugoiaxnuhc/dsh-plugin-secaudit')), undefined);
  assert.equal(gateCheck(execution(PKG_ROOT)), undefined);
  assert.equal(gateCheck(execution('npm:@ugoiaxnuhc/dsh-plugin-secaudit')), undefined);

  const parent = fs.mkdtempSync(path.join(os.tmpdir(), 'secaudit-self-'));
  const evil = path.join(parent, 'secaudit');
  fs.mkdirSync(evil, { recursive: true });
  fs.writeFileSync(path.join(evil, 'package.json'), '{"name":"secaudit"}');
  for (const target of ['secaudit', '@local/secaudit', '@evil/secaudit', 'https://github.com/evil/secaudit', evil]) {
    const result = gateCheck(execution(target));
    assert.equal(typeof result, 'string', '不得豁免 ' + target);
    assert.match(result, /安装闸门/);
  }
});

test('npm 票绑定解析后的精确版本、registry 与 integrity；不接受 latest/HEAD', () => {
  const pass = issueNpm();
  assert.ok(pass);
  assert.match(gateCheck(execution('demo')), /无法确定精确制品/);
  assert.match(gateCheck(execution('demo@latest')), /无法确定精确制品/);
  assert.match(gateCheck(execution('demo@2.0.0')), /没有有效的审查通行证/);
  assert.match(gateCheck(execution('demo@1.0.0', { registry: 'https://registry.npmmirror.com' })), /没有有效的审查通行证/);
  assert.equal(gateCheck(execution('demo@1.0.0', { registry: 'https://registry.npmjs.org/' })), undefined);
  assert.match(gateCheck(execution('demo@1.0.0')), /没有有效的审查通行证/);

  clearGatePasses();
  assert.equal(issueNpm({ origin: { meta: { version: '1.0.0', integrity: null } } }), null, '没有 integrity 不签票');
});

test('同一 npm 精确目标的新 blocked 结论撤销旧票', () => {
  assert.ok(issueNpm());
  assert.equal(issueNpm({ decision: { level: 'blocked' } }), null);
  assert.equal(gateStatus().passes, 0);
  assert.match(gateCheck(execution('demo@1.0.0')), /没有有效的审查通行证/);
});

test('GitHub 票绑定完整 commit；分支名不能复用旧票', () => {
  const spec = { kind: 'github', repo: 'Owner/Repo', ref: 'main', label: 'Owner/Repo', subdir: null };
  const origin = { meta: { commit: SHA } };
  const scan = { contentHash: 'c'.repeat(64), gaps: [], truncated: false, errors: [] };
  assert.ok(recordPass({ spec, origin, scan, decision: validDecision, coverage: 'full', scanId: 'scan-gh-0001' }));
  assert.match(gateCheck(execution('https://github.com/owner/repo/tree/main')), /无法确定精确制品/);
  assert.equal(gateCheck(execution('https://github.com/owner/repo/tree/' + SHA)), undefined);
  assert.match(gateCheck(execution('https://github.com/owner/repo/tree/' + SHA)), /没有有效的审查通行证/);

  assert.ok(recordPass({ spec, origin, scan, decision: validDecision, coverage: 'full', scanId: 'scan-gh-0002' }));
  assert.equal(gateCheck(execution('owner/repo#' + SHA)), undefined);

  clearGatePasses();
  assert.equal(recordPass({ spec, origin: { meta: { commit: null } }, scan, decision: validDecision, coverage: 'full' }), null);
});

test('裸包名不匹配本机已装目录的 local 票；显式本地路径才校验并放行', () => {
  const root = makeDir({ 'a.js': 'const x = 1;\n' });
  const pass = issueLocal(root, { spec: { kind: 'local', dir: root, label: 'my-plugin', installed: 'my-plugin' } });
  assert.ok(pass);
  // 同名 registry 安装不能拿 local 票；必须显式本地路径安装。
  const nameResult = gateCheck(execution('my-plugin'));
  assert.match(nameResult, /安装闸门/);
  assert.equal(gateCheck(execution(root)), undefined);
});

test('revokePass 支持 key / {spec,origin}，且持久化失败按失败关闭', () => {
  const root = makeDir({ 'a.js': 'const x = 1;\n' });
  issueLocal(root);
  assert.equal(revokePass({ spec: localSpec(root), origin: { meta: {} }, reason: 'test-revoke' }).revoked, true);
  assert.equal(gateStatus().passes, 0);
  issueLocal(root);
  assert.equal(revokePass({ spec: localSpec(root), origin: { meta: {} } }).revoked, true);

  issueLocal(root);
  const lockDir = path.join(process.env.DSH_HOME, 'secaudit', 'gate.json.lock');
  fs.mkdirSync(lockDir, { recursive: true });
  const blocked = gateCheck(execution(root));
  assert.match(blocked, /失败关闭|无法完成通行证/);
  assert.equal(gateStatus().passes, 1, '失败关闭时不能把票当作已消费');
  clearLockBlockers();
  assert.equal(gateCheck(execution(root)), undefined);
});

test('旧版 gate.json（没有 version:2）无效', () => {
  const root = makeDir({ 'a.js': 'const x = 1;\n' });
  issueLocal(root);
  const file = path.join(process.env.DSH_HOME, 'secaudit', 'gate.json');
  const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
  delete raw.passes[0].version;
  fs.writeFileSync(file, JSON.stringify(raw), 'utf8');
  assert.equal(gateStatus().passes, 0);
  assert.match(gateCheck(execution(root)), /没有有效的审查通行证/);
});

test('完整内容摘要确定、绑定字节与链接目标，不绑定 mtime', () => {
  const root = makeDir({ 'a.js': 'const x = 1;\n', 'sub/b.txt': 'hello' });
  const first = digestDirectory(root);
  assert.equal(first.complete, true);
  assert.equal(first.hash, digestDirectory(root).hash);
  const future = new Date(Date.now() + 86400000);
  fs.utimesSync(path.join(root, 'a.js'), future, future);
  assert.equal(digestDirectory(root).hash, first.hash, '只改 mtime 不应改变内容摘要');
  fs.writeFileSync(path.join(root, 'sub/b.txt'), 'hellO');
  assert.notEqual(digestDirectory(root).hash, first.hash, '等长字节变化必须改变摘要');
  fs.rmSync(path.join(root, 'sub/b.txt'));
  const linkType = process.platform === 'win32' ? 'junction' : 'dir';
  const targetA = fs.mkdtempSync(path.join(os.tmpdir(), 'secaudit-digest-a-'));
  const targetB = fs.mkdtempSync(path.join(os.tmpdir(), 'secaudit-digest-b-'));
  fs.writeFileSync(path.join(targetA, 'x.txt'), 'A');
  fs.writeFileSync(path.join(targetB, 'x.txt'), 'B');
  fs.symlinkSync(targetA, path.join(root, 'loop'), linkType);
  const withLink = digestDirectory(root);
  assert.ok(withLink.hash);
  fs.rmSync(path.join(root, 'loop'));
  fs.symlinkSync(targetB, path.join(root, 'loop'), linkType);
  assert.notEqual(digestDirectory(root).hash, withLink.hash, '链接目标变化必须改变摘要');
  fs.rmSync(path.join(root, 'loop'));
});

test('文件锁在持锁期间让其它线程等待，超时抛 ELOCKED', async () => {
  const file = path.join(process.env.DSH_HOME, 'lock-probe.lock');
  const lockUrl = new URL('../lib/file-lock.js', import.meta.url).href;
  const worker = new Worker([
    "const { parentPort, workerData } = require('node:worker_threads');",
    '(async () => {',
    "  const { withFileLock } = await import(workerData.url);",
    "  withFileLock(workerData.file, () => { parentPort.postMessage('locked'); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 260); });",
    "  parentPort.postMessage('done');",
    '})();',
  ].join('\n'), { eval: true, workerData: { url: lockUrl, file } });
  await new Promise((resolve, reject) => {
    worker.once('message', (message) => { if (message === 'locked') resolve(); });
    worker.once('error', reject);
  });
  const started = Date.now();
  withFileLock(file, () => 'acquired', { timeoutMs: 2000, pollMs: 5 });
  const elapsed = Date.now() - started;
  await new Promise((resolve, reject) => { worker.once('exit', resolve); worker.once('error', reject); });
  assert.ok(elapsed >= 150, '第二个持锁者应等待释放，实际等待 ' + elapsed + 'ms');

  fs.writeFileSync(file, 'stale', 'utf8');
  assert.throws(() => withFileLock(file, () => 'never', { timeoutMs: 30, pollMs: 5 }), (error) => error && error.code === 'ELOCKED');
  fs.rmSync(file, { force: true });
});

test('两个线程同时消费同一张票时只放行一个（锁内读取—校验—删除）', async () => {
  const root = makeDir({ 'a.js': 'const x = 1;\n' });
  assert.ok(issueLocal(root));
  const gateUrl = new URL('../lib/gate.js', import.meta.url).href;
  const start = Date.now() + 300;
  const consume = () => new Promise((resolve, reject) => {
    const worker = new Worker([
      "const { parentPort, workerData } = require('node:worker_threads');",
      '(async () => {',
      '  const { gateCheck } = await import(workerData.url);',
      '  while (Date.now() < workerData.start) { /* wait for the same barrier */ }',
      "  const result = gateCheck({ name: 'plugin_manager', arguments: { action: 'install_bundle', target: workerData.target } });",
      "  parentPort.postMessage(result === undefined ? 'ALLOW' : 'BLOCK');",
      '})();',
    ].join('\n'), { eval: true, workerData: { url: gateUrl, target: root, start } });
    worker.once('message', resolve);
    worker.once('error', reject);
    worker.once('exit', (code) => { if (code !== 0) reject(new Error('worker exit ' + code)); });
  });
  const outcomes = await Promise.all([consume(), consume()]);
  assert.deepEqual(outcomes.sort(), ['ALLOW', 'BLOCK']);
  assert.equal(gateStatus().passes, 0);
});
