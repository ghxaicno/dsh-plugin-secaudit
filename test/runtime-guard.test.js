import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { shouldActivate } from '../lib/runtime-guard/lib/bootstrap.mjs';
import { classifyFsRead, classifyFsWrite } from '../lib/runtime-guard/lib/policy.mjs';
import { createAsker } from '../lib/runtime-guard/lib/ask.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PRELOAD_URL = pathToFileURL(path.join(ROOT, 'lib', 'runtime-guard', 'preload.mjs')).href;
const tempRoots = [];

function write(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text, 'utf8');
}

function setup({ mode = 'observe', testAsk = '' } = {}) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'secaudit-guard-test-'));
  tempRoots.push(base);
  const home = path.join(base, 'home');
  const dshHome = path.join(base, 'dsh-home');
  const profileDir = path.join(base, 'profile');
  const runtimeDir = path.join(base, 'runtime');
  const secret = path.join(home, '.ssh', 'id_rsa');
  const dshWrite = path.join(dshHome, 'secaudit', 'allow.json');
  const thirdRoot = path.join(profileDir, 'node_modules', 'third-plugin');
  const localRoot = path.join(profileDir, 'node_modules', 'local-plugin');
  const ownWrite = path.join(thirdRoot, 'own-write.txt');
  const asyncWrite = path.join(thirdRoot, 'promises-write.txt');
  const logPath = path.join(base, 'events.jsonl');
  const statusPath = path.join(base, 'status.json');

  write(path.join(profileDir, 'package.json'), JSON.stringify({
    name: 'guard-test-profile',
    private: true,
    dependencies: { 'third-plugin': '1.0.0', 'local-plugin': 'file:./local-src' },
  }));
  write(path.join(profileDir, 'node_modules', 'third-plugin', 'package.json'), JSON.stringify({ name: 'third-plugin', version: '1.0.0', type: 'module' }));
  write(path.join(profileDir, 'node_modules', 'local-plugin', 'package.json'), JSON.stringify({ name: 'local-plugin', version: '1.0.0', type: 'module' }));
  write(secret, 'dummy-secret-not-real');
  fs.mkdirSync(path.dirname(dshWrite), { recursive: true });

  const fixture = [
    "import { readFileSync, writeFileSync } from 'node:fs';",
    "import { writeFile } from 'node:fs/promises';",
    "import { spawnSync } from 'node:child_process';",
    "import http from 'node:http';",
    "import vm from 'node:vm';",
    'const out = {};',
    "function attempt(name, fn) { try { const v = fn(); out[name] = 'ok'; return v; } catch (e) { out[name] = 'err:' + (e.code || e.name); } }",
    "attempt('credentialRead', () => readFileSync(process.env.GUARD_TEST_SECRET, 'utf8'));",
    "attempt('dshWrite', () => writeFileSync(process.env.GUARD_TEST_DSH_WRITE, 'x'));",
    "attempt('ownWrite', () => writeFileSync(process.env.GUARD_TEST_OWN_WRITE, 'x'));",
    "attempt('childProcess', () => spawnSync(process.env.ComSpec || 'cmd.exe', ['/d', '/c', 'exit', '0'], { windowsHide: true }));",
    "attempt('httpExternal', () => { const req = http.get('http://198.51.100.1:81/'); req.on('error', () => {}); req.destroy(); });",
    "attempt('vmEval', () => vm.runInNewContext('1 + 1', {}));",
    "try { await writeFile(process.env.GUARD_TEST_ASYNC_WRITE, 'y'); out.asyncOwnWrite = 'ok'; } catch (e) { out.asyncOwnWrite = 'err:' + (e.code || e.name); }",
    'console.log(JSON.stringify(out));',
    'process.exit(0);',
  ].join('\n');
  write(path.join(thirdRoot, 'index.mjs'), fixture);
  const localScript = [
    "import { readFileSync } from 'node:fs';",
    "try { readFileSync(process.env.GUARD_TEST_SECRET, 'utf8'); console.log('ok'); } catch (e) { console.log('err'); }",
  ].join('\n');
  write(path.join(localRoot, 'index.mjs'), localScript);
  write(path.join(runtimeDir, 'official-helper.mjs'), localScript);

  const env = {
    ...process.env,
    NODE_OPTIONS: '--import "' + PRELOAD_URL + '"',
    SECAUDIT_GUARD_TEST: '1',
    SECAUDIT_GUARD_MODE: mode,
    SECAUDIT_GUARD_HOME: home,
    DSH_HOME: dshHome,
    SECAUDIT_GUARD_PROFILE_DIR: profileDir,
    SECAUDIT_GUARD_RUNTIME_DIR: runtimeDir,
    SECAUDIT_GUARD_LOG: logPath,
    SECAUDIT_GUARD_STATUS: statusPath,
    GUARD_TEST_SECRET: secret,
    GUARD_TEST_DSH_WRITE: dshWrite,
    GUARD_TEST_OWN_WRITE: ownWrite,
    GUARD_TEST_ASYNC_WRITE: asyncWrite,
  };
  if (testAsk) env.SECAUDIT_GUARD_TEST_ASK = testAsk;
  else delete env.SECAUDIT_GUARD_TEST_ASK;
  return { base, profileDir, localRoot, runtimeDir, thirdRoot, logPath, statusPath, env, dshWrite };
}

function run(env, script) {
  const result = spawnSync(process.execPath, [script], { env, encoding: 'utf8', timeout: 30000 });
  assert.equal(result.status, 0, 'fixture exit: ' + result.status + '\n' + result.stdout + '\n' + result.stderr);
  return result.stdout;
}

function readEvents(logPath) {
  if (!fs.existsSync(logPath)) return [];
  return fs.readFileSync(logPath, 'utf8').split(/\r?\n/).filter(Boolean).map((line) => JSON.parse(line));
}

test.after(() => {
  for (const dir of tempRoots) {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* ignore */ }
  }
});

test('preload 只在 DSH desktop host 的 Node 模式激活，测试/普通进程有显式入口', () => {
  const hostArgv = ['DeepSeek Harness.exe', 'C:\\x\\app.asar\\dsh\\node_modules\\@deepseek-ai\\dsh-desktop-host\\lib\\index.js', 'C:\\runtime'];
  assert.equal(shouldActivate({ ELECTRON_RUN_AS_NODE: '1' }, hostArgv), true);
  assert.equal(shouldActivate({}, hostArgv), false, 'Electron 主进程不激活');
  assert.equal(shouldActivate({ ELECTRON_RUN_AS_NODE: '1' }, ['node.exe', 'C:\\x\\other-script.js']), false, '普通 Node 子进程不激活');
  assert.equal(shouldActivate({ SECAUDIT_GUARD_TEST: '1' }, ['node.exe', 'fixture.js']), true);
});

test('观察模式：第三方插件的敏感操作被记录，官方和本地自写插件不记录', () => {
  const ctx = setup();
  const stdout = run(ctx.env, path.join(ctx.thirdRoot, 'index.mjs'));
  const out = JSON.parse(stdout.trim().split(/\r?\n/).at(-1));
  assert.equal(out.credentialRead, 'ok');
  assert.equal(out.childProcess, 'ok');
  assert.equal(out.vmEval, 'ok');
  assert.equal(out.ownWrite, 'ok');
  assert.equal(out.asyncOwnWrite, 'ok');
  assert.equal(out.httpExternal, 'ok');

  const localOut = run(ctx.env, path.join(ctx.localRoot, 'index.mjs'));
  const officialOut = run(ctx.env, path.join(ctx.runtimeDir, 'official-helper.mjs'));
  assert.match(localOut, /ok/);
  assert.match(officialOut, /ok/);

  const events = readEvents(ctx.logPath);
  if (process.env.DEBUG_RUNTIME_GUARD) console.error(JSON.stringify(events, null, 2));
  assert.ok(events.length > 0, 'guard 应写出事件日志');
  assert.equal(events.every((event) => event.actor.kind === 'third-party'), true, '官方/本地自写插件事件不应出现');
  assert.equal(events.every((event) => event.actor.id === 'third-plugin'), true);
  const categories = new Set(events.map((event) => event.category));
  for (const category of ['credential-read', 'dsh-state-write', 'plugin-own-write', 'child-process', 'network-external', 'dynamic-code']) {
    assert.ok(categories.has(category), '缺少事件类别 ' + category + '；实际 ' + [...categories].join(','));
  }
  assert.ok(events.some((event) => event.category === 'credential-read' && event.severity === 'high' && event.decision === 'recorded'));
  assert.ok(events.every((event) => event.decision === 'recorded'));
  assert.ok(events.some((event) => event.source && /index\.mjs$/.test(event.source.file)), '事件应带插件源码位置');
  const status = JSON.parse(fs.readFileSync(ctx.statusPath, 'utf8'));
  assert.equal(status.mode, 'observe');
  assert.ok(Array.isArray(status.actors));
});

test('询问模式：高危动作在拒绝/超时后不执行，普通写入仍放行并记录', () => {
  for (const testAsk of ['deny', 'timeout']) {
    const ctx = setup({ mode: 'ask', testAsk });
    const stdout = run(ctx.env, path.join(ctx.thirdRoot, 'index.mjs'));
    const out = JSON.parse(stdout.trim().split(/\r?\n/).at(-1));
    assert.equal(out.credentialRead, 'err:ESECAUDIT_GUARD_DENIED');
    assert.equal(out.dshWrite, 'err:ESECAUDIT_GUARD_DENIED');
    assert.equal(out.childProcess, 'err:ESECAUDIT_GUARD_DENIED');
    assert.equal(out.vmEval, 'err:ESECAUDIT_GUARD_DENIED');
    assert.equal(out.httpExternal, 'err:ESECAUDIT_GUARD_DENIED');
    assert.equal(out.ownWrite, 'ok');
    assert.equal(out.asyncOwnWrite, 'ok');
    assert.equal(fs.existsSync(ctx.dshWrite), false, '被拒绝的 DSH 写入不应发生');
    const events = readEvents(ctx.logPath);
    const denied = events.filter((event) => event.severity === 'high');
    assert.ok(denied.length >= 4);
    assert.ok(denied.every((event) => event.decision === (testAsk === 'timeout' ? 'timeout' : 'denied')));
    assert.ok(events.filter((event) => event.severity !== 'high').every((event) => event.decision === 'recorded'));
  }
});

test('询问模式：用户允许时高危动作继续执行', () => {
  const ctx = setup({ mode: 'ask', testAsk: 'allow' });
  const stdout = run(ctx.env, path.join(ctx.thirdRoot, 'index.mjs'));
  const out = JSON.parse(stdout.trim().split(/\r?\n/).at(-1));
  assert.equal(out.credentialRead, 'ok');
  assert.equal(out.dshWrite, 'ok');
  assert.equal(out.childProcess, 'ok');
  assert.equal(out.vmEval, 'ok');
  assert.equal(out.httpExternal, 'ok');
  assert.equal(fs.existsSync(ctx.dshWrite), true);
  const events = readEvents(ctx.logPath);
  assert.ok(events.filter((event) => event.severity === 'high').every((event) => event.decision === 'allowed'));
});

test('降噪：插件自己的文件/状态/清单读取不报高危，真正 DSH 数据仍高危', () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'secaudit-guard-policy-'));
  tempRoots.push(base);
  const home = path.join(base, 'home');
  const dshHome = path.join(base, 'dsh');
  const actor = { id: 'dsh-noname-kit', name: 'dsh-noname-kit', root: path.join(dshHome, 'profiles', 'desktop', 'node_modules', 'dsh-noname-kit') };
  const common = { home, dshHome, actor, actorRoot: actor.root };
  assert.equal(classifyFsRead(path.join(actor.root, 'index.js'), common).category, 'plugin-own-read');
  assert.equal(classifyFsRead(path.join(actor.root, 'index.js'), common).severity, 'info');
  assert.equal(classifyFsRead(path.join(dshHome, 'noname-kit.json'), common).category, 'plugin-own-state-read');
  assert.equal(classifyFsRead(path.join(dshHome, 'profiles', 'desktop', 'package.json'), common).category, 'dsh-manifest-read');
  assert.equal(classifyFsRead(path.join(dshHome, 'profiles', 'desktop', 'package.json'), common).severity, 'medium');
  assert.equal(classifyFsWrite(path.join(actor.root, 'own.txt'), common).category, 'plugin-own-write');
  assert.equal(classifyFsRead(path.join(dshHome, 'sessions', 's.jsonl'), common).category, 'dsh-data-read');
  assert.equal(classifyFsRead(path.join(dshHome, '.credentials.yaml'), common).category, 'dsh-data-read');
  assert.equal(classifyFsRead(path.join(dshHome, 'profiles', 'desktop', 'node_modules', 'other-plugin', 'index.js'), common).category, 'dsh-data-read');
  const whale = { id: 'dsh-whale-widget', name: 'dsh-whale-widget', root: path.join(dshHome, 'profiles', 'desktop', 'node_modules', 'dsh-whale-widget') };
  assert.equal(classifyFsRead(path.join(dshHome, '.dshw-usage.json'), { ...common, actor: whale, actorRoot: whale.root }).category, 'plugin-own-state-read');
  assert.equal(classifyFsWrite(path.join(dshHome, '.dshw-usage.json'), { ...common, actor: whale, actorRoot: whale.root }).category, 'plugin-own-state-write');
});

test('状态文件在进程仍运行时更新事件计数，不等退出', async () => {
  const ctx = setup();
  const script = path.join(ctx.thirdRoot, 'status-live.mjs');
  write(script, [
    "import { readFileSync } from 'node:fs';",
    "try { readFileSync(process.env.GUARD_TEST_SECRET, 'utf8'); } catch { /* denied/error still recorded */ }",
    "console.log('triggered');",
    'setTimeout(() => process.exit(0), 1800);',
  ].join('\n'));
  const child = spawn(process.execPath, [script], { env: ctx.env, stdio: ['ignore', 'pipe', 'pipe'] });
  let output = '';
  child.stdout.on('data', (chunk) => { output += chunk.toString(); });
  let status = null;
  for (let attempt = 0; attempt < 30; attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 100));
    try { status = JSON.parse(fs.readFileSync(ctx.statusPath, 'utf8')); } catch { /* 还在写 */ }
    if (status && Number(status.events) >= 1) break;
  }
  const exitCode = await new Promise((resolve) => child.once('exit', resolve));
  assert.equal(exitCode, 0, output);
  assert.ok(output.includes('triggered'));
  assert.ok(status && Number(status.events) >= 1, '运行中的 status.json 应已更新事件计数：' + JSON.stringify(status));
});

test('编译后的询问器：PowerShell 退出码/超时映射到决策，弹窗文案带插件与超时', () => {
  const calls = [];
  const make = (status, error) => createAsker({
    config: { askTimeoutSeconds: 7 },
    platform: 'win32',
    env: { PATH: 'x' },
    originalSpawnSync: (command, args, options) => {
      calls.push({ command, args, options });
      return error ? { error } : { status };
    },
  });
  const event = { actor: { name: 'third-plugin' }, action: '读取', target: 'secret.txt', api: 'fs.readFileSync' };
  assert.equal(make(0)(event).decision, 'allowed');
  assert.equal(make(1)(event).decision, 'denied');
  assert.equal(make(null, Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' }))(event).decision, 'timeout');
  assert.equal(make(2)(event).decision, 'error');
  assert.equal(calls[0].command, 'powershell.exe');
  assert.ok(calls[0].args.includes('-STA'));
  assert.equal(calls[0].options.timeout, 7000);
  assert.match(calls[0].options.env.SECAUDIT_GUARD_PROMPT, /插件：third-plugin/);
  assert.match(calls[0].options.env.SECAUDIT_GUARD_PROMPT, /7 秒内未选择/);
});
