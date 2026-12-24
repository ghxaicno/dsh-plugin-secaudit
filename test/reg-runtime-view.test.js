/**
 * 2.3.0 运行时护栏审查台接入：只读日志读取与页面标签。
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'secaudit-runtime-view-'));
process.env.DSH_HOME = home;
delete process.env.SECAUDIT_GUARD_CONFIG;
delete process.env.SECAUDIT_GUARD_MODE;
const { internals } = await import('../lib/server.js');
const { renderViewHtml } = await import('../lib/view.js');

test.after(() => {
  try { fs.rmSync(home, { recursive: true, force: true }); } catch { /* ignore */ }
});

test('view：审查台包含运行时标签和页面骨架', () => {
  const html = renderViewHtml({ nonce: 'abc' });
  assert.ok(html.includes('data-tab="runtime"'));
  assert.ok(html.includes('id="sa-page-runtime"'));
  assert.ok(html.includes('id="sa-runtime-body"'));
  assert.ok(html.includes('/local-secaudit/api/runtime-guard'));
  assert.ok(html.includes('id="sa-guard-form"'));
  assert.ok(html.includes('id="sa-guard-mode"'));
  assert.ok(html.includes('id="sa-guard-plugins"'));
  assert.ok(html.includes('id="sa-guard-domains"'));
  assert.ok(html.includes('/local-secaudit/api/runtime-guard/config'));
  const start = html.indexOf('<script nonce="abc">') + '<script nonce="abc">'.length;
  const end = html.indexOf('</script>', start);
  assert.doesNotThrow(() => new Function(html.slice(start, end)));
});

test('readRuntimeGuardState：没有护栏状态时明确显示未安装，不伪造保护', () => {
  const state = internals.readRuntimeGuardState();
  assert.equal(state.installed, false);
  assert.equal(state.active, false);
  assert.equal(state.total, 0);
  assert.deepEqual(state.events, []);
});

test('readRuntimeGuardState：汇总事件、计算拒绝数并限制返回条数', () => {
  const dir = path.join(home, 'secaudit', 'runtime-guard');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'status.json'), JSON.stringify({
    version: '0.1.0', mode: 'ask', pid: process.pid, startedAt: new Date().toISOString(),
  }));
  const rows = [
    { time: '2026-01-01T00:00:00.000Z', actor: { id: 'dsh-whale-widget', name: 'dsh-whale-widget', kind: 'third-party' }, category: 'child-process', severity: 'high', api: 'child_process.spawn', target: 'cmd /c whoami', decision: 'denied' },
    { time: '2026-01-01T00:00:01.000Z', actor: { id: 'dsh-whale-widget', name: 'dsh-whale-widget', kind: 'third-party' }, category: 'network-external', severity: 'high', api: 'fetch', target: 'evil.example', decision: 'timeout' },
    { time: '2026-01-01T00:00:02.000Z', actor: { id: 'dsh-whale-widget', name: 'dsh-whale-widget', kind: 'third-party' }, category: 'plugin-own-write', severity: 'info', api: 'fs.writeFileSync', target: 'own.txt', decision: 'recorded' },
  ];
  fs.writeFileSync(path.join(dir, 'events.jsonl'), rows.map((row) => JSON.stringify(row)).join('\n') + '\n');
  const state = internals.readRuntimeGuardState({ limit: 2 });
  assert.equal(state.installed, true);
  assert.equal(state.active, true);
  assert.equal(state.total, 3);
  assert.equal(state.events.length, 2);
  assert.equal(state.summary.byDecision.denied, 1);
  assert.equal(state.summary.byDecision.timeout, 1);
  assert.equal(state.summary.byCategory['child-process'], 1);
  assert.equal(state.summary.bySeverity.high, 2);
  assert.equal(state.summary.bySeverity.info, 1);
  assert.equal(state.summary.byActor['dsh-whale-widget [third-party]'], 3);
  assert.equal(state.status.mode, 'ask');

  const high = internals.readRuntimeGuardState({ level: 'high' });
  assert.equal(high.matched, 2);
  assert.equal(high.events.length, 2);
  assert.equal(high.total, 3);
  assert.equal(high.filters.level, 'high');
  const low = internals.readRuntimeGuardState({ level: 'low' });
  assert.equal(low.matched, 1);
  assert.equal(low.events[0].category, 'plugin-own-write');
  assert.equal(internals.readRuntimeGuardState({ actor: 'dsh-noname-kit' }).matched, 0);
  assert.equal(internals.readRuntimeGuardState({ decision: 'recorded' }).matched, 1);
});

test('运行时护栏设置：读取、校验、保存并保留未修改字段', () => {
  const dir = path.join(home, 'secaudit', 'runtime-guard');
  fs.mkdirSync(dir, { recursive: true });
  const configPath = path.join(dir, 'config.json');
  fs.writeFileSync(configPath, JSON.stringify({ logKeep: 7 }));
  const before = internals.readRuntimeGuardSettings();
  assert.equal(before.ok, true);
  assert.equal(before.config.mode, 'observe');
  assert.equal(before.config.askTimeoutSeconds, 30);
  assert.equal(before.configPath, configPath);
  assert.equal(internals.saveRuntimeGuardSettings({ mode: 'auto' }).status, 400);
  assert.equal(internals.saveRuntimeGuardSettings({ askTimeoutSeconds: 2 }).status, 400);
  assert.equal(internals.saveRuntimeGuardSettings({ trustedPlugins: ['bad plugin name'] }).status, 400);
  assert.equal(internals.saveRuntimeGuardSettings({ trustedDomains: ['https://bad domain/path'] }).status, 400);
  const saved = internals.saveRuntimeGuardSettings({
    enabled: true, mode: 'ask', askTimeoutSeconds: 45,
    trustedPlugins: ['dsh-whale-widget', 'dsh-whale-widget', 'dsh-noname-kit'],
    trustedDomains: ['https://Example.com/path', 'registry.npmjs.org'],
  });
  assert.equal(saved.ok, true);
  assert.equal(saved.needsRestart, true);
  assert.deepEqual(saved.config.trustedPlugins, ['dsh-whale-widget', 'dsh-noname-kit']);
  assert.deepEqual(saved.config.trustedDomains, ['example.com', 'registry.npmjs.org']);
  assert.equal(saved.config.mode, 'ask');
  const raw = JSON.parse(fs.readFileSync(configPath, 'utf8'));
  assert.equal(raw.logKeep, 7, '未暴露的护栏配置字段应保留');
  assert.equal(raw.askTimeoutSeconds, 45);
  const after = internals.readRuntimeGuardSettings();
  assert.deepEqual(after.config, saved.config);
});
