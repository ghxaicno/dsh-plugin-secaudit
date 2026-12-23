import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Worker } from 'node:worker_threads';

process.env.DSH_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'secaudit-store-home-'));
const {
  dataRoot, saveScan, loadScan, updateScan, listScans, pruneScans, findPreviousScan,
} = await import('../lib/store.js');

const targets = ['alpha', 'beta', 'alpha', 'beta', 'alpha'];

function makeScan(id, time, target = 'alpha', extra = {}) {
  return {
    scanId: id,
    target,
    label: target,
    kind: 'local',
    generatedAt: time,
    durationMs: 1,
    verdict: { level: 'ok', score: 0 },
    decision: { level: 'allowed' },
    counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    coverage: 'full',
    scan: { fileCount: 1 },
    ...extra,
  };
}

function freshHome() {
  process.env.DSH_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'secaudit-store-'));
  return dataRoot();
}

function scanFiles() {
  const dir = path.join(dataRoot(), 'scans');
  try { return fs.readdirSync(dir).filter((name) => name.endsWith('.json')).sort(); } catch { return []; }
}

function indexIds() {
  const file = path.join(dataRoot(), 'scans', 'index.jsonl');
  return fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line).id);
}

test.beforeEach(() => {
  freshHome();
});

test('saveScan/loadScan 可读写，listScans 支持时间倒序、q、offset 和较大 limit', () => {
  for (let i = 0; i < 5; i += 1) {
    saveScan(makeScan('scan-00000' + (i + 1), '2026-01-0' + (i + 1) + 'T00:00:00.000Z', targets[i]), { keepScans: 10 });
  }
  const all = listScans({ limit: 10 });
  assert.equal(all.total, 5);
  assert.deepEqual(all.scans.map((item) => item.id), ['scan-000005', 'scan-000004', 'scan-000003', 'scan-000002', 'scan-000001']);
  assert.equal(loadScan('scan-000003').target, 'alpha');
  assert.equal(loadScan('bad id/..'), null);

  const page = listScans({ limit: 2, offset: 1 });
  assert.equal(page.total, 5);
  assert.deepEqual(page.scans.map((item) => item.id), ['scan-000004', 'scan-000003']);
  assert.deepEqual(listScans({ limit: 2, offset: 99 }).scans, []);
  assert.equal(listScans({ limit: 2, offset: 99 }).total, 5);

  const filtered = listScans({ q: 'BET', limit: 10, offset: 0 });
  assert.equal(filtered.total, 2);
  assert.deepEqual(filtered.scans.map((item) => item.id), ['scan-000004', 'scan-000002']);
  assert.equal(listScans({ limit: 5000 }).scans.length, 5);
  assert.equal(indexIds().length, 5);
});

test('索引缺失、损坏或漏行时自动重建', () => {
  saveScan(makeScan('scan-heal-1', '2026-01-01T00:00:00.000Z'), { keepScans: 10 });
  saveScan(makeScan('scan-heal-2', '2026-01-02T00:00:00.000Z'), { keepScans: 10 });
  const indexFile = path.join(dataRoot(), 'scans', 'index.jsonl');

  fs.rmSync(indexFile, { force: true });
  assert.equal(listScans().total, 2);
  assert.equal(indexIds().length, 2);

  fs.writeFileSync(path.join(dataRoot(), 'scans', 'scan-heal-3.json'), JSON.stringify(makeScan('scan-heal-3', '2026-01-03T00:00:00.000Z')), 'utf8');
  const healed = listScans({ limit: 10 });
  assert.equal(healed.total, 3);
  assert.deepEqual(healed.scans.map((item) => item.id), ['scan-heal-3', 'scan-heal-2', 'scan-heal-1']);
  assert.deepEqual(indexIds().sort(), ['scan-heal-1', 'scan-heal-2', 'scan-heal-3']);

  fs.writeFileSync(indexFile, '{broken json}\n', 'utf8');
  assert.equal(listScans().total, 3);
});

test('pruneScans 按 generatedAt 淘汰而不是文件名，并硬保留 currentId', () => {
  saveScan(makeScan('scan-zzzz-mid', '2026-01-02T00:00:00.000Z'), { keepScans: 10 });
  saveScan(makeScan('scan-aaaa-new', '2026-01-03T00:00:00.000Z'), { keepScans: 10 });
  saveScan(makeScan('scan-mmmm-old', '2026-01-01T00:00:00.000Z'), { keepScans: 10 });
  pruneScans(2, 'scan-mmmm-old');
  assert.deepEqual(scanFiles(), ['scan-aaaa-new.json', 'scan-mmmm-old.json']);
  assert.deepEqual(indexIds().sort(), ['scan-aaaa-new', 'scan-mmmm-old']);
});

test('saveScan 的 keepScans 同样保留刚保存的最旧扫描', () => {
  saveScan(makeScan('scan-newest-a', '2026-01-03T00:00:00.000Z'), { keepScans: 10 });
  saveScan(makeScan('scan-middle-b', '2026-01-02T00:00:00.000Z'), { keepScans: 10 });
  saveScan(makeScan('scan-current-old', '2026-01-01T00:00:00.000Z'), { keepScans: 2 });
  assert.deepEqual(scanFiles(), ['scan-current-old.json', 'scan-newest-a.json']);
  assert.deepEqual(indexIds().sort(), ['scan-current-old', 'scan-newest-a']);
  assert.equal(loadScan('scan-current-old').generatedAt, '2026-01-01T00:00:00.000Z');
});

test('updateScan 补写 gate/notes/report 字段时不重复索引行，并更新索引字段', () => {
  const id = 'scan-update-1';
  saveScan(makeScan(id, '2026-01-01T00:00:00.000Z'), { keepScans: 10 });
  assert.equal(indexIds().length, 1);
  const updated = updateScan(id, {
    gate: { ttlMinutes: 10 }, notes: ['已生成安装通行证'], reportPath: 'C:/reports/a.md', durationMs: 42, scanId: 'evil-change',
  });
  assert.equal(updated.scanId, id, '不允许改 scanId');
  const loaded = loadScan(id);
  assert.deepEqual(loaded.notes, ['已生成安装通行证']);
  assert.equal(loaded.gate.ttlMinutes, 10);
  assert.equal(loaded.reportPath, 'C:/reports/a.md');
  assert.equal(indexIds().length, 1, 'updateScan 不得新增索引行');
  assert.equal(listScans().scans[0].durationMs, 42, '索引里的可变字段同步更新');
  assert.throws(() => updateScan('scan-missing-1', { notes: [] }), /不存在|非法/);
});

test('findPreviousScan 返回同 target 的完整上一份扫描', () => {
  saveScan(makeScan('scan-a-old-1', '2026-01-01T00:00:00.000Z', 'targetA', { notes: ['old'] }), { keepScans: 10 });
  saveScan(makeScan('scan-b-other', '2026-01-04T00:00:00.000Z', 'targetB'), { keepScans: 10 });
  saveScan(makeScan('scan-a-mid-2', '2026-01-02T00:00:00.000Z', 'targetA', { notes: ['mid'] }), { keepScans: 10 });
  saveScan(makeScan('scan-a-new-3', '2026-01-03T00:00:00.000Z', 'targetA', { notes: ['new'] }), { keepScans: 10 });

  assert.equal(findPreviousScan('targetA', 'scan-a-new-3').scanId, 'scan-a-mid-2');
  assert.equal(findPreviousScan('targetA', 'scan-a-new-3').notes[0], 'mid');
  assert.equal(findPreviousScan('targetA', 'scan-a-mid-2').scanId, 'scan-a-old-1');
  assert.equal(findPreviousScan('targetA', 'scan-a-old-1'), null);
  assert.equal(findPreviousScan('targetA', null).scanId, 'scan-a-new-3');
  assert.equal(findPreviousScan('targetMissing', null), null);

  fs.rmSync(path.join(dataRoot(), 'scans', 'index.jsonl'), { force: true });
  assert.equal(findPreviousScan('targetA', 'scan-a-new-3').scanId, 'scan-a-mid-2', '索引缺失也能自愈');
});

test('saveScan 会等待其它线程持有的索引锁而不是并发写坏', async () => {
  const lockFile = path.join(dataRoot(), 'scans', '.index.lock');
  const lockUrl = new URL('../lib/file-lock.js', import.meta.url).href;
  const worker = new Worker([
    "const { parentPort, workerData } = require('node:worker_threads');",
    '(async () => {',
    "  const { withFileLock } = await import(workerData.url);",
    "  withFileLock(workerData.file, () => { parentPort.postMessage('locked'); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 260); });",
    "  parentPort.postMessage('done');",
    '})();',
  ].join('\n'), { eval: true, workerData: { url: lockUrl, file: lockFile } });
  await new Promise((resolve, reject) => {
    worker.once('message', (message) => { if (message === 'locked') resolve(); });
    worker.once('error', reject);
  });
  const started = Date.now();
  saveScan(makeScan('scan-lock-p1', '2026-01-01T00:00:00.000Z'), { keepScans: 10 });
  const elapsed = Date.now() - started;
  await new Promise((resolve, reject) => { worker.once('exit', resolve); worker.once('error', reject); });
  assert.ok(elapsed >= 150, 'saveScan 应等待锁释放，实际等待 ' + elapsed + 'ms');
  assert.equal(loadScan('scan-lock-p1').target, 'alpha');
  assert.equal(indexIds().length, 1);
});
