import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { walkAsync } from '../lib/walk.js';
import { scanFiles } from '../lib/workers.js';

function makeDir(files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'secaudit-reg-lead-'));
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
  return root;
}

test('walkAsync 超文件数/总字节上限时记 gap 并停止', async () => {
  const root = makeDir({ 'a.js': 'a'.repeat(60), 'b.js': 'b'.repeat(60), 'c.js': 'c'.repeat(60) });
  try {
    const byCount = await walkAsync(root, { maxFiles: 2 });
    assert.equal(byCount.files.length, 2);
    assert.equal(byCount.truncated, true);
    assert.ok(byCount.gaps.some((gap) => gap.kind === 'max-files'));

    const byBytes = await walkAsync(root, { maxTotalBytes: 100 });
    assert.equal(byBytes.files.length, 1);
    assert.equal(byBytes.truncated, true);
    assert.ok(byBytes.gaps.some((gap) => gap.kind === 'max-total-bytes'));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('scanFiles worker 动态队列逐文件报进度并按路径排序', async () => {
  const files = {};
  for (let i = 0; i < 45; i += 1) files['d' + String(i).padStart(2, '0') + '.js'] = 'const x' + i + ' = ' + i + ';\n';
  const root = makeDir(files);
  try {
    const walked = await walkAsync(root, { maxFiles: 100 });
    const progress = [];
    const scanned = await scanFiles({
      root, files: walked.files, options: { showInjectionText: false }, threads: 2,
      onProgress: (value) => progress.push(value),
    });
    assert.equal(scanned.files.length, 45);
    assert.equal(progress.length, 45);
    assert.equal(progress.at(-1).done, 45);
    assert.deepEqual(scanned.files.map((item) => item.file), walked.files.map((item) => item.rel).sort((a, b) => a.localeCompare(b)));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('scanFiles 已取消的 signal 抛 AbortError', async () => {
  const root = makeDir({ 'a.js': 'const a = 1;\n' });
  try {
    const controller = new AbortController();
    controller.abort();
    await assert.rejects(
      scanFiles({ root, files: [{ rel: 'a.js', size: 14 }], options: {}, threads: 1, signal: controller.signal }),
      (error) => error && error.name === 'AbortError',
    );
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
