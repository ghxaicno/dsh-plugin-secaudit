import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

process.env.DSH_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'secaudit-self-home-'));

const { audit } = await import('../lib/engine.js');
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('自扫描（忽略 test/scripts/docs）没有 critical/high', async () => {
  // test/ 里是故意构造的恶意样例，scripts/ 是基准工具；
  // 扫它们只会产出"报告里引用了危险文本"这种自指误报。
  const result = await audit(root, {
    config: { auditDeps: false, maxFiles: 6000, workerThreads: 2 },
    writeReport: false,
    skip: ['test', 'scripts', 'docs'],
  });
  const severe = result.findings.filter((item) => item.severity === 'critical' || item.severity === 'high');
  assert.equal(severe.length, 0, '自扫描不应有 high/critical：' + severe.map((item) => item.ruleId + '@' + item.file).join(', '));
});
