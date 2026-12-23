import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/**
 * 端到端验收：跑完整 fp-bench（23 个自带 fixture 目标）并断言
 * - 良性目标全部不是 blocked，critical/high 最多 1 条（schemastery 的 new Function，labels 标 intentional）；
 * - 恶意 fixture 全部 blocked；
 * - labels 里的 --check 断言全过。
 * --out 落临时文件，避免解析 stdout 的横幅。
 */
test('fp-bench 全量验收：良性收敛、恶意全 blocked', () => {
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secaudit-fp-integration-'));
  const outFile = path.join(outDir, 'report.json');
  let stdout = '';
  try {
    stdout = execFileSync(process.execPath, ['scripts/fp-bench.mjs', '--check', '--out', outFile], {
      cwd: root,
      encoding: 'utf8',
      timeout: 240000,
      maxBuffer: 32 * 1024 * 1024,
    });
  } catch (error) {
    const detail = String((error && (error.stdout || error.stderr)) || (error && error.message) || error).slice(0, 4000);
    assert.fail('fp-bench --check 失败：' + detail);
  }
  try {
    const report = JSON.parse(fs.readFileSync(outFile, 'utf8'));
    assert.equal(report.check.ok, true, 'check 必须通过：' + JSON.stringify(report.check.failures || []).slice(0, 2000));
    const targets = report.targets || [];
    const benign = targets.filter((item) => item.kind === 'benign');
    const malicious = targets.filter((item) => item.kind === 'malicious');
    assert.ok(benign.length >= 11, '良性目标至少 11 个，实际 ' + benign.length);
    assert.ok(malicious.length >= 12, '恶意样例至少 12 个，实际 ' + malicious.length);
    assert.equal(benign.some((item) => item.decision === 'blocked'), false,
      '良性目标不允许 blocked：' + benign.filter((item) => item.decision === 'blocked').map((item) => item.id).join(', '));
    assert.equal(malicious.every((item) => item.decision === 'blocked'), true,
      '恶意样例必须全部 blocked：' + malicious.filter((item) => item.decision !== 'blocked').map((item) => item.id).join(', '));
    const severe = benign.reduce((sum, item) => sum + (item.critical || 0) + (item.high || 0), 0);
    assert.ok(severe <= 1, '良性目标 critical/high 最多 1 条（intentional），实际 ' + severe);
    assert.ok(String(stdout).includes('check：OK'), 'stdout 应报告 check OK');
  } finally {
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});
