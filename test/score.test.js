import test from 'node:test';
import assert from 'node:assert/strict';

import { verdictOf, decideDecision, countFindings } from '../lib/score.js';

function finding(overrides) {
  return { ruleId: 'test.rule', family: 'exec', severity: 'medium', confidence: 'high', title: 't', file: 'a.js', line: 1, ...overrides };
}

test('空 findings 是 ok/allowed', () => {
  const verdict = verdictOf({ findings: [], coverage: 'full' });
  assert.equal(verdict.level, 'ok');
  assert.equal(verdict.score, 0);
  const decision = decideDecision({ verdict, findings: [], coverage: 'full', allowlist: { matched: false } });
  assert.equal(decision.level, 'allowed');
});

test('一个 high 是 caution，三个 high 到 danger 阈值', () => {
  assert.equal(verdictOf({ findings: [finding({ severity: 'high' })], coverage: 'full' }).level, 'caution');
  const three = ['a.js', 'b.js', 'c.js'].map((file) => finding({ severity: 'high', file }));
  const verdict = verdictOf({ findings: three, coverage: 'full' });
  assert.equal(verdict.level, 'danger');
  assert.ok(verdict.score >= 12);
});

test('critical 一定是 danger；同家族分数封顶', () => {
  const many = Array.from({ length: 20 }, (_, index) => finding({ severity: 'medium', file: 'f' + index + '.js' }));
  const verdict = verdictOf({ findings: many, coverage: 'full' });
  assert.equal(verdict.score, 15, 'exec 家族封顶 15');
  assert.equal(verdict.level, 'danger');
  const critical = verdictOf({ findings: [finding({ severity: 'critical' })], coverage: 'full' });
  assert.equal(critical.level, 'danger');
});

test('覆盖率不足至少 caution，decision 是 needs-approval', () => {
  const verdict = verdictOf({ findings: [], coverage: 'metadata' });
  assert.equal(verdict.level, 'caution');
  const decision = decideDecision({ verdict, findings: [], coverage: 'metadata', allowlist: { matched: false } });
  assert.equal(decision.level, 'needs-approval');
});

test('硬阻断 ruleId 会 blocked，即使没有别的信号', () => {
  const hard = finding({ ruleId: 'integrity.mismatch', family: 'integrity', severity: 'critical' });
  const verdict = verdictOf({ findings: [hard], coverage: 'full' });
  const decision = decideDecision({ verdict, findings: [hard], coverage: 'full', allowlist: { matched: false } });
  assert.equal(decision.level, 'blocked');
  assert.ok(decision.hard.length >= 1);
});

test('allowlist 命中后可放行，但 hardOverridden 才能覆盖硬阻断', () => {
  const hard = finding({ ruleId: 'dsh.patch-js', family: 'dsh', severity: 'critical' });
  const verdict = verdictOf({ findings: [hard], coverage: 'full' });
  const blocked = decideDecision({ verdict, findings: [hard], coverage: 'full', allowlist: { matched: true, hard: ['x'], hardOverridden: false } });
  assert.equal(blocked.level, 'blocked');
  const allowed = decideDecision({ verdict, findings: [hard], coverage: 'full', allowlist: { matched: true, hard: ['x'], hardOverridden: true } });
  assert.equal(allowed.level, 'allowed-by-allowlist');
});

test('countFindings 统计严重度', () => {
  const counts = countFindings([finding({ severity: 'high' }), finding({ severity: 'low' }), finding({ severity: 'info' })]);
  assert.deepEqual(counts, { critical: 0, high: 1, medium: 0, low: 1, info: 1 });
});
