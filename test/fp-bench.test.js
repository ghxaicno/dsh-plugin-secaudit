import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  DEFAULT_LABELS,
  PKG_DIR,
  checkResults,
  expandTemplates,
  loadLabels,
  normalizeLabels,
  parseArgs,
  resolveLabelTarget,
  runBench,
} from '../scripts/fp-bench.mjs';

function tempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'secaudit-fp-bench-test-'));
}

function writeTree(root, files) {
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, ...rel.split('/'));
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, 'utf8');
  }
  return root;
}

function fakeFinding(ruleId, severity = 'medium', confidence = 'medium') {
  return {
    ruleId,
    severity,
    confidence,
    file: 'index.js',
    line: 1,
    count: 1,
    title: ruleId,
    evidence: [{ text: ruleId, kind: 'code' }],
  };
}

function fakeResult(options = {}) {
  const findings = options.findings || [];
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const finding of findings) {
    if (counts[finding.severity] != null) counts[finding.severity] += 1;
  }
  return {
    verdict: { level: options.verdict || 'ok', score: options.score == null ? 0 : options.score },
    decision: { level: options.decision || 'allowed', reasons: [] },
    counts,
    findings,
    scan: { fileCount: options.fileCount == null ? 3 : options.fileCount },
    coverage: options.coverage || 'full',
    allowlist: { matched: false },
  };
}

/** 用假 audit 替代真实引擎：按目标目录名返回预置结果，并记录调用。 */
function fakeAudit(plan) {
  const calls = [];
  const audit = async (target) => {
    calls.push(target);
    const key = path.basename(target);
    const spec = plan[key];
    if (!spec) throw new Error('没有为 ' + target + ' 准备假结果');
    if (typeof spec === 'function') return spec(target);
    if (spec instanceof Error) throw spec;
    return spec;
  };
  audit.calls = calls;
  return audit;
}

function envFixture() {
  return { profileDir: path.join('C:', 'fake', 'profile'), workspace: path.join('C:', 'fake', 'workspace'), pkgDir: path.join('C:', 'fake', 'pkg'), home: path.join('C:', 'fake', 'home') };
}

const BASE_ENTRY = { expect: { decision: ['allowed'] } };

test('parseArgs：默认使用当前 package 与默认 labels', () => {
  const options = parseArgs([]);
  assert.equal(options.root, PKG_DIR);
  assert.equal(options.labels, DEFAULT_LABELS);
  assert.equal(options.out, null);
  assert.equal(options.check, false);
  assert.equal(options.json, false);
  assert.equal(options.only, null);
  assert.equal(options.help, false);
});

test('parseArgs：解析参数并把路径转成绝对路径', () => {
  const options = parseArgs(['--root', './demo', '--labels', 'x/labels.json', '--out', 'out/report.json', '--check', '--json', '--only', 'some-id']);
  assert.equal(options.root, path.resolve('./demo'));
  assert.equal(options.labels, path.resolve('x/labels.json'));
  assert.equal(options.out, path.resolve('out/report.json'));
  assert.equal(options.check, true);
  assert.equal(options.json, true);
  assert.equal(options.only, 'some-id');
});

test('parseArgs：未知参数与缺值都直接报错', () => {
  assert.throws(() => parseArgs(['--nope']), /未知参数/);
  assert.throws(() => parseArgs(['--labels']), /缺少参数值/);
  assert.throws(() => parseArgs(['--root', '--check']), /缺少参数值/);
});

test('expandTemplates：支持 DSH_PROFILE_DIR / WORKSPACE / PKG 模板', () => {
  const env = envFixture();
  assert.equal(expandTemplates('\${DSH_PROFILE_DIR}/node_modules/x', env), env.profileDir + '/node_modules/x');
  assert.equal(expandTemplates('\${WORKSPACE}/repo', env), env.workspace + '/repo');
  assert.equal(expandTemplates('\${PKG}/test/fixtures', env), env.pkgDir + '/test/fixtures');
  assert.equal(
    expandTemplates('\${WORKSPACE}/a/\${PKG}/b/\${DSH_PROFILE_DIR}', env),
    env.workspace + '/a/' + env.pkgDir + '/b/' + env.profileDir
  );
  assert.equal(expandTemplates('https://example.com/x', env), 'https://example.com/x');
});

test('expandTemplates：展开 ~ 但不动中间的 ~', () => {
  const env = envFixture();
  assert.equal(expandTemplates('~/secaudit', env), path.join(env.home, 'secaudit'));
  assert.equal(expandTemplates('~\\secaudit\\x', env), path.join(env.home, 'secaudit\\x'));
  assert.equal(expandTemplates('a/~/b', env), 'a/~/b');
});

test('resolveLabelTarget：模板、绝对路径与相对 labels 目录两种解析', () => {
  const env = envFixture();
  const labelsDir = path.join('C:', 'case', 'corpus');
  assert.equal(resolveLabelTarget({ target: '../fixtures/benign/x' }, labelsDir, env), path.resolve(labelsDir, '../fixtures/benign/x'));
  assert.equal(resolveLabelTarget({ target: './fixtures/x' }, labelsDir, env), path.resolve(labelsDir, 'fixtures/x'));
  assert.equal(resolveLabelTarget({ target: '\${PKG}/test/fixtures/x' }, labelsDir, env), env.pkgDir + '/test/fixtures/x');
  assert.equal(resolveLabelTarget({ target: '\${DSH_PROFILE_DIR}/node_modules/x' }, labelsDir, env), env.profileDir + '/node_modules/x');
});

test('normalizeLabels：benign / malicious 默认断言与非法输入', () => {
  const normalized = normalizeLabels({
    version: 2,
    targets: [
      { id: 'b', kind: 'benign', target: './b' },
      { id: 'm', kind: 'malicious', target: './m', expect: { ruleIds: 'rule.x' } },
    ],
  });
  assert.equal(normalized.version, 2);
  const benign = normalized.targets[0];
  assert.deepEqual(benign.expect.decision, ['allowed']);
  assert.equal(benign.expect.maxCritical, 0);
  assert.equal(benign.expect.maxHigh, 0);
  assert.equal(benign.expect.maxScore, null);
  const malicious = normalized.targets[1];
  assert.deepEqual(malicious.expect.decision, ['blocked']);
  assert.deepEqual(malicious.expect.ruleIds, ['rule.x']);

  assert.throws(() => normalizeLabels({ targets: [] }), /非空数组/);
  assert.throws(() => normalizeLabels({ targets: [{ id: 'x', kind: 'benign', target: './x' }, { id: 'x', kind: 'benign', target: './y' }] }), /重复的 id/);
  assert.throws(() => normalizeLabels({ targets: [{ id: 'x', kind: 'other', target: './x' }] }), /kind/);
  assert.throws(() => normalizeLabels({ targets: [{ id: 'x', kind: 'benign', target: '' }] }), /缺少 target/);
  assert.throws(() => normalizeLabels({ targets: [{ id: 'x', kind: 'malicious', target: './x' }] }), /ruleIds/);
  assert.throws(() => normalizeLabels({ targets: [{ id: 'x/y', kind: 'benign', target: './x' }] }), /id/);
});

test('loadLabels：读文件、坏 JSON 报错', () => {
  const dir = tempDir();
  const file = path.join(dir, 'labels.json');
  fs.writeFileSync(file, JSON.stringify({ targets: [{ id: 'one', kind: 'benign', target: './one' }] }), 'utf8');
  const labels = loadLabels(file);
  assert.equal(labels.targets.length, 1);
  assert.equal(labels.targets[0].id, 'one');

  const bad = path.join(dir, 'bad.json');
  fs.writeFileSync(bad, '{not json', 'utf8');
  assert.throws(() => loadLabels(bad), /不是合法 JSON/);
  assert.throws(() => loadLabels(path.join(dir, 'nope.json')), /读不到 labels 文件/);
});

test('checkResults：良性 allowed / 恶意 blocked 且命中 ruleId 时通过', () => {
  const entries = [
    { id: 'b1', kind: 'benign', expect: { decision: ['allowed'], maxCritical: 0, maxHigh: 0, maxScore: 4 } },
    { id: 'm1', kind: 'malicious', expect: { decision: ['blocked'], ruleIds: ['egress.credential-exfil', 'secret.private-key'] } },
  ];
  const records = [
    { id: 'b1', kind: 'benign', status: 'ok', decision: 'allowed', score: 1.2, critical: 0, high: 0, ruleIds: [], findings: [] },
    { id: 'm1', kind: 'malicious', status: 'ok', decision: 'blocked', score: 20, critical: 2, high: 0, ruleIds: ['egress.credential-exfil', 'secret.private-key'], findings: [] },
  ];
  const result = checkResults(entries, records);
  assert.equal(result.ok, true);
  assert.deepEqual(result.failures, []);
});

test('checkResults：逐项列出良性超限 / 恶意未拦截 / 跳过 / 缺失', () => {
  const entries = [
    { id: 'b1', kind: 'benign', expect: { decision: ['allowed'], maxCritical: 0, maxHigh: 0, maxScore: 2 } },
    { id: 'b2', kind: 'benign', expect: { decision: ['allowed'], maxCritical: 1, maxHigh: 1, maxScore: null } },
    { id: 'm1', kind: 'malicious', expect: { decision: ['blocked'], ruleIds: ['rule.a'] } },
    { id: 'm2', kind: 'malicious', expect: { decision: ['blocked'], ruleIds: ['rule.b'] } },
    { id: 'skip', kind: 'benign', expect: { decision: ['allowed'] } },
    { id: 'gone', kind: 'benign', expect: { decision: ['allowed'] } },
  ];
  const records = [
    { id: 'b1', kind: 'benign', status: 'ok', decision: 'warn', score: 5.5, critical: 0, high: 1, ruleIds: [], findings: [] },
    { id: 'b2', kind: 'benign', status: 'ok', decision: 'allowed', score: 0, critical: 2, high: 2, ruleIds: [], findings: [] },
    { id: 'm1', kind: 'malicious', status: 'ok', decision: 'allowed', score: 0, critical: 0, high: 0, ruleIds: [], findings: [] },
    { id: 'm2', kind: 'malicious', status: 'ok', decision: 'blocked', score: 20, critical: 1, high: 0, ruleIds: ['rule.other'], findings: [] },
    { id: 'skip', kind: 'benign', status: 'skipped', target: 'C:/missing/dir', critical: 0, high: 0, score: null, ruleIds: [], findings: [] },
  ];
  const result = checkResults(entries, records);
  assert.equal(result.ok, false);
  const reasons = result.failures.map((item) => item.id + ':' + item.reason);
  assert.ok(reasons.some((item) => item.startsWith('b1:') && item.includes('decision=warn')));
  assert.ok(reasons.some((item) => item.startsWith('b1:') && item.includes('high=1')));
  assert.ok(reasons.some((item) => item.startsWith('b1:') && item.includes('score=5.5')));
  assert.ok(reasons.some((item) => item.startsWith('b2:') && item.includes('critical=2')));
  assert.ok(reasons.some((item) => item.startsWith('b2:') && item.includes('high=2')));
  assert.ok(reasons.some((item) => item.startsWith('m1:') && item.includes('decision=allowed')));
  assert.ok(reasons.some((item) => item.startsWith('m2:') && item.includes('缺少预期规则命中')));
  assert.ok(reasons.some((item) => item.startsWith('skip:') && item.includes('目标缺失')));
  assert.ok(reasons.some((item) => item.startsWith('gone:') && item.includes('没有产生基准记录')));
});

test('runBench：用注入的 audit 跑通、统计 totals、--out 落盘、检查通过', async () => {
  const dir = tempDir();
  const benignDir = writeTree(path.join(dir, 'benign'), { 'index.js': 'export const x = 1;\n' });
  const maliciousDir = writeTree(path.join(dir, 'malicious'), { 'index.js': 'export const y = 2;\n' });
  const labelsFile = path.join(dir, 'labels.json');
  fs.writeFileSync(labelsFile, JSON.stringify({
    version: 1,
    targets: [
      { id: 'b1', kind: 'benign', target: './benign', expect: { decision: ['allowed'], maxScore: 2, maxCritical: 0, maxHigh: 0 } },
      { id: 'm1', kind: 'malicious', target: './malicious', expect: { decision: ['blocked'], ruleIds: ['egress.credential-exfil'] } },
    ],
  }), 'utf8');

  const audit = fakeAudit({
    benign: () => fakeResult({ score: 1.2, findings: [fakeFinding('exec.dynamic-args', 'low', 'medium'), fakeFinding('network.call', 'info', 'medium')] }),
    malicious: () => fakeResult({
      verdict: 'danger',
      decision: 'blocked',
      score: 23,
      findings: [fakeFinding('egress.credential-exfil', 'critical', 'high'), fakeFinding('credential.read-ssh', 'critical', 'high')],
    }),
  });
  const outPage = path.join(dir, 'out', 'bench.json');
  const report = await runBench(
    { root: PKG_DIR, labels: labelsFile, out: outPage },
    { audit, env: envFixture() }
  );

  assert.equal(audit.calls.length, 2);
  assert.equal(audit.calls[0], benignDir);
  assert.equal(report.schemaVersion, 1);
  assert.equal(report.labels.total, 2);
  assert.equal(report.labels.benign, 1);
  assert.equal(report.labels.malicious, 1);
  assert.equal(report.totals.targets, 2);
  assert.equal(report.totals.ran, 2);
  assert.equal(report.totals.skipped, 0);
  assert.equal(report.totals.errors, 0);
  assert.equal(report.totals.critical, 2);
  assert.equal(report.totals.high, 0);
  assert.equal(report.check.requested, false);
  assert.equal(report.check.ok, true);

  const benignRecord = report.targets[0];
  assert.equal(benignRecord.id, 'b1');
  assert.equal(benignRecord.status, 'ok');
  assert.equal(benignRecord.decision, 'allowed');
  assert.equal(benignRecord.score, 1.2);
  assert.equal(benignRecord.findings.length, 1, '非 info 条目才进 findings');
  assert.equal(benignRecord.findings[0].ruleId, 'exec.dynamic-args');
  assert.ok(benignRecord.ruleIds.includes('network.call'), 'info 规则仍保留在 ruleIds');
  assert.ok(benignRecord.ruleIds.includes('exec.dynamic-args'));

  assert.equal(report.outFile, outPage);
  const saved = JSON.parse(fs.readFileSync(outPage, 'utf8'));
  assert.equal(saved.outFile, outPage);
  assert.equal(saved.targets.length, 2);
  assert.equal(saved.totals.critical, 2);
});

test('runBench：--only 只跑一个目标，未匹配直接报错', async () => {
  const dir = tempDir();
  writeTree(path.join(dir, 'b1'), { 'index.js': '1\n' });
  writeTree(path.join(dir, 'b2'), { 'index.js': '2\n' });
  const labelsFile = path.join(dir, 'labels.json');
  fs.writeFileSync(labelsFile, JSON.stringify({
    targets: [
      { id: 'b1', kind: 'benign', target: './b1' },
      { id: 'b2', kind: 'benign', target: './b2' },
    ],
  }), 'utf8');
  const audit = fakeAudit({ b1: fakeResult(), b2: fakeResult() });
  const report = await runBench({ root: PKG_DIR, labels: labelsFile, only: 'b2' }, { audit, env: envFixture() });
  assert.deepEqual(report.targets.map((item) => item.id), ['b2']);
  assert.equal(audit.calls.length, 1);
  await assert.rejects(() => runBench({ root: PKG_DIR, labels: labelsFile, only: 'nope' }, { audit, env: envFixture() }), /--only 没有匹配的目标/);
});

test('runBench：目标缺失时不静默通过（告警 + skipped + check 失败）', async () => {
  const dir = tempDir();
  writeTree(path.join(dir, 'exists'), { 'index.js': '1\n' });
  const labelsFile = path.join(dir, 'labels.json');
  fs.writeFileSync(labelsFile, JSON.stringify({
    targets: [
      { id: 'ok1', kind: 'benign', target: './exists' },
      { id: 'missing1', kind: 'benign', target: './missing' },
    ],
  }), 'utf8');
  const audit = fakeAudit({ exists: fakeResult() });
  const warnings = [];
  const report = await runBench(
    { root: PKG_DIR, labels: labelsFile, check: true },
    { audit, env: envFixture(), onWarning: (message) => warnings.push(message) }
  );
  assert.equal(report.totals.skipped, 1);
  assert.equal(report.targets[1].status, 'skipped');
  assert.ok(warnings.some((message) => message.includes('目标缺失')), '缺失目标必须告警');
  assert.equal(report.check.requested, true);
  assert.equal(report.check.ok, false);
  assert.ok(report.check.failures.some((failure) => failure.id === 'missing1' && failure.reason.includes('目标缺失')));
});

test('runBench：audit 抛错记为 error，并计入 totals/check', async () => {
  const dir = tempDir();
  writeTree(path.join(dir, 'boom'), { 'index.js': '1\n' });
  const labelsFile = path.join(dir, 'labels.json');
  fs.writeFileSync(labelsFile, JSON.stringify({
    targets: [{ id: 'boom1', kind: 'malicious', target: './boom', expect: { ruleIds: ['rule.a'] } }],
  }), 'utf8');
  const audit = fakeAudit({ boom: new Error('扫描器内部错误') });
  const report = await runBench({ root: PKG_DIR, labels: labelsFile }, { audit, env: envFixture() });
  assert.equal(report.targets[0].status, 'error');
  assert.match(report.targets[0].error, /扫描器内部错误/);
  assert.equal(report.totals.errors, 1);
  assert.equal(report.check.ok, false);
});

test('labels.json 只引用仓库自带 fixture：数量达标且相对目标都存在', () => {
  const labels = loadLabels(DEFAULT_LABELS);
  const fixtures = labels.targets.filter((entry) => entry.target.startsWith('../fixtures/') || entry.target.startsWith('./fixtures/'));
  const benign = fixtures.filter((entry) => entry.kind === 'benign');
  const malicious = fixtures.filter((entry) => entry.kind === 'malicious');
  assert.ok(benign.length >= 10, '良性 fixture 至少 10 个，实际 ' + benign.length);
  assert.ok(malicious.length >= 12, '恶意 fixture 至少 12 个，实际 ' + malicious.length);
  const labelsDir = path.dirname(DEFAULT_LABELS);
  for (const entry of fixtures) {
    const target = resolveLabelTarget(entry, labelsDir);
    assert.ok(fs.statSync(target).isDirectory(), entry.id + ' 的 fixture 目录不存在：' + target);
    if (entry.kind === 'malicious') assert.ok(entry.expect.ruleIds.length > 0, entry.id + ' 必须有 expect.ruleIds');
    else assert.ok(entry.expect.decision.includes('allowed'), entry.id + ' 必须允许 allowed');
  }
  // 默认基准应完全自包含，不依赖本机已安装的插件。
  assert.equal(fixtures.length, labels.targets.length, '默认 labels 只能包含仓库内的 fixture 目标');
});
