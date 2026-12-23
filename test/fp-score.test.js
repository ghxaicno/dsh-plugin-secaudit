import test from 'node:test';
import assert from 'node:assert/strict';

import { buildFiveAnswers } from '../lib/answers.js';
import { STRUCTURAL_DEDUPE, combineFindings } from '../lib/combine.js';
import { renderMarkdown, renderSummary } from '../lib/report.js';
import { countFindings, decideDecision, isCapabilityFinding, verdictOf } from '../lib/score.js';

function signal(overrides) {
  return {
    ruleId: 'exec.dynamic-eval',
    family: 'exec',
    severity: 'high',
    confidence: 'high',
    file: 'a.js',
    line: 1,
    evidence: [{ text: 'new Function( 非字面量 )', kind: 'code' }],
    context: {},
    ...overrides,
  };
}

function fileEntry(rel, signals) {
  return { file: rel, signals, domains: [] };
}

function finding(overrides) {
  return {
    ruleId: 'test.rule',
    family: 'exec',
    severity: 'medium',
    confidence: 'high',
    title: '测试信号',
    file: 'a.js',
    line: 1,
    count: 1,
    evidence: [],
    ...overrides,
  };
}

function combine(structuralFiles) {
  return combineFindings({ files: structuralFiles, originFindings: [], allowDomains: [] });
}

function resultOf(findings, coverage = 'full') {
  const counts = countFindings(findings);
  const verdict = verdictOf({ findings, coverage });
  const decision = decideDecision({ verdict, findings, coverage, allowlist: { matched: false } });
  return { coverage, verdict, decision, counts, findings, scan: { fileCount: 2 }, durationMs: 1200 };
}

test('combine：STRUCTURAL_DEDUPE 只含四个结构类规则', () => {
  assert.deepEqual([...STRUCTURAL_DEDUPE].sort(), [
    'exec.dynamic-command',
    'exec.dynamic-eval',
    'exec.dynamic-require-call',
    'network.dynamic-endpoint',
  ]);
});

test('combine：同一结构证据在 src + build 各命中一次，只算一条、分数 ≤5（schemastery 场景）', () => {
  const evidence = { text: 'new Function( 非字面量 )', kind: 'code' };
  const files = ['src/index.ts', 'build/index.js', 'dist/index.cjs'].map((rel) => (
    fileEntry(rel, [signal({ file: rel, evidence: [{ ...evidence }] })])
  ));
  const combined = combine(files);
  const structural = combined.findings.filter((item) => item.ruleId === 'exec.dynamic-eval');
  assert.equal(structural.length, 1, '同证据跨文件应合并成一条');
  const merged = structural[0];
  assert.equal(merged.count, 3, 'count 记总次数');
  assert.equal(merged.files.length, 3, 'files 记来源文件');
  assert.ok(merged.file, '保留代表文件');
  assert.ok(merged.line > 0, '保留代表行号');
  assert.equal(merged.severity, 'high');
  assert.equal(merged.confidence, 'high');
  assert.equal(merged.evidence[0].text, evidence.text, 'evidence 文本保留');
  assert.ok(merged.title && merged.family === 'exec', 'finding 基础字段不丢');

  const verdict = verdictOf({ findings: combined.findings, coverage: 'full' });
  assert.ok(verdict.score <= 5, '合并后分数应 ≤5，实际 ' + verdict.score);
  assert.notEqual(verdict.level, 'danger', '单条 high 不应直接 danger');
});

test('combine：多个独立源文件各自保留，不按通用 evidence 合并计分', () => {
  const files = Array.from({ length: 7 }, (_, index) => (
    fileEntry('f' + index + '.js', [signal({ file: 'f' + index + '.js' })])
  ));
  const items = combine(files).findings.filter((item) => item.ruleId === 'exec.dynamic-eval');
  assert.equal(items.length, 7, '独立源文件不能被跨文件去重吞掉');
  assert.equal(items.every((item) => item.count === 1), true);
  assert.equal(items.every((item) => item.files === undefined), true);
});

test('combine：同文件多次命中仍是一条，单文件不产生 files 字段', () => {
  const rel = 'lib/a.js';
  const combined = combine([fileEntry(rel, [signal({ file: rel }), signal({ file: rel })])]);
  const items = combined.findings.filter((item) => item.ruleId === 'exec.dynamic-eval');
  assert.equal(items.length, 1);
  assert.equal(items[0].count, 2);
  assert.equal(items[0].files, undefined, 'files 是可选字段，只在跨文件合并时出现');
});

test('combine：证据文本不同不合并', () => {
  const files = [
    fileEntry('src/a.js', [signal({ file: 'src/a.js', evidence: [{ text: 'new Function( 非字面量 )', kind: 'code' }] })]),
    fileEntry('build/a.js', [signal({ file: 'build/a.js', evidence: [{ text: 'eval( 非字面量 )', kind: 'code' }] })]),
  ];
  const items = combine(files).findings.filter((item) => item.ruleId === 'exec.dynamic-eval');
  assert.equal(items.length, 2);
});

test('combine：credential/egress 等非结构规则不合并', () => {
  const evidence = [{ text: 'readFileSync(\'.ssh/id_rsa\')', kind: 'code' }];
  const files = [
    fileEntry('lib/a.js', [signal({ ruleId: 'credential.read-ssh', family: 'credential', file: 'lib/a.js', evidence })]),
    fileEntry('lib/b.js', [signal({ ruleId: 'credential.read-ssh', family: 'credential', file: 'lib/b.js', evidence: [{ text: evidence[0].text, kind: 'code' }] })]),
  ];
  const items = combine(files).findings.filter((item) => item.ruleId === 'credential.read-ssh');
  assert.equal(items.length, 2, '凭据类规则逐条保留');
  assert.equal(items.every((item) => item.files === undefined), true);
});

test('combine：合并时取最严重严重度与最高置信度', () => {
  const files = [
    fileEntry('src/a.js', [signal({ file: 'src/a.js', ruleId: 'exec.dynamic-command', severity: 'high', confidence: 'high' })]),
    fileEntry('build/a.js', [signal({ file: 'build/a.js', ruleId: 'exec.dynamic-command', severity: 'medium', confidence: 'low' })]),
  ];
  const merged = combine(files).findings.find((item) => item.ruleId === 'exec.dynamic-command');
  assert.equal(merged.severity, 'high');
  assert.equal(merged.confidence, 'high');
  assert.equal(merged.count, 2);
});

test('score：critical + medium 置信度只计分，不 danger/blocked', () => {
  const findings = [finding({ severity: 'critical', confidence: 'medium' })];
  const verdict = verdictOf({ findings, coverage: 'full' });
  assert.notEqual(verdict.level, 'danger');
  assert.equal(verdict.level, 'caution');
  assert.ok(verdict.score >= 4, 'critical 仍计分');
  const decision = decideDecision({ verdict, findings, coverage: 'full', allowlist: { matched: false } });
  assert.equal(decision.level, 'warn');
});

test('score：critical + high 置信度仍 danger/blocked', () => {
  const findings = [finding({ severity: 'critical', confidence: 'high' })];
  const verdict = verdictOf({ findings, coverage: 'full' });
  assert.equal(verdict.level, 'danger');
  const decision = decideDecision({ verdict, findings, coverage: 'full', allowlist: { matched: false } });
  assert.equal(decision.level, 'blocked');
});

test('score：critical + low 置信度也不直接 danger', () => {
  const verdict = verdictOf({ findings: [finding({ severity: 'critical', confidence: 'low' })], coverage: 'full' });
  assert.notEqual(verdict.level, 'danger');
});

test('score：硬阻断与置信度无关，始终 blocked', () => {
  const findings = [finding({ ruleId: 'integrity.mismatch', family: 'integrity', severity: 'critical', confidence: 'low' })];
  const verdict = verdictOf({ findings, coverage: 'full' });
  assert.equal(verdict.level, 'danger');
  const decision = decideDecision({ verdict, findings, coverage: 'full', allowlist: { matched: false } });
  assert.equal(decision.level, 'blocked');
  assert.ok(decision.hard.length >= 1);
});

test('score：分数到 12 仍 danger，caution 阈值不变', () => {
  const three = ['a.js', 'b.js', 'c.js'].map((file) => finding({ severity: 'high', file }));
  const verdict = verdictOf({ findings: three, coverage: 'full' });
  assert.equal(verdict.level, 'danger');
  assert.ok(verdict.score >= 12);
  assert.equal(verdictOf({ findings: [finding({ severity: 'high' })], coverage: 'full' }).level, 'caution');
  assert.equal(verdictOf({ findings: [], coverage: 'full' }).level, 'ok');
});

test('score：isCapabilityFinding 只认规则表里的 capability 规则', () => {
  assert.equal(isCapabilityFinding(finding({ ruleId: 'exec.spawn' })), true);
  assert.equal(isCapabilityFinding(finding({ ruleId: 'network.call' })), true);
  assert.equal(isCapabilityFinding(finding({ ruleId: 'credential.read-ssh' })), false);
  assert.equal(isCapabilityFinding(finding({ ruleId: 'test.rule' })), false);
  assert.equal(isCapabilityFinding(null), false);
});

test('answers：capability/info 单列能力项，不写成风险或外发组合', () => {
  const findings = [
    finding({ ruleId: 'network.call', family: 'network', severity: 'info', confidence: 'medium', title: '发起网络请求' }),
    finding({ ruleId: 'exec.spawn', family: 'exec', severity: 'info', confidence: 'medium', title: '启动子进程' }),
    finding({ ruleId: 'credential.clipboard-write', family: 'credential', severity: 'info', confidence: 'medium', title: '写剪贴板' }),
  ];
  const answers = buildFiveAnswers({ findings, domains: { all: [], unknown: [] }, coverage: 'full' });
  assert.ok(answers['能力项'], '应有单独的能力项');
  assert.ok(answers['能力项'].answer.includes('3 条能力/提示项'), answers['能力项'].answer);
  assert.ok(answers['能力项'].evidence.some((line) => line.includes('发起网络请求')));
  const egress = answers['会不会自己发东西'].answer;
  assert.equal(egress.includes('外发组合'), false, '能力项不能写成外发组合：' + egress);
  assert.equal(egress.includes('优先处理'), false);
  assert.equal(answers['读不读账号/凭证'].answer.includes('高风险凭据读取'), false);
});

test('answers：只有 high/critical 才按风险讲', () => {
  const high = finding({ ruleId: 'credential.read-ssh', family: 'credential', severity: 'high', confidence: 'high', title: '读取 SSH 私钥' });
  const answers = buildFiveAnswers({ findings: [high], domains: { all: [], unknown: [] }, coverage: 'full' });
  assert.ok(answers['读不读账号/凭证'].answer.includes('高风险凭据读取'));
  assert.ok(answers['读不读账号/凭证'].evidence.some((line) => line.includes('读取 SSH 私钥')));
});

test('report：短摘要带计分依据、能力项条数与原因置信度', () => {
  const findings = [
    finding({ ruleId: 'credential.clipboard-read', family: 'credential', severity: 'high', confidence: 'medium', title: '读取剪贴板', file: 'lib/a.js', line: 7 }),
    finding({ ruleId: 'exec.spawn', family: 'exec', severity: 'info', confidence: 'medium', title: '启动子进程', file: 'lib/a.js', line: 9 }),
  ];
  const summary = renderSummary(resultOf(findings));
  assert.ok(summary.includes('计分依据：家族封顶后'), summary);
  assert.ok(summary.includes('凭据 3'), '计分依据应给出家族封顶后的分数构成：' + summary);
  assert.ok(summary.includes('能力项 1 条'), summary);
  assert.ok(summary.includes('主要风险'), summary);
  assert.ok(summary.includes('（置信度：中）'), '原因条目应带置信度：' + summary);
});

test('report：只有 capability/info 时明确写未发现需要拦截的风险', () => {
  const findings = [
    finding({ ruleId: 'network.call', family: 'network', severity: 'info', confidence: 'medium', title: '发起网络请求' }),
  ];
  const result = resultOf(findings);
  const summary = renderSummary(result);
  assert.ok(summary.includes('未发现需要拦截的风险'), summary);
  assert.equal(summary.includes('主要风险'), false);
  const markdown = renderMarkdown(result);
  assert.ok(markdown.includes('未发现需要拦截的风险'), '完整报告也应有同样的结论');
});

test('report：有风险项时不写“未发现需要拦截的风险”', () => {
  const findings = [finding({ severity: 'high', title: '真实高风险项' })];
  const summary = renderSummary(resultOf(findings));
  assert.equal(summary.includes('未发现需要拦截的风险'), false);
  assert.ok(summary.includes('真实高风险项'));
});
