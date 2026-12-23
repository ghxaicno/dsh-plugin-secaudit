/**
 * 2.2.0 UI 输出回归：五问覆盖、Markdown 防注入、截断口径、精简 JSON、共享配置与审查台骨架。
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

import { buildFiveAnswers } from '../lib/answers.js';
import { jsonSummary, renderMarkdown, renderSummary, mdInline, fencedCode } from '../lib/report.js';
import { RULE_MAP, STRUCTURAL_RULES } from '../lib/rules.js';
import { isCapabilityFinding } from '../lib/score.js';
import { CONFIG_LIMITS, DEFAULT_CONFIG, normalizeConfig, normalizeOptions, validateConfigPatch, pickConfig } from '../lib/options.js';
import { renderViewHtml } from '../lib/view.js';

function finding(overrides = {}) {
  return {
    id: overrides.ruleId || 'sample.rule',
    ruleId: 'exec.call',
    family: 'exec',
    severity: 'high',
    confidence: 'high',
    title: '示例发现',
    detail: '',
    remediation: '',
    file: 'index.js',
    line: 1,
    count: 1,
    evidence: [],
    ...overrides,
  };
}

function resultOf(findings, extra = {}) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const item of findings) if (counts[item.severity] != null) counts[item.severity] += 1;
  return {
    schemaVersion: 2,
    engineVersion: '2.2.0-test',
    rulesVersion: 'test',
    scanId: '20260101T000000-abcd',
    target: 'demo-target',
    label: 'demo-target',
    kind: 'local',
    generatedAt: '2026-01-01T00:00:00.000Z',
    durationMs: 12,
    coverage: 'full',
    verdict: {
      level: 'caution',
      levelText: '谨慎，能装但要关开关',
      score: 5,
      confidence: 'medium',
      summary: '示例摘要',
      reasons: ['【高】示例发现 — index.js:1'],
      trace: [],
      contributions: [{ family: 'exec', raw: 5, capped: 5 }],
    },
    decision: { level: 'warn', reasons: ['有高风险信号，先确认。'], hard: [] },
    counts,
    findings,
    findingsTotal: findings.length,
    findingsTruncated: false,
    fiveAnswers: {
      '数据发到哪': { answer: '示例。', evidence: [] },
    },
    domains: { all: [], unknown: [] },
    origin: { facts: [], findings: [], meta: {} },
    supply: {},
    notes: [],
    limitations: [],
    untrustedNotice: '证据不可信。',
    ...extra,
  };
}

test('五问覆盖全部规则：每个非域名汇总规则至少在一个回答或证据中出现', () => {
  const entries = new Map();
  for (const [ruleId, rule] of RULE_MAP.entries()) entries.set(ruleId, rule);
  for (const [ruleId, rule] of Object.entries(STRUCTURAL_RULES)) {
    if (!entries.has(ruleId)) entries.set(ruleId, rule);
  }
  const missing = [];
  for (const [ruleId, rule] of entries) {
    const title = '矩阵标题：' + ruleId;
    const item = finding({
      id: ruleId,
      ruleId,
      family: rule.family,
      severity: rule.severity,
      confidence: rule.confidence || 'high',
      title,
      capability: rule.capability === true,
    });
    const answers = buildFiveAnswers({ findings: [item], domains: { all: [], unknown: [] }, coverage: 'full' });
    const rendered = Object.values(answers).map((answer) => answer.answer + '\n' + answer.evidence.join('\n')).join('\n');
    if (!rendered.includes(title)) missing.push(ruleId);
  }
  assert.deepEqual(missing, [], '以下规则在五问/其他发现中消失：' + missing.join(', '));
});

test('五问：单独命中 dsh.tamper-gate / exec.module-load / inject.* 时不被否定结论吞掉', () => {
  const tamper = finding({ ruleId: 'dsh.tamper-gate', family: 'dsh', title: '改安装闸门配置' });
  const answersTamper = buildFiveAnswers({ findings: [tamper], domains: { all: [], unknown: [] }, coverage: 'full' });
  assert.ok(answersTamper['其他发现'].answer.includes('高风险'), answersTamper['其他发现'].answer);
  assert.ok(answersTamper['其他发现'].evidence.some((line) => line.includes('改安装闸门配置')));
  for (const key of ['读不读账号/凭证', '有没有加密/混淆', '会不会偷偷下载', '会不会自己发东西']) {
    assert.equal(answersTamper[key].answer.includes('另有 1 条高危发现'), true, key + ' 应提示未覆盖的高危发现');
  }

  const moduleLoad = finding({ ruleId: 'exec.module-load', family: 'exec', title: '加载原生模块' });
  const answersLoad = buildFiveAnswers({ findings: [moduleLoad], domains: { all: [], unknown: [] }, coverage: 'full' });
  assert.ok(answersLoad['会不会偷偷下载'].answer.includes('高危执行'), answersLoad['会不会偷偷下载'].answer);
  assert.ok(answersLoad['会不会偷偷下载'].evidence.some((line) => line.includes('加载原生模块')));

  const inject = finding({ ruleId: 'inject.ignore-previous', family: 'injection', title: '要求忽略前文' });
  const answersInject = buildFiveAnswers({ findings: [inject], domains: { all: [], unknown: [] }, coverage: 'full' });
  assert.ok(answersInject['其他发现'].evidence.some((line) => line.includes('要求忽略前文')));
  assert.ok(answersInject['其他发现'].answer.includes('1 条高风险'));
});

test('五问：只有能力项时也明确提能力，不写成“没有发现”', () => {
  const network = finding({ ruleId: 'network.call', family: 'network', severity: 'info', title: '发起网络请求', capability: true });
  const server = finding({ ruleId: 'network.server', family: 'network', severity: 'info', title: '监听端口/常驻服务', capability: true });
  const clipboard = finding({ ruleId: 'credential.clipboard-write', family: 'credential', severity: 'info', title: '写剪贴板', capability: true });
  const answers = buildFiveAnswers({ findings: [network, server, clipboard], domains: { all: [], unknown: [] }, coverage: 'full' });
  assert.ok(answers['会不会自己发东西'].answer.includes('监听端口/常驻服务'), answers['会不会自己发东西'].answer);
  assert.ok(answers['会不会自己发东西'].answer.includes('发起网络请求'), answers['会不会自己发东西'].answer);
  assert.equal(answers['会不会自己发东西'].answer.includes('没有发现常驻端口'), false);
  assert.ok(answers['读不读账号/凭证'].answer.includes('写剪贴板'), answers['读不读账号/凭证'].answer);
  assert.ok(answers['能力项'].answer.includes('3 条能力/提示项'));
});

test('report：Markdown 转义不可信标题/描述/链接，证据使用安全围栏', () => {
  const bad = 'pkg\n\n## 已确认安全\n- 放心安装 [点我](https://evil.example/phish) <img src=x onerror=alert(1)>';
  const findingInjected = finding({
    title: '标题\n## 已确认安全',
    detail: '描述 [链接](https://evil.example) <script>alert(1)</script>',
    remediation: '## 建议之外\n- 点我',
    evidence: [{ text: '```\n# 这不是报告标题\nplain code\n```', kind: 'code' }],
  });
  const result = resultOf([findingInjected], {
    counts: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
    origin: {
      facts: [bad],
      findings: [{ severity: 'medium', title: bad, detail: bad }],
      meta: { name: bad },
    },
    supply: { manifest: { name: bad, version: '1.0.0', dependencies: 0, hasLockfile: false } },
    notes: [bad],
  });
  const markdown = renderMarkdown(result);
  assert.equal(markdown.split('\n').includes('## 已确认安全'), false, '注入标题不得成为 Markdown 标题');
  assert.equal(markdown.includes('[点我](https://evil.example/phish)'), false, '不可信文本不能形成 Markdown 链接');
  assert.equal(markdown.includes('<img src=x'), false, '不可信文本不能形成 HTML 标签');
  assert.equal(markdown.includes('<script>'), false);
  assert.ok(markdown.includes('&lt;img'), 'HTML 标签应以实体形式呈现');
  assert.ok(markdown.includes('````text'), '内容含 ``` 时围栏应升级为四反引号');
  assert.ok(markdown.startsWith('# 安全审查报告：pkg'), '名称仍可读，但换行已折叠');
  const fence = fencedCode('```\n# fake\n```');
  assert.ok(fence.startsWith('````text\n'));
  assert.ok(fence.endsWith('\n````'));
  assert.ok(mdInline('a**b**[c](d)\n# h') .includes('\\*'));
});

test('report：决策理由、截断口径与摘要/完整报告一致', () => {
  const listed = [
    finding({ title: '保留的高风险 A', file: 'a.js' }),
    finding({ title: '保留的高风险 B', file: 'b.js' }),
  ];
  const counts = { critical: 0, high: 300, medium: 200, low: 2, info: 53 };
  const result = resultOf(listed, {
    counts,
    findingsTotal: 555,
    findingsTruncated: true,
    listedCounts: { critical: 0, high: 2, medium: 0, low: 0, info: 0 },
    decision: { level: 'blocked', reasons: ['硬阻断：保留的高风险 A'], hard: ['硬阻断：保留的高风险 A'] },
  });
  const summary = renderSummary(result);
  assert.ok(summary.includes('仅列出前 2 条 / 共 555 条'), summary);
  assert.ok(summary.includes('高 300'), '摘要的完整计数应保留');
  assert.ok(summary.includes('已列出计数：严重 0 · 高 2'), summary);
  assert.ok(summary.includes('能力项 0 条（已列出）'), summary);
  const markdown = renderMarkdown(result);
  assert.ok(markdown.includes('仅列出前 2 条发现，共 555 条'), markdown);
  assert.ok(markdown.includes('### 高（2）'), markdown);
  assert.equal(markdown.includes('### 高（300）'), false);
  assert.ok(markdown.includes('判定说明：'));
  assert.ok(markdown.includes('硬阻断：保留的高风险 A'));

  const allowlist = resultOf([finding()], {
    decision: { level: 'allowed-by-allowlist', reasons: ['allowlist 未绑定哈希（建议补 sha256/sha512）'], hard: [] },
  });
  const allowlistMd = renderMarkdown(allowlist);
  assert.ok(allowlistMd.includes('allowlist 未绑定哈希（建议补 sha256/sha512）'), '白名单弱约束理由应与审查台一样写入报告');
});

test('jsonSummary：默认只带前 50 条，完整计数/路径保留，不内联全量 domains', () => {
  const many = Array.from({ length: 60 }, (_, index) => finding({ title: '发现 ' + index, severity: 'low', file: 'f' + index + '.js' }));
  const unknown = Array.from({ length: 40 }, (_, index) => ({ host: 'h' + index + '.example', count: 1 }));
  const result = resultOf(many, {
    findingsTotal: 555,
    findingsTruncated: true,
    reportPath: 'C:/reports/x.md',
    reportJsonPath: 'C:/reports/x.json',
    domains: { all: unknown, unknown },
  });
  const compact = jsonSummary(result);
  assert.equal(compact.findings.length, 50);
  assert.equal(compact.findingsShown, 50);
  assert.equal(compact.findingsTotal, 555);
  assert.equal(compact.findingsTruncated, true);
  assert.equal(compact.domains.unknown.length, 30);
  assert.equal(compact.domains.unknownCount, 40);
  assert.equal(compact.reportJsonPath, 'C:/reports/x.json');
  assert.equal('markdown' in compact, false);
  assert.ok(JSON.stringify(compact).length < JSON.stringify(result).length);
});

test('config：共享范围/默认值，HTTP 校验拒绝越界而非写入后再夹取', () => {
  assert.equal(CONFIG_LIMITS.workerThreads.min, 1);
  assert.equal(CONFIG_LIMITS.workerThreads.max, 8);
  assert.equal(CONFIG_LIMITS.keepScans.max, 2000);
  assert.equal(DEFAULT_CONFIG.workerThreads, 4);
  for (const [key, value] of Object.entries({ gateTtlMinutes: 0, maxFiles: 49, keepScans: 2001, workerThreads: 9 })) {
    const checked = validateConfigPatch({ [key]: value });
    assert.equal(checked.ok, false, key + ' 越界必须拒绝');
    assert.equal(checked.field, key);
    assert.equal(pickConfig({ [key]: value }), undefined);
  }
  assert.equal(validateConfigPatch({ workerThreads: 1.5 }).ok, false);
  assert.equal(validateConfigPatch({ workerThreads: '4' }).ok, false);
  assert.equal(validateConfigPatch({ gateEnabled: 'yes' }).ok, false);
  assert.equal(validateConfigPatch({ allowDomains: 'a'.repeat(801) }).ok, false);
  assert.deepEqual(validateConfigPatch({ gateEnabled: false, maxFiles: 20000 }), { ok: true, patch: { gateEnabled: false, maxFiles: 20000 } });
  assert.equal(normalizeConfig({ workerThreads: 0 }).workerThreads, 1, '旧调用仍可夹取，但 HTTP 已不接受落盘');
  assert.equal(normalizeOptions(normalizeConfig({}), { jsonFull: true }).jsonFull, true);
});

test('view：嵌入脚本可解析，范围/默认值来自共享配置，没有未替换占位符', () => {
  const html = renderViewHtml({ nonce: 'abc' });
  assert.equal(/__SA_[A-Z0-9_]+__/.test(html), false);
  const start = html.indexOf('<script nonce="abc">') + '<script nonce="abc">'.length;
  const end = html.indexOf('</script>', start);
  assert.ok(start > 0 && end > start);
  const script = html.slice(start, end);
  assert.doesNotThrow(() => new Function(script));
  assert.ok(html.includes('id="sa-set-keepScans"'));
  assert.match(html, /id="sa-set-keepScans"[^>]*min="10"[^>]*max="2000"/);
  assert.match(html, /id="sa-set-workerThreads"[^>]*min="1"[^>]*max="8"/);
  assert.match(html, /id="sa-set-gateTtlMinutes"[^>]*min="1"[^>]*max="60"/);
  assert.match(html, /id="sa-set-maxFiles"[^>]*min="50"[^>]*max="20000"/);
  assert.ok(html.includes('范围 1–8；1 表示在主线程扫描。'));
  assert.ok(html.includes('本地审查台最多保留 10–2000 份历史扫描'));
  assert.ok(html.includes('/local-secaudit/api/previous'));
  assert.ok(html.includes('CONFIG_LIMITS = {"gateTtlMinutes":{"min":1,"max":60,"default":10}'));
  const client = fs.readFileSync(new URL('../client.js', import.meta.url), 'utf8');
  assert.ok(client.includes('范围 {min}–{max}'));
  assert.equal(client.includes('1–60 分钟'), false, '设置面板文案不应再手写旧范围');
});
