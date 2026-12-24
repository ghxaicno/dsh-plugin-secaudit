/**
 * 结论层：权重、家族封顶、硬阻断、decision 与解释 trace。
 */
import { CONFIDENCE_WEIGHT, FAMILY_CAP, HARD_RULE_IDS, SEVERITY_LABEL, SEVERITY_ORDER, SEVERITY_WEIGHT, VERDICT_CAUTION_SCORE, VERDICT_DANGER_SCORE } from './const.js';
import { RULE_MAP } from './rules.js';
import type { Confidence, FindingLike, Severity } from './schema.js';

export const LEVEL_TEXT = { ok: '可以装', caution: '谨慎，能装但要关开关', danger: '不建议直接装' };
export const DECISION_LABEL = {
  blocked: '已拦截，先确认',
  'needs-approval': '未读源码/覆盖不全，不能放行',
  'allowed-by-allowlist': '人工 allowlist 放行',
  warn: '有警告但不拦截',
  allowed: '可以继续',
};

export type VerdictLevel = keyof typeof LEVEL_TEXT;
export type DecisionLevel = keyof typeof DECISION_LABEL;

/** 家族原始分与封顶后的分数（解释 score 怎么来的）。 */
export interface VerdictContribution {
  family: string;
  raw: number;
  capped: number;
}

export interface VerdictTraceEntry {
  ruleId: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  family: string;
  file: string;
  line: number;
  points: number;
}

export type Verdict = {
  level: VerdictLevel;
  levelText: string;
  score: number;
  confidence: Confidence;
  summary: string;
  reasons: string[];
  counts: Record<string, number>;
  trace: VerdictTraceEntry[];
  contributions: VerdictContribution[];
  hard: string[];
};

/** 评分/决定所需的 allowlist 命中信息（由 allowlist.evaluateAllowlist 提供）。 */
export interface AllowlistLike {
  matched?: boolean;
  hardOverridden?: boolean;
  acceptHardRejectReason?: string | null;
  weakHash?: boolean;
  weakExpiry?: boolean;
}

export type Decision = {
  level: DecisionLevel;
  reasons: string[];
  hard: string[];
  hardOverridden?: boolean;
};

/** capability 规则只记录能力（匹配时严重度为 info），不计分，也不当风险讲。 */
export function isCapabilityFinding(finding: { ruleId?: string } | null | undefined): boolean {
  if (!finding) return false;
  const rule = finding.ruleId ? RULE_MAP.get(finding.ruleId) : undefined;
  return Boolean(rule && rule.capability);
}

export function weightOf(finding: FindingLike): number {
  const severityWeights: Record<string, number> = SEVERITY_WEIGHT;
  const confidenceWeights: Record<string, number> = CONFIDENCE_WEIGHT;
  const base = severityWeights[String(finding.severity)] == null ? 0.5 : severityWeights[String(finding.severity)];
  const confidence = confidenceWeights[String(finding.confidence)] == null ? 0.6 : confidenceWeights[String(finding.confidence)];
  return base * confidence;
}

export function countFindings(findings: FindingLike[] | null | undefined): Record<string, number> {
  const counts: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const finding of findings || []) {
    const key = String(finding.severity);
    if (counts[key] != null) counts[key] += 1;
  }
  return counts;
}

/**
 * @returns {{level: string, score: number, confidence: string, summary: string, reasons: string[], counts: object, trace: object[]}}
 */
export function verdictOf({ findings, coverage = 'full' }: { findings?: FindingLike[] | null; coverage?: string }): Verdict {
  const list: FindingLike[] = findings || [];
  const counts = countFindings(list);
  const families = new Map<string, number>();
  const familyCaps: Record<string, number> = FAMILY_CAP;
  const severityOrder: Record<string, number> = SEVERITY_ORDER;
  const severityLabels: Record<string, string> = SEVERITY_LABEL;
  for (const finding of list) {
    if (finding.severity === 'info') continue;
    const family = finding.family || 'other';
    const current = families.get(family) || 0;
    families.set(family, current + weightOf(finding));
  }
  let score = 0;
  const contributions: VerdictContribution[] = [];
  for (const [family, value] of families) {
    const cap = familyCaps[family] == null ? 10 : familyCaps[family];
    const capped = Math.min(Number(value), cap);
    score += capped;
    contributions.push({ family, raw: Math.round(Number(value) * 10) / 10, capped: Math.round(capped * 10) / 10 });
  }
  score = Math.round(score * 10) / 10;

  const hard: string[] = [];
  for (const finding of list) {
    if (HARD_RULE_IDS.has(finding.ruleId)) hard.push('硬阻断：' + finding.title + (finding.file ? '（' + finding.file + '）' : ''));
  }

  // 只有硬阻断、高置信度的 critical 或分数到门槛才判 danger；
  // 中/低置信度的 critical 只计分，避免“模糊 critical 直接 blocked”。
  const criticalHighConfidence = list.filter((item) => item.severity === 'critical' && item.confidence === 'high');

  let level: VerdictLevel = 'ok';
  if (hard.length || criticalHighConfidence.length || score >= VERDICT_DANGER_SCORE) level = 'danger';
  else if (counts.high > 0 || score >= VERDICT_CAUTION_SCORE) level = 'caution';
  if (coverage !== 'full' && level === 'ok') level = 'caution';

  const reasons: string[] = [];
  if (coverage !== 'full') reasons.push('没有读到完整源码（只查了元数据、下载失败或扫描截断），不能据此判定安全');
  const sorted = [...list]
    .filter((item) => item.severity !== 'info')
    .sort((a, b) => {
      const sa = severityOrder[String(a.severity)] == null ? 9 : severityOrder[String(a.severity)];
      const sb = severityOrder[String(b.severity)] == null ? 9 : severityOrder[String(b.severity)];
      if (sa !== sb) return sa - sb;
      return weightOf(b) - weightOf(a);
    });
  const top = sorted.slice(0, 6);
  for (const item of top) {
    const where = item.file ? ' — ' + item.file + (item.line ? ':' + item.line : '') : '';
    reasons.push('【' + (severityLabels[String(item.severity)] || String(item.severity)) + '】' + item.title + where);
  }

  const trace: VerdictTraceEntry[] = [];
  for (const item of sorted.slice(0, 12)) {
    trace.push({
      ruleId: item.ruleId,
      title: item.title,
      severity: item.severity,
      confidence: item.confidence,
      family: item.family,
      file: item.file,
      line: item.line,
      points: Math.round(weightOf(item) * 10) / 10,
    });
  }

  const confidence: Confidence = hard.length || criticalHighConfidence.length || (counts.high >= 2 && score >= VERDICT_DANGER_SCORE)
    ? 'high'
    : counts.high > 0 || counts.critical > 0 || score >= VERDICT_CAUTION_SCORE ? 'medium' : 'low';
  const cautionParts: string[] = [];
  if (counts.high > 0) cautionParts.push(counts.high + ' 个高风险');
  if (counts.medium > 0) cautionParts.push(counts.medium + ' 个中风险');
  if (counts.critical > 0) cautionParts.push(counts.critical + ' 个严重但置信度不足');
  const summary = level === 'danger'
    ? '发现 ' + counts.critical + ' 个严重、' + counts.high + ' 个高风险信号，先别装。'
    : level === 'caution'
      ? '没有达到拦截门槛，但有 ' + (cautionParts.length ? cautionParts.join('、') + '信号' : '需要确认的信号') + '需要人工确认。'
      : '读代码后没有发现外发、凭据读取、混淆或高危执行迹象。';

  const levelText: Record<string, string> = LEVEL_TEXT;
  return { level, levelText: levelText[level], score, confidence, summary, reasons, counts, trace, contributions, hard };
}

export function decideDecision({ verdict, findings, coverage, allowlist }: { verdict: Verdict; findings?: FindingLike[] | null; coverage?: string; allowlist?: AllowlistLike | null }): Decision {
  const hard: string[] = [];
  for (const finding of findings || []) {
    if (HARD_RULE_IDS.has(finding.ruleId)) hard.push('硬阻断：' + finding.title + (finding.file ? '（' + finding.file + '）' : ''));
  }
  const matched = allowlist && allowlist.matched ? allowlist : null;

  if (hard.length) {
    if (matched && matched.hardOverridden) {
      return { level: 'allowed-by-allowlist', reasons: ['硬阻断已被人工 acceptHard 覆盖'], hard, hardOverridden: true };
    }
    const reasons = [...new Set(hard)];
    if (matched && matched.acceptHardRejectReason) reasons.push('acceptHard 未生效：' + matched.acceptHardRejectReason);
    return { level: 'blocked', reasons, hard };
  }
  if (coverage !== 'full') {
    return { level: 'needs-approval', reasons: ['没有读到完整源码（只读元数据/下载失败/扫描截断），不能据此放行'], hard };
  }
  if (matched) {
    const reasons: string[] = [];
    if (matched.weakHash) reasons.push('allowlist 未绑定哈希（建议补 sha256/sha512）');
    if (matched.weakExpiry) reasons.push('allowlist 未设到期时间');
    return { level: 'allowed-by-allowlist', reasons, hard };
  }
  if (verdict.level === 'danger') return { level: 'blocked', reasons: verdict.reasons.slice(0, 6), hard };
  if (verdict.level === 'caution') return { level: 'warn', reasons: verdict.reasons.slice(0, 5), hard };
  return { level: 'allowed', reasons: [], hard };
}
