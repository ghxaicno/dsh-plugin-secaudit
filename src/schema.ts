/**
 * secaudit 2.0 结果 schema（v2）与构造/校验辅助。
 *
 * Signal：单条规则命中。
 * Finding：合并后给用户看的发现。
 * ScanResult：audit() 的完整返回值，也是 scans/<id>.json 的内容。
 */
import { SCHEMA_VERSION, SEVERITY_ORDER } from './const.js';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type Confidence = 'high' | 'medium' | 'low';

/** 规则在哪种上下文里匹配。 */
export type RuleContext = 'code' | 'string' | 'comment' | 'doc' | 'config';

/** 路径上下文标记（classify.contextFlags() 的结构）；弱上下文只用于降置信度。 */
export interface ContextFlags {
  testish?: boolean;
  tooling?: boolean;
  generated?: boolean;
  declaration?: boolean;
  vendor?: boolean;
  dist?: boolean;
}

/** 非正则命中（结构分析、组合、二进制、压缩包等）可覆盖的元信息。 */
export interface SignalMeta {
  family?: string;
  severity?: Severity;
  confidence?: Confidence;
  kind?: string;
}

export interface SignalEvidence {
  text: string;
  kind: string;
}

export interface Signal {
  ruleId: string;
  family: string;
  severity: Severity;
  confidence: Confidence;
  file: string;
  line: number;
  endLine?: number;
  evidence?: SignalEvidence[];
  count?: number;
  context?: Record<string, unknown>;
}

export interface Finding {
  id: string;
  ruleId: string;
  family: string;
  severity: Severity;
  confidence: Confidence;
  category?: string;
  title: string;
  detail?: string;
  remediation?: string;
  file: string;
  line: number;
  endLine?: number;
  count?: number;
  evidence?: SignalEvidence[];
  context?: Record<string, unknown>;
  files?: string[];
}

/** 评分、归类、五问五答读取的最小 Finding 形状；完整 Finding 可直接传入。 */
export type FindingLike = Pick<Finding, 'ruleId' | 'family' | 'severity' | 'confidence' | 'title' | 'file' | 'line'>;

/** createSignal 接受的动态输入；字段来自规则表或调用方，构造时统一归一化。 */
export interface SignalInput {
  ruleId?: unknown;
  family?: unknown;
  severity?: unknown;
  confidence?: unknown;
  file?: unknown;
  line?: unknown;
  endLine?: unknown;
  evidence?: unknown;
  count?: unknown;
  context?: unknown;
  [key: string]: unknown;
}

/** createFinding 接受的动态输入；与 SignalInput 一样是未校验的 JSON/对象边界。 */
export interface FindingInput {
  id?: unknown;
  ruleId?: unknown;
  family?: unknown;
  severity?: unknown;
  confidence?: unknown;
  category?: unknown;
  title?: unknown;
  detail?: unknown;
  remediation?: unknown;
  file?: unknown;
  line?: unknown;
  endLine?: unknown;
  count?: unknown;
  evidence?: unknown;
  context?: unknown;
  [key: string]: unknown;
}

export interface ScanOptions {
  deep?: boolean;
  ref?: string | null;
  profile?: string | null;
  maxFiles?: number;
  skip?: string[];
  allowDomains?: string[];
  showInjectionText?: boolean;
  auditDeps?: boolean;
  full?: boolean;
  json?: boolean;
  jsonFull?: boolean;
  summary?: boolean;
  writeReport?: boolean;
  workerThreads?: number;
  keepScans?: number;
  gateTtlMinutes?: number;
  gateEnabled?: boolean;
  [key: string]: unknown;
}

export interface ScanFileResult {
  file: string;
  signals?: Signal[];
  domains?: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

export interface ScanResult {
  schemaVersion: number;
  engineVersion: string;
  rulesVersion: string;
  scanId: string;
  target: string;
  label?: string;
  kind?: string;
  generatedAt: string;
  durationMs: number;
  coverage: string;
  verdict: Record<string, unknown>;
  decision: Record<string, unknown>;
  counts: Record<string, number>;
  findings: Finding[];
  findingsTotal?: number;
  findingsTruncated?: boolean;
  fiveAnswers?: Record<string, unknown>;
  domains?: Record<string, unknown>;
  origin?: Record<string, unknown>;
  supply?: Record<string, unknown>;
  notes?: string[];
  limitations?: string[];
  untrustedNotice?: string;
  [key: string]: unknown;
}

export interface ProgressEvent {
  phase: string;
  done: number;
  total: number;
  message?: string;
}

export type ProgressCallback = (event: ProgressEvent) => void;

export interface DepsResult {
  findings?: Finding[];
  notes?: string[];
  advisories?: string[];
  status?: string;
  source?: string | null;
  checked?: number;
  unresolved?: number;
  advisoriesTruncated?: boolean;
  [key: string]: unknown;
}

export interface ScanState {
  root?: string;
  fileCount: number;
  codeFiles: number;
  bytes: number;
  contentHash?: string | null;
  quickHash?: string | null;
  truncated: boolean;
  skipped: number;
  errors: string[];
  readBytes?: number;
  gaps?: unknown[];
  gapCount?: number;
  limits?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface AuditOptions extends ScanOptions {
  signal?: AbortSignal | null;
  onProgress?: ProgressCallback;
  config?: Record<string, unknown>;
  threads?: number;
  viewUrlFor?: (file: string) => string;
  deps?: unknown;
}

export type AuditResult = ScanResult;

/**
 * @typedef {Object} Signal
 * @property {string} ruleId
 * @property {string} family
 * @property {'critical'|'high'|'medium'|'low'|'info'} severity
 * @property {'high'|'medium'|'low'} confidence
 * @property {string} file
 * @property {number} line
 * @property {number} [endLine]
 * @property {{text: string, kind: 'code'|'config'|'doc'|'string'|'binary'}} [evidence]
 * @property {number} [count]
 * @property {{testish?: boolean, tooling?: boolean, generated?: boolean, minified?: boolean, declaration?: boolean, vendor?: boolean, dist?: boolean}} [context]
 */

/**
 * @typedef {Object} Finding
 * @property {string} id
 * @property {string} ruleId
 * @property {string} family
 * @property {'critical'|'high'|'medium'|'low'|'info'} severity
 * @property {'high'|'medium'|'low'} confidence
 * @property {string} category
 * @property {string} title
 * @property {string} detail
 * @property {string} [remediation]
 * @property {string} file
 * @property {number} line
 * @property {number} [endLine]
 * @property {number} count
 * @property {{text: string, kind: string}[]} evidence
 * @property {string[]} [files] 结构性规则合并重复证据时的来源文件（最多 5 个）
 * @property {object} [context]
 */

export function createSignal(input: SignalInput | null | undefined): Signal {
  if (!input || !input.ruleId) throw new Error('signal 需要 ruleId');
  return {
    ruleId: String(input.ruleId),
    family: (input.family || 'other') as string,
    severity: (input.severity || 'low') as Severity,
    confidence: (input.confidence || 'medium') as Confidence,
    file: String(input.file || ''),
    line: Number(input.line) || 0,
    endLine: Number(input.endLine) || 0,
    evidence: input.evidence ? [input.evidence as SignalEvidence] : [],
    count: Number(input.count) || 1,
    context: (input.context || {}) as Record<string, unknown>,
  };
}

function toEvidence(item: unknown): SignalEvidence {
  const value = item as { text?: unknown; kind?: unknown } | null | undefined;
  return {
    text: String(item && value && value.text != null ? value.text : item),
    kind: String(item && value && value.kind ? value.kind : 'code'),
  };
}

export function createFinding(input: FindingInput): Finding {
  return {
    id: String(input.id || input.ruleId || 'finding'),
    ruleId: String(input.ruleId || input.id || 'finding'),
    family: (input.family || 'other') as string,
    severity: (input.severity || 'low') as Severity,
    confidence: (input.confidence || 'medium') as Confidence,
    category: (input.category || input.family || 'other') as string,
    title: String(input.title || ''),
    detail: String(input.detail || ''),
    remediation: String(input.remediation || ''),
    file: String(input.file || ''),
    line: Number(input.line) || 0,
    endLine: Number(input.endLine) || 0,
    count: Number(input.count) || 1,
    evidence: Array.isArray(input.evidence) ? input.evidence.map(toEvidence) : [],
    context: (input.context || {}) as Record<string, unknown>,
  };
}

export function emptyCounts(): Record<string, number> {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

export function countFindings(findings: ReadonlyArray<{ severity?: unknown }> | null | undefined): Record<string, number> {
  const counts = emptyCounts();
  for (const finding of findings || []) {
    const key = finding && finding.severity;
    if (key && counts[String(key)] != null) counts[String(key)] += 1;
  }
  return counts;
}

export function sortBySeverity<T extends { severity?: unknown }>(findings: T[] | null | undefined): T[] {
  const order: Record<string, number> = SEVERITY_ORDER;
  return [...(findings || [])].sort((a, b) => {
    const sa = order[String(a.severity)] == null ? 9 : order[String(a.severity)];
    const sb = order[String(b.severity)] == null ? 9 : order[String(b.severity)];
    return sa - sb;
  });
}

/** 给审查台/文档用的最小完整示例（字段名以此为准）。 */
export const EXAMPLE_RESULT = {
  schemaVersion: SCHEMA_VERSION,
  engineVersion: '2.1.0',
  rulesVersion: '2',
  scanId: '20261113T120000-abcd',
  target: 'dshmarket',
  kind: 'npm',
  label: 'dshmarket',
  ref: '1.2.3',
  generatedAt: '2026-11-13T04:00:00.000Z',
  durationMs: 1234,
  coverage: 'full',
  verdict: { level: 'caution', score: 6.5, confidence: 'medium', summary: '需要人工确认。', reasons: ['【高】读取 SSH 私钥 — lib/a.js:12'] },
  decision: { level: 'warn', reasons: ['【高】读取 SSH 私钥 — lib/a.js:12'], hard: [], trace: [] },
  counts: { critical: 0, high: 1, medium: 2, low: 3, info: 0 },
  findings: [{
    id: 'credential.read-ssh:lib/a.js:12',
    ruleId: 'credential.read-ssh',
    family: 'credential',
    severity: 'high',
    confidence: 'high',
    category: 'credential',
    title: '读取 SSH 私钥',
    detail: '代码引用了 ~/.ssh 下的私钥文件。',
    remediation: '确认用途；不需要就删掉。',
    file: 'lib/a.js',
    line: 12,
    endLine: 12,
    count: 2,
    evidence: [{ text: "readFileSync(join(homedir(), '.ssh/id_rsa'))", kind: 'code' }],
    context: { testish: false, tooling: false, generated: false },
  }],
  scan: {
    root: 'C:/tmp/secaudit-x/src',
    fileCount: 120,
    codeFiles: 80,
    bytes: 640000,
    contentHash: 'sha256-of-tree',
    quickHash: 'sha256-of-mtime-tree',
    truncated: false,
    limits: { maxFiles: 6000 },
    skipped: 1,
    errors: [],
  },
  origin: { facts: [], findings: [], meta: {} },
  supply: {
    manifest: { name: 'demo', version: '1.0.0' },
    patch: null,
    lock: null,
    gitRemote: null,
    binaries: [],
    archives: [],
    deps: { checked: 0, unresolved: 0, notes: [] },
  },
  // 五问五答之外，2.1 起可能多一个可选键「能力项」（capability/info 命中，不计入风险分）。
  fiveAnswers: {
    '数据发到哪': { answer: '没有发现网络地址。', evidence: [] },
  },
  allowlist: { matched: false },
  gate: { ttlMinutes: 10, expiresAt: '2026-11-13T04:10:00.000Z' },
  reportPath: '~/secaudit-reports/demo-1.md',
  viewUrl: 'http://127.0.0.1:55303/local-secaudit/view#scan=20261113T120000-abcd',
  notes: [],
  limitations: ['纯静态扫描。'],
};
