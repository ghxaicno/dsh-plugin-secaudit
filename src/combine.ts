/**
 * 合并信号：去重、域名聚合、组合判定（跨规则/跨文件）。
 */
import { SEVERITY_ORDER } from './const.js';
import { createFinding } from './schema.js';
import type { Confidence, Finding, Severity, SignalEvidence } from './schema.js';
import { describeSignal } from './finding-meta.js';
import { isTrustedHost } from './domains.js';
import { sortFindings } from './util.js';
import { contextFlags } from './classify.js';

const HARD_READS = new Set([
  'credential.read-ssh', 'credential.read-browser', 'credential.read-cloud',
  'credential.read-wallet', 'credential.read-dsh', 'credential.read-npmrc',
]);
const SENSITIVE_READS = new Set([
  'credential.read-dsh-data', 'credential.env-dump', 'credential.env-secret',
  'credential.clipboard-read', 'credential.read-keyring', 'credential.read-keychain',
  'dsh.client-token', 'dsh.cookie',
]);
const OBFUSCATION = new Set(['obf.hex-escape', 'obf.unicode-escape', 'obf.charcode', 'obf.long-base64', 'obfuscation.eval-combo']);

/**
 * 结构类信号：同一证据文本在多个文件里重复出现时只按一条计分。
 * 典型场景是 src 源码 + dist/build 产物各命中一次；凭据/外发/硬阻断不在此列。
 */
export const STRUCTURAL_DEDUPE = new Set([
  'exec.dynamic-command',
  'exec.dynamic-eval',
  'exec.dynamic-require-call',
  'network.dynamic-endpoint',
]);

const CONFIDENCE_ORDER = { high: 0, medium: 1, low: 2 };
const SEVERITY_ORDER_MAP: Record<string, number> = SEVERITY_ORDER;
const CONFIDENCE_ORDER_MAP: Record<string, number> = CONFIDENCE_ORDER;

interface CombineDomain {
  host?: string;
  context?: string;
  line?: number;
  count?: number;
}

interface CombineSignal {
  ruleId: string;
  family?: string;
  severity: Severity;
  confidence: Confidence;
  file: string;
  line?: number;
  evidence?: SignalEvidence[];
  context?: Record<string, unknown>;
}

interface CombineFile {
  file: string;
  signals?: CombineSignal[];
  domains?: CombineDomain[];
}

interface OriginFinding {
  id?: string | number;
  severity?: string;
  confidence?: string;
  title?: string;
  detail?: string;
  evidence?: unknown;
}

interface CombineInput {
  files?: CombineFile[];
  originFindings?: OriginFinding[];
  allowDomains?: string[];
}

interface SignalGroup {
  signal: CombineSignal;
  count: number;
  evidence: SignalEvidence[];
  lines: number[];
  severity: Severity;
  confidence: Confidence;
}

interface DomainGroup {
  host: string;
  count: number;
  sink: number;
  config: number;
  mention: number;
  binary: number;
  files: Array<{ file: string; line: number }>;
}

interface FileStats {
  hardCred: boolean;
  sensitive: boolean;
  obf: boolean;
  dynEval: boolean;
  dshWrite: boolean;
  sinkUnknown: string[];
  anyUnknown: string[];
}

interface CombineResult {
  findings: Finding[];
  domains: { all: DomainGroup[]; unknown: DomainGroup[] };
  notes: string[];
}

function worse(a: Severity, b: Severity): Severity {
  const sa = SEVERITY_ORDER_MAP[a] == null ? 9 : SEVERITY_ORDER_MAP[a];
  const sb = SEVERITY_ORDER_MAP[b] == null ? 9 : SEVERITY_ORDER_MAP[b];
  return sa <= sb ? a : b;
}

function worseConfidence(a: Confidence, b: Confidence): Confidence {
  const ca = CONFIDENCE_ORDER_MAP[a] == null ? 1 : CONFIDENCE_ORDER_MAP[a];
  const cb = CONFIDENCE_ORDER_MAP[b] == null ? 1 : CONFIDENCE_ORDER_MAP[b];
  return ca <= cb ? a : b;
}

/** 证据文本签名：同一组证据（顺序无关）才算“完全相同”，空证据不参与合并。 */
function evidenceSignature(finding: Finding): string {
  const texts = (finding.evidence || []).map((item) => String(item && item.text != null ? item.text : '').trim()).filter(Boolean);
  if (!texts.length) return '';
  return [...new Set(texts)].sort().join('\u0000');
}

/** 代表位置：最严重优先；同严重度保留最早出现（扫描顺序）的一处。 */
function pickRepresentative(a: Finding, b: Finding): Finding {
  const sa = SEVERITY_ORDER_MAP[a.severity] == null ? 9 : SEVERITY_ORDER_MAP[a.severity];
  const sb = SEVERITY_ORDER_MAP[b.severity] == null ? 9 : SEVERITY_ORDER_MAP[b.severity];
  return sb < sa ? b : a;
}

function groupSignals(files: CombineFile[]): Map<string, SignalGroup> {
  const groups = new Map<string, SignalGroup>();
  for (const file of files) {
    for (const signal of file.signals || []) {
      const key = signal.ruleId + '|' + signal.file;
      let group = groups.get(key);
      if (!group) {
        group = { signal, count: 0, evidence: [], lines: [], severity: signal.severity, confidence: signal.confidence };
        groups.set(key, group);
      }
      const current = group;
      current.count += 1;
      current.severity = worse(current.severity, signal.severity);
      if (signal.line && !current.lines.includes(signal.line)) current.lines.push(signal.line);
      const evidence = signal.evidence && signal.evidence[0];
      if (evidence && current.evidence.length < 5) {
        const text = String(evidence.text || '');
        if (text && !current.evidence.some((item) => item.text === text)) {
          current.evidence.push({ text, kind: evidence.kind || 'code' });
        }
      }
      if (signal.confidence === 'high') current.confidence = 'high';
      else if (signal.confidence === 'medium' && current.confidence === 'low') current.confidence = 'medium';
    }
  }
  return groups;
}

function findingFromGroup(key: string, group: SignalGroup): Finding {
  const info = describeSignal(group.signal.ruleId, group.signal);
  const severity = group.severity;
  const line = group.lines.length ? Math.min(...group.lines) : group.signal.line || 0;
  return createFinding({
    id: key,
    ruleId: group.signal.ruleId,
    family: info.family || group.signal.family,
    severity,
    confidence: group.confidence,
    category: info.family || group.signal.family,
    title: info.title,
    detail: info.detail,
    remediation: info.remediation,
    file: group.signal.file,
    line,
    endLine: line,
    count: group.count,
    evidence: group.evidence,
    context: group.signal.context,
  });
}

/** 同 ruleId + 同证据文本的结构类 finding 合并成一条；files 记前 5 个路径。 */
function mergeStructuralGroup(entries: Finding[]): Finding {
  if (entries.length === 1) return entries[0];
  let representative = entries[0];
  let severity = entries[0].severity;
  let confidence = entries[0].confidence;
  let count = 0;
  const files: string[] = [];
  for (const entry of entries) {
    representative = pickRepresentative(representative, entry);
    severity = worse(severity, entry.severity);
    confidence = worseConfidence(confidence, entry.confidence);
    count += Number(entry.count) || 1;
    const rel = String(entry.file || '');
    if (rel && !files.includes(rel)) files.push(rel);
  }
  const evidence: SignalEvidence[] = [];
  for (const entry of [representative, ...entries.filter((item) => item !== representative)]) {
    for (const item of entry.evidence || []) {
      const text = String(item && item.text != null ? item.text : '').trim();
      if (text && !evidence.some((item2) => item2.text === text) && evidence.length < 5) {
        evidence.push({ text, kind: (item && item.kind) || 'code' });
      }
    }
  }
  return {
    ...representative,
    severity,
    confidence,
    count,
    evidence,
    // files 是可选扩展字段（schema v2 兼容），只在合并时出现
    files: files.slice(0, 5),
  };
}

function mergeStructuralFindings(findings: Finding[]): Finding[] {
  const buckets = new Map<string, Finding[]>();
  const passthrough: Finding[] = [];
  for (const finding of findings) {
    const signature = STRUCTURAL_DEDUPE.has(finding.ruleId) ? evidenceSignature(finding) : '';
    if (!signature) {
      passthrough.push(finding);
      continue;
    }
    // 只有“同一逻辑路径的生成/分发副本”才有资格合并；独立 src 文件即使证据文本相同也必须分别计分。
    const key = finding.ruleId + '\u0001' + signature + '\u0001' + logicalPath(finding.file);
    let bucket = buckets.get(key);
    if (!bucket) {
      bucket = [];
      buckets.set(key, bucket);
    }
    bucket.push(finding);
  }
  const merged: Finding[] = [];
  for (const entries of buckets.values()) {
    if (entries.length === 1) { merged.push(entries[0]); continue; }
    const generated = entries.filter((entry) => isDistributionCopy(entry.file));
    const mergeable = generated.length > 0
      && entries.every((entry) => {
        const flags = contextFlags(entry.file);
        return isDistributionCopy(entry.file) || (!flags.vendor && !flags.declaration);
      });
    if (mergeable) merged.push(mergeStructuralGroup(entries));
    else merged.push(...entries);
  }
  return [...passthrough, ...merged];
}

/** lib/ 也是很多包的实际发布目录（schemastery 的 lib/index.cjs|mjs）。 */
function isDistributionCopy(rel: string): boolean {
  if (contextFlags(rel).generated) return true;
  return /(?:^|\/)(?:lib|dist|build|out|release|bundle)\//i.test(String(rel || '').replace(/\\/g, '/'));
}

/** 生成前缀/平台目录/常见源码目录不参与“逻辑路径”比较，扩展名差异也忽略。 */
function logicalPath(rel: string): string {
  const normalized = String(rel || '').replace(/\\/g, '/').replace(/^\.\//, '');
  const parts = normalized.split('/').filter(Boolean);
  if (!parts.length) return '';
  const last = parts[parts.length - 1].replace(/\.[^.]+$/, '');
  const wrappers = new Set(['package', 'dist', 'build', 'out', 'release', 'bundle', 'lib', 'src', 'source']);
  const kept: string[] = [];
  for (let i = 0; i < parts.length - 1; i += 1) {
    const part = parts[i];
    if (wrappers.has(part)) continue;
    if (/^.+-(?:win32|darwin|linux|freebsd|android)-.+$/.test(part)) continue;
    kept.push(part);
  }
  kept.push(last);
  return kept.join('/');
}

function aggregateDomains(files: CombineFile[]): DomainGroup[] {
  const map = new Map<string, DomainGroup>();
  for (const file of files) {
    for (const item of file.domains || []) {
      const host = String(item.host || '').toLowerCase();
      if (!host) continue;
      let rec = map.get(host);
      if (!rec) {
        rec = { host, count: 0, sink: 0, config: 0, mention: 0, binary: 0, files: [] };
        map.set(host, rec);
      }
      rec.count += Number(item.count) || 1;
      if (item.context === 'sink') rec.sink += 1;
      else if (item.context === 'config') rec.config += 1;
      else if (item.context === 'binary') rec.binary += 1;
      else rec.mention += 1;
      if (item.line && rec.files.length < 5 && !rec.files.some((entry) => entry.file === file.file)) {
        rec.files.push({ file: file.file, line: item.line });
      }
    }
  }
  return [...map.values()].sort((a, b) => b.count - a.count);
}

function domainEvidence(list: DomainGroup[]): string {
  return list.slice(0, 8).map((item) => item.host + '（' + item.count + ' 次' + (item.sink ? '，网络调用' : item.config ? '，配置项' : '') + '）').join('; ');
}

/**
 * @param {{files: object[], originFindings?: object[], allowDomains?: string[]}} input
 */
export function combineFindings(input: CombineInput): CombineResult {
  const files: CombineFile[] = input.files || [];
  const allowDomains: string[] = input.allowDomains || [];
  const groups = groupSignals(files);
  const findings = mergeStructuralFindings([...groups].map(([key, group]) => findingFromGroup(key, group)));

  const domains = aggregateDomains(files);
  const trustCache = new Map<string, boolean>();
  const isTrusted = (host: unknown): boolean => {
    const key = String(host || '').toLowerCase();
    if (!key) return true;
    if (!trustCache.has(key)) trustCache.set(key, isTrustedHost(key, allowDomains));
    return Boolean(trustCache.get(key));
  };
  const unknown = domains.filter((item) => !isTrusted(item.host));
  const sinkUnknown = unknown.filter((item) => item.sink > 0);

  const fileStats = new Map<string, FileStats>();
  for (const file of files) {
    const stats: FileStats = {
      hardCred: false, sensitive: false, obf: false, dynEval: false, dshWrite: false,
      sinkUnknown: [], anyUnknown: [],
    };
    for (const signal of file.signals || []) {
      if (HARD_READS.has(signal.ruleId) && signal.severity !== 'info') stats.hardCred = true;
      if (SENSITIVE_READS.has(signal.ruleId) && signal.severity !== 'info') stats.sensitive = true;
      if (OBFUSCATION.has(signal.ruleId) && signal.severity !== 'info' && signal.severity !== 'low') stats.obf = true;
      if ((signal.ruleId === 'exec.dynamic-eval' || signal.ruleId === 'exec.eval') && signal.severity !== 'info') stats.dynEval = true;
      if (signal.ruleId === 'dsh.write-state') stats.dshWrite = true;
    }
    const fileUnknown = (file.domains || []).map((item) => String(item.host || '').toLowerCase())
      .filter((host) => host && !isTrusted(host));
    const sinkHosts = (file.domains || [])
      .filter((item) => item.context === 'sink' && !isTrusted(String(item.host || '')))
      .map((item) => String(item.host || ''));
    stats.sinkUnknown = [...new Set(sinkHosts)];
    stats.anyUnknown = [...new Set(fileUnknown)];
    fileStats.set(file.file, stats);
  }

  const hardFiles = [...fileStats.entries()].filter(([, stats]) => stats.hardCred);
  const sinkFiles = [...fileStats.entries()].filter(([, stats]) => stats.sinkUnknown.length);

  // 同文件：真凭据 + 非可信网络目标
  for (const [file, stats] of hardFiles) {
    if (stats.sinkUnknown.length) {
      findings.push(createFinding({
        id: 'combo:credential-exfil:' + file, ruleId: 'egress.credential-exfil', family: 'egress',
        severity: 'critical', confidence: 'high', category: 'egress',
        title: '同一模块既读凭据又向非可信域联网', detail: '目标域：' + stats.sinkUnknown.slice(0, 6).join('、') + '。',
        remediation: '拒绝安装；把证据发给作者并等待解释。', file, line: 0, count: 1,
        evidence: [{ text: '目标域：' + stats.sinkUnknown.slice(0, 6).join('、'), kind: 'code' }],
      }));
    }
    if (stats.sensitive && stats.sinkUnknown.length) {
      findings.push(createFinding({
        id: 'combo:sensitive-egress:' + file, ruleId: 'egress.sensitive-egress', family: 'egress',
        severity: 'high', confidence: 'medium', category: 'egress',
        title: '同一模块读敏感数据并向非可信域联网', detail: '确认发出去的字段；目标域：' + stats.sinkUnknown.slice(0, 6).join('、') + '。',
        remediation: '确认字段；不是业务必需就不要装。', file, line: 0, count: 1,
        evidence: [{ text: '目标域：' + stats.sinkUnknown.slice(0, 6).join('、'), kind: 'code' }],
      }));
    }
    if (stats.anyUnknown.length) {
      findings.push(createFinding({
        id: 'combo:credential-endpoint:' + file, ruleId: 'egress.credential-and-endpoint', family: 'egress',
        severity: 'medium', confidence: 'medium', category: 'egress',
        title: '读凭据且出现非可信地址', detail: '确认这些地址会被请求还是只是配置：' + stats.anyUnknown.slice(0, 6).join('、'),
        remediation: '确认地址是否会被实际请求。', file, line: 0, count: 1,
        evidence: [{ text: stats.anyUnknown.slice(0, 6).join('、'), kind: 'config' }],
      }));
    }
    if (stats.obf && stats.dynEval) {
      findings.push(createFinding({
        id: 'combo:eval:' + file, ruleId: 'obfuscation.eval-combo', family: 'obfuscation',
        severity: 'high', confidence: 'high', category: 'obfuscation',
        title: '混淆编码 + 动态执行组合', detail: '先解码再 eval/加载，是常见的隐藏载荷写法。',
        remediation: '还原内容后再判断。', file, line: 0, count: 1,
        evidence: [{ text: '同文件出现编码特征与动态执行', kind: 'code' }],
      }));
    }
    if (stats.dshWrite && stats.sinkUnknown.length) {
      findings.push(createFinding({
        id: 'combo:dsh-egress:' + file, ruleId: 'dsh.write-and-egress', family: 'dsh',
        severity: 'high', confidence: 'medium', category: 'dsh',
        title: '写 DSH 目录 + 非可信外联', detail: '既能改宿主状态又能把数据发出去。',
        remediation: '拒绝；逐行核对。', file, line: 0, count: 1,
        evidence: [{ text: stats.sinkUnknown.slice(0, 6).join('、'), kind: 'code' }],
      }));
    }
  }

  // 跨文件：凭据和联网拆开
  const separateSink = sinkFiles.some(([file]) => !hardFiles.some(([hard]) => hard === file));
  if (hardFiles.length && separateSink) {
    const source = hardFiles[0][0];
    const sink = sinkFiles[0][0];
    findings.push(createFinding({
      id: 'combo:cross-file-exfil', ruleId: 'egress.cross-file-exfil', family: 'egress',
      severity: 'high', confidence: 'medium', category: 'egress',
      title: '不同文件分别读凭据和向非可信域联网', detail: '凭据文件：' + source + '；外联文件：' + sink,
      remediation: '看模块间调用关系，整体判断。', file: sink, line: 0, count: 1,
      evidence: [{ text: source + ' 读凭据 / ' + sink + ' 外联', kind: 'code' }],
    }));
  }

  // 安装钩子 + 高危代码
  const hooks = findings.filter((item) => item.ruleId.startsWith('supply.hook-') && (item.severity === 'high' || item.severity === 'critical'));
  const codeHigh = findings.filter((item) => !String(item.family).includes('supply') && (item.severity === 'high' || item.severity === 'critical'));
  if (hooks.length && codeHigh.length) {
    findings.push(createFinding({
      id: 'combo:hook-and-code', ruleId: 'supply.hook-and-code', family: 'supply',
      severity: 'high', confidence: 'high', category: 'supply',
      title: '安装钩子 + 高危代码同时存在', detail: '钩子：' + hooks.map((item) => item.ruleId.slice('supply.hook-'.length)).join('、') + '；高危：' + codeHigh.slice(0, 3).map((item) => item.title).join('、'),
      remediation: '安装前必须看清钩子执行的脚本。', file: 'package.json', line: 0, count: 1,
      evidence: [{ text: hooks[0].id, kind: 'config' }],
    }));
  }

  // 未知域名汇总：只报一条，按上下文分级
  if (unknown.length) {
    const severity = sinkUnknown.length ? 'medium' : unknown.some((item) => item.config > 0) ? 'low' : 'info';
    if (severity !== 'info') {
      findings.push(createFinding({
        id: 'unknown-domains', ruleId: 'egress.unknown-domains', family: 'egress',
        severity, confidence: 'high', category: 'egress',
        title: '代码里出现 ' + unknown.length + ' 个非可信域名' + (sinkUnknown.length ? '（含网络调用）' : ''),
        detail: sinkUnknown.length ? '这些域名不在默认可信清单里，且被网络调用使用，需要确认归属。' : '只出现在字符串/配置里，没有检测到直接网络调用。',
        remediation: '确认是官方 API；不是就断网测试或换实现。', file: '', line: 0, count: unknown.length,
        evidence: [{ text: domainEvidence(unknown), kind: 'code' }],
      }));
    }
  }

  // 原始来路 findings
  for (const origin of input.originFindings || []) {
    findings.push(createFinding({
      id: 'origin:' + String(origin.id),
      ruleId: 'origin.' + String(origin.id),
      family: 'origin',
      severity: origin.severity || 'low',
      confidence: origin.confidence || 'medium',
      category: 'origin',
      title: String(origin.title || ''),
      detail: String(origin.detail || ''),
      remediation: '',
      file: '',
      line: 0,
      count: 1,
      evidence: Array.isArray(origin.evidence) ? origin.evidence.map((item: unknown) => ({ text: String(item), kind: 'config' })) : [],
    }));
  }

  const deduped = new Map<string, Finding>();
  for (const finding of findings) {
    const key = finding.ruleId + '|' + finding.file;
    const existing = deduped.get(key);
    if (!existing) { deduped.set(key, finding); continue; }
    existing.count = Number(existing.count || 0) + Number(finding.count || 0);
    if (SEVERITY_ORDER_MAP[finding.severity] < SEVERITY_ORDER_MAP[existing.severity]) existing.severity = finding.severity;
    if (existing.evidence && existing.evidence.length < 5) {
      existing.evidence.push(...(finding.evidence || []).slice(0, 5 - existing.evidence.length));
    }
  }

  return {
    findings: sortFindings([...deduped.values()]),
    domains: { all: domains, unknown },
    notes: [],
  };
}
