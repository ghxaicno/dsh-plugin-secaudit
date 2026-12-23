/**
 * 单文件扫描：分类 -> 解析 -> 规则/结构分析 -> Signal。
 * 只读；不 require/import/执行被审代码。
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import { LIMITS } from './const.js';
import { classifyPath, contextFlags, isJsLike } from './classify.js';
import { collectMatches, signalForMatch, structuralSignal, metaSignal, MAX_MATCHES_PER_RULE, MAX_SIGNALS_PER_FILE } from './match.js';
import { RULE_MAP } from './rules.js';
import { analyzeDoc, hiddenCharSignal, maskDataUris } from './doc.js';
import { analyzeManifest } from './manifest.js';
import { scanPatch, patchSignals, PATCH_META } from './patch.js';
import type { PatchFacts } from './patch.js';
import { analyzeLock } from './lock.js';
import { inspectArchive } from './archive.js';
import { analyzeBinary, sniffFormat } from './binary.js';
import { tokenize } from './lexer.js';
import { analyzeJs } from './js.js';
import { isDynamicInterpreterCall, resolveConstEndpoint, semanticSignals } from './js-semantics.js';
import { extractUrls, extractBareHosts, isTrustedHost } from './domains.js';
import { findEntropySecrets, redactSecret } from './secrets.js';
import { lineAt, sha256, trimEvidence } from './util.js';
import type { ScanFileResult, Signal } from './schema.js';

// ---- scan.ts 内部使用的结构类型 ----
// 多数上游模块（lexer/js/binary/...）尚未补全返回类型；这里只声明本文件真正读取的字段。

/** lexer.tokenize() 产出的 token：type 有 string/template/comment/ident/punct 等。 */
interface LexToken {
  type: string;
  value: string;
  raw: string;
  start: number;
  end: number;
  line: number;
  endLine: number;
  quasi?: string;
  expressions?: Array<{ start: number; end: number; line?: number }>;
}

interface Lexed {
  tokens: LexToken[];
  masked: string;
}

type ContextFlags = ReturnType<typeof contextFlags>;
type ClassifyInfo = ReturnType<typeof classifyPath>;

/** analyzeJs() 收集到的调用实参：字面量或动态表达式片段。 */
interface JsCallArg {
  kind: 'string' | 'dynamic';
  value: string;
  line: number;
  shape?: string;
  nonLiteral?: boolean;
}

interface JsCall {
  name: string;
  line: number;
  args: JsCallArg[];
  literalStrings?: string[];
  literalTokens?: Array<{ start: number; value: string; line: number }>;
}

interface JsProperty {
  key: string;
  value: string;
  line: number;
}

interface JsAnalysis {
  calls?: JsCall[];
  imports?: Array<{ module: string; line: number; dynamic?: boolean }>;
  strings?: Array<{ value: string; line: number; context?: string }>;
  properties?: JsProperty[];
  constants?: Record<string, string>;
  errors?: unknown[];
  minified?: boolean;
}

interface EntropyCandidate {
  value: string;
  line: number;
}

interface EntropyLineRecord {
  skip: boolean;
  spans: Array<[number, number]>;
}

interface JsPassState {
  entropy: EntropyCandidate | null;
  minified?: boolean;
}

type DomainRecord = { host: string; context: string; line: number; count: number };
/** 域名列表；去重索引/截断标记是不可枚举属性，不会进入 JSON 输出。 */
type DomainList = DomainRecord[] & {
  _domainIndex?: Map<string, DomainRecord>;
  _domainTruncated?: boolean;
};

type ArchiveRecord = {
  file: string;
  format: string;
  files: number;
  bytes: number;
  encrypted: boolean;
  nestedExecutable: string[];
  scripts: string[];
  pathTraversal: string[];
  huge: boolean;
};

type BinaryRecord = {
  file: string;
  format: string;
  size: number;
  sha256: string | null;
  packed: string | null;
  signed: boolean | null;
  entropy: number;
};

type LockRecord = {
  name: string;
  error?: string;
  packages?: number;
  nonRegistry?: Array<{ name: string; resolved: string }>;
  missingIntegrity?: number;
  installScripts?: string[];
};

type GapRecord = { kind: string; file?: string | null; reason: string };

/** 单文件扫描结果：在共享的 ScanFileResult 上补全具体字段。 */
export interface ScanOut extends ScanFileResult {
  file: string;
  kind: string;
  size: number;
  sha256: string | null;
  signals: Signal[];
  domains: DomainList;
  binaries: BinaryRecord[];
  archives: ArchiveRecord[];
  manifest: Record<string, unknown> | null;
  patch: PatchFacts | null;
  lock: LockRecord | null;
  notes: string[];
  errors: string[];
  gaps: GapRecord[];
  truncated: boolean;
  analysisTruncated: boolean;
}

export interface ScanEntry {
  rel: string;
  size: number;
  [key: string]: unknown;
}

export interface ScanFileOptions {
  showInjectionText?: boolean;
  [key: string]: unknown;
}

/** 网络目标来自这些根名下的配置对象时，按「配置驱动」降级，不按动态拼接处理。 */
const CONFIG_ENDPOINT_ROOTS = new Set(['config', 'options', 'settings', 'params', 'props', 'env', 'ctx', 'this']);
/** 引用页面自身地址的写法：同源访问，不按外部动态端点报。 */
const LOCAL_ENDPOINT_RE = /location\.(?:origin|host|hostname|href)\b|\b(?:window|document)\.location\b/;
/** 对象字面量参数里的目标字段：值是字面量时不按「动态目标」处理。 */
const OBJECT_ENDPOINT_KEYS = new Set(['host', 'hostname', 'url', 'origin']);
/** 解释器自身路径：test/tooling 脚本里可以当写死的可执行文件。 */
const SELF_EXECUTABLE_RE = /^process\s*\.\s*(?:execPath|argv\s*\[\s*0\s*\])$/;
/** 同一行已有更具体的结构信号时，抑制这些同义通用规则。 */
const SUPPRESSED_BY_STRUCTURAL: Record<string, string[]> = {
  'exec.dynamic-eval': ['exec.eval'],
  'exec.dynamic-require-call': ['exec.dynamic-require'],
  'exec.dynamic-command': ['exec.call'],
};
/** 高熵候选的同行排除项：哈希/完整性/uuid/etag 所在行不当密钥。 */
const ENTROPY_LINE_SKIP_RE = /\b(?:sha-?256|sha-?512|integrity|uuid|etag)\b/i;
const URL_SPAN_RE = /https?:\/\/[^\s"'`<>()]+/gi;
const DATA_URI_RE = /data:[a-z0-9.+-]+\/[a-z0-9.+-]+(?:;[a-z0-9.+-]+)*,[^\s"'`<>()]+/gi;
const DATA_URI_PREFIX_RE = /^data:/i;

const NETWORK_NAMES = new Set(['fetch', 'request', 'get', 'axios', 'axios.get', 'axios.post', 'axios.request', 'WebSocket', 'EventSource', 'sendBeacon', 'XMLHttpRequest', 'connect']);
const EXEC_NAMES = new Set(['exec', 'execSync', 'execFile', 'execFileSync', 'spawn', 'spawnSync']);
const DYN_EVAL_NAMES = new Set(['eval', 'Function']);
const CONTROL_KEYWORDS = new Set(['if', 'for', 'while', 'switch', 'catch', 'with', 'function', 'return', 'typeof', 'await', 'new', 'delete', 'void', 'in', 'of']);

/** 找出「直接作为函数实参」的字符串 token 下标；对象属性/数组元素不算。 */
function buildArgStringIndex(tokens: LexToken[]): Set<number> {
  const set = new Set<number>();
  const stack: Array<{ char: string; call: boolean }> = [];
  let prev: LexToken | null = null;
  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index];
    if (token.type === 'comment') continue;
    if (token.type === 'string' || token.type === 'template') {
      const top = stack[stack.length - 1];
      if (top && top.char === '(' && top.call) set.add(index);
    } else if (token.type === 'punct' && (token.value === '(' || token.value === '[' || token.value === '{')) {
      let call = false;
      if (token.value === '(' && prev) {
        if (prev.type === 'ident') call = !CONTROL_KEYWORDS.has(prev.value);
        else if (prev.type === 'punct' && (prev.value === ')' || prev.value === ']')) call = true;
      }
      stack.push({ char: token.value, call });
    } else if (token.type === 'punct' && (token.value === ')' || token.value === ']' || token.value === '}')) {
      stack.pop();
    }
    prev = token;
  }
  return set;
}

function readBuffer(file: string, max: number) {
  try {
    const stat = fs.statSync(file);
    if (stat.size > max) return { buffer: null, size: stat.size, tooBig: true, error: null };
    const buffer = fs.readFileSync(file);
    return { buffer, size: buffer.length, tooBig: false, error: null };
  } catch (error) {
    return { buffer: null, size: 0, tooBig: false, error: errorText(error) };
  }
}

function readText(file: string, max: number) {
  let fd: number | null = null;
  try {
    fd = fs.openSync(file, 'r');
    const stat = fs.fstatSync(fd);
    const want = Math.min(max, stat.size);
    const buffer = Buffer.allocUnsafe(want);
    let read = 0;
    while (read < want) {
      const n = fs.readSync(fd, buffer, read, want - read, read);
      if (!n) break;
      read += n;
    }
    return {
      buffer: buffer.subarray(0, read),
      size: stat.size,
      truncated: read < stat.size,
      error: null,
    };
  } catch (error) {
    return { buffer: Buffer.alloc(0), size: 0, truncated: false, error: errorText(error) };
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd); } catch { /* ignore */ }
    }
  }
}

/** 取错误的消息文本；error 在 catch 里是 unknown，不能直接读 message。 */
function errorMessage(error: unknown): string {
  if (error && typeof error === 'object' && 'message' in error) {
    const message = (error as { message?: unknown }).message;
    if (message) return String(message);
  }
  return String(error);
}

function errorText(error: unknown): string {
  return errorMessage(error).slice(0, 160);
}

/** 对完整文件字节流式算 SHA-256（用于内容指纹，不随分析窗口截断）。 */
function hashFile(file: string) {
  let fd: number | null = null;
  try {
    fd = fs.openSync(file, 'r');
    const hash = crypto.createHash('sha256');
    const size = fs.fstatSync(fd).size;
    const buffer = Buffer.allocUnsafe(Math.min(Math.max(size, 1), 1024 * 1024));
    let total = 0;
    while (true) {
      const read = fs.readSync(fd, buffer, 0, buffer.length, null);
      if (!read) break;
      hash.update(buffer.subarray(0, read));
      total += read;
    }
    return { hash: hash.digest('hex'), size: total, error: null };
  } catch (error) {
    return { hash: null, size: 0, error: errorText(error) };
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd); } catch { /* ignore */ }
    }
  }
}

function textLooksBinary(buffer: Buffer | null | undefined): boolean {
  if (!buffer || !buffer.length) return false;
  const sample = buffer.subarray(0, 8192);
  if (sample.includes(0)) return true;
  let control = 0;
  for (const byte of sample) {
    if (byte < 9 || (byte > 13 && byte < 32)) control += 1;
  }
  return control / sample.length > 0.3;
}

/** 取实参文本的根标识符；process.env.X 归为 env。 */
function rootIdentifier(value: unknown): string {
  const raw = String(value || '').trim();
  if (/^this\s*(?:\.|$)/.test(raw)) return 'this';
  if (/^process\s*\.\s*env\b/.test(raw)) return 'env';
  const match = /^[A-Za-z_$][\w$]*/.exec(raw);
  return match ? match[0] : '';
}

/** member/ident 形状且根名是常见配置对象：目标来自配置，不是拼接/调用构造。 */
function isConfigEndpointArg(arg: JsCallArg | null | undefined): boolean {
  if (!arg || (arg.shape !== 'member' && arg.shape !== 'ident')) return false;
  return CONFIG_ENDPOINT_ROOTS.has(rootIdentifier(arg.value));
}

/** 实参文本引用了 location.origin/host 等页面自身地址：同源访问。 */
function isLocalEndpointArg(arg: JsCallArg | null | undefined): boolean {
  if (!arg) return false;
  return LOCAL_ENDPOINT_RE.test(String(arg.value || ''));
}

/** ident 形状且不是配置根名：目标是普通局部变量/返回值。 */
function isVariableEndpointArg(arg: JsCallArg | null | undefined): boolean {
  if (!arg) return false;
  return arg.shape === 'ident' && !isConfigEndpointArg(arg);
}

/**
 * 对象字面量实参里是否有 host/hostname/url/origin 的字面量值。
 * analysis.properties 只记录字符串字面量，所以命中就说明目标字段是写死的。
 */
function hasLiteralEndpointProperty(arg: JsCallArg | null | undefined, call: JsCall, properties: JsProperty[]): boolean {
  if (!arg || arg.shape !== 'other') return false;
  if (String(arg.value || '').trim().charAt(0) !== '{') return false;
  const span = (String(arg.value || '').match(/\n/g) || []).length;
  return (properties || []).some((entry) => entry.line >= call.line
    && entry.line <= call.line + span
    && OBJECT_ENDPOINT_KEYS.has(String(entry.key || '').toLowerCase()));
}

/** process.execPath / process.argv[0]：解释器自身路径。 */
function isSelfExecutableArg(arg: JsCallArg | null | undefined): boolean {
  if (!arg) return false;
  return arg.shape === 'member' && SELF_EXECUTABLE_RE.test(String(arg.value || '').trim());
}

/**
 * 高熵候选的上下文过滤：URL、data: 载荷、哈希/完整性/uuid/etag 所在行都跳过。
 * 每个候选所在行只切一次、URL/data 区间只算一次；否定的行不再重复跑正则。
 */
function entropyContextAllowed(source: string, index: number, cache: Map<number, EntropyLineRecord> | null = null): boolean {
  const lineStart = Math.max(0, source.lastIndexOf('\n', index - 1) + 1);
  let record = cache ? cache.get(lineStart) : undefined;
  if (!record) {
    let lineEnd = source.indexOf('\n', index);
    if (lineEnd < 0) lineEnd = source.length;
    const line = source.slice(lineStart, lineEnd);
    const skip = ENTROPY_LINE_SKIP_RE.test(line);
    record = { skip, spans: [] };
    if (!skip) {
      for (const re of [URL_SPAN_RE, DATA_URI_RE]) {
        re.lastIndex = 0;
        let match: RegExpExecArray | null;
        while ((match = re.exec(line)) !== null) record.spans.push([match.index, match.index + match[0].length]);
      }
      record.spans.sort((a, b) => a[0] - b[0]);
    }
    if (cache) cache.set(lineStart, record);
  }
  if (record.skip) return false;
  const offset = index - lineStart;
  for (const span of record.spans) {
    if (span[0] > offset) break;
    if (offset < span[1]) return false;
  }
  return true;
}

/** 找第一条可信的高熵候选（每文件最多一条）。 */
function collectEntropyCandidate(source: string, lineBase = 1): EntropyCandidate | null {
  const cache = new Map<number, EntropyLineRecord>();
  const found = findEntropySecrets(source, {
    max: 1,
    checkLine: (value: string, index: number) => entropyContextAllowed(source, index, cache),
  });
  if (!found.length) return null;
  return { value: found[0].value, line: lineBase + lineAt(source, found[0].index) - 1 };
}

/**
 * 字符串 token 内的高熵候选：data:/URL 片段在 token 内排除，
 * sha256/integrity/uuid/etag 按候选所在的整行排除（token 值里看不到行首的 key 名）。
 */
function collectTokenEntropyCandidate(token: { value: string; line: number }, getTextLines: () => string[]): EntropyCandidate | null {
  const cache = new Map<number, EntropyLineRecord>();
  const found = findEntropySecrets(token.value, {
    max: 1,
    checkLine: (value: string, index: number) => entropyContextAllowed(token.value, index, cache),
  });
  if (!found.length) return null;
  const line = token.line + lineAt(token.value, found[0].index) - 1;
  const lineText = getTextLines()[line - 1] || '';
  if (ENTROPY_LINE_SKIP_RE.test(lineText)) return null;
  return { value: found[0].value, line };
}

/** 同行已有更具体的结构信号时，去掉同义通用规则，避免一条证据报两次。 */
function dedupeStructuralSignals(signals: Signal[]): Signal[] {
  const suppressed = new Set<string>();
  for (const signal of signals) {
    const targets = SUPPRESSED_BY_STRUCTURAL[signal.ruleId];
    if (!targets) continue;
    for (const target of targets) suppressed.add(target + '|' + signal.line);
  }
  if (!suppressed.size) return signals;
  return signals.filter((signal) => !suppressed.has(signal.ruleId + '|' + signal.line));
}

const MAX_DOMAINS_PER_FILE = 500;

function addDomain(list: DomainList, host: string, context: string, line: number): void {
  if (!host) return;
  let index = list._domainIndex;
  if (!index) {
    index = new Map<string, DomainRecord>();
    Object.defineProperty(list, '_domainIndex', { value: index, enumerable: false, configurable: true });
    Object.defineProperty(list, '_domainTruncated', { value: false, enumerable: false, configurable: true, writable: true });
  }
  const key = host + '\0' + context;
  const existing = index.get(key);
  if (existing) { existing.count += 1; return; }
  if (index.size >= MAX_DOMAINS_PER_FILE) {
    list._domainTruncated = true;
    return;
  }
  const record: DomainRecord = { host, context, line, count: 1 };
  index.set(key, record);
  list.push(record);
}

function finalizeDomains(out: ScanOut): void {
  const domains = out.domains;
  const truncated = Boolean(domains._domainTruncated);
  if (truncated) {
    const reason = '单个文件的唯一域名/上下文组合超过 ' + MAX_DOMAINS_PER_FILE + ' 条，后续域名未记录';
    out.gaps.push({ kind: 'domain-limit', file: out.file, reason });
    out.errors.push(reason);
  }
  delete domains._domainIndex;
  delete domains._domainTruncated;
}

const SIGNAL_RANK: Record<string, number | undefined> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const SIGNAL_CONFIDENCE: Record<string, number | undefined> = { high: 0, medium: 1, low: 2 };

/**
 * 单文件信号上限：先保证非 info 与高严重度信号留下，再轮到能力/提示项。
 * 返回保持原相对顺序，避免改变展示与合并的既有排序。
 */
export function capSignals(signals: Signal[], limit = MAX_SIGNALS_PER_FILE): Signal[] {
  if (!Array.isArray(signals) || signals.length <= limit) return signals || [];
  const ranked = signals.map((signal, index) => ({
    index,
    info: signal.severity === 'info' ? 1 : 0,
    severity: SIGNAL_RANK[signal.severity] ?? 9,
    confidence: SIGNAL_CONFIDENCE[signal.confidence] ?? 3,
  })).sort((a, b) => (a.info - b.info) || (a.severity - b.severity) || (a.confidence - b.confidence) || (a.index - b.index));
  const keep = new Set(ranked.slice(0, limit).map((item) => item.index));
  return signals.filter((_, index) => keep.has(index));
}

function tokenMatchText(token: LexToken): string {
  return token.quasi !== undefined ? token.quasi : token.value;
}

function analyzeJsPass(text: string, file: string, flags: ContextFlags, out: ScanOut, state: JsPassState, depth: number): void {
  const lexed = tokenize(text) as Lexed;
  const { tokens, masked } = lexed;
  const analysis = analyzeJs(text, { lexed: { tokens, masked } }) as JsAnalysis;
  const signals = out.signals;
  let textLines: string[] | null = null;
  const getTextLines = (): string[] => textLines || (textLines = text.split(/\r?\n/));
  const structural = (ruleId: string, line: number, evidence: string): void => {
    const signal = structuralSignal(ruleId, file, line, evidence, flags);
    if (signal) signals.push(signal);
  };

  for (const hit of collectMatches(masked, ['code'], MAX_MATCHES_PER_RULE)) {
    signals.push(signalForMatch(hit.rule, file, hit.line, hit.evidence, flags, 'code'));
  }

  const argStrings = buildArgStringIndex(tokens);
  const execArgStarts = new Map<number, { start: number; value: string; line: number }>();
  for (const call of analysis.calls || []) {
    for (const item of call.literalTokens || []) execArgStarts.set(item.start, item);
  }
  for (let tokenIndex = 0; tokenIndex < tokens.length; tokenIndex += 1) {
    const token = tokens[tokenIndex];
    if (token.type !== 'string' && token.type !== 'template') continue;
    const tokenText = tokenMatchText(token);
    const isDataUri = DATA_URI_PREFIX_RE.test(tokenText);
    if (!isDataUri) {
      const isArg = argStrings.has(tokenIndex) || execArgStarts.has(token.start);
      if (isArg) {
        for (const hit of collectMatches(tokenText, ['string'], MAX_MATCHES_PER_RULE)) {
          signals.push(signalForMatch(hit.rule, file, token.line, hit.evidence, flags, 'string'));
        }
      } else {
        // 非调用实参的字符串多半是数据表/文案：只查写死的密钥，不做能力规则匹配。
        for (const hit of collectMatches(tokenText, ['string'], MAX_MATCHES_PER_RULE, (rule: { id?: unknown }) => String(rule.id).startsWith('secret.'))) {
          signals.push(signalForMatch(hit.rule, file, token.line, hit.evidence, flags, 'string'));
        }
      }
      // 高熵只在字符串上下文看，跳过 data: 载荷，且每文件最多一条。
      if (!state.entropy) {
        state.entropy = collectTokenEntropyCandidate({ value: tokenText, line: token.line }, getTextLines);
      }
    }
  }

  const commentTokens = tokens.filter((token) => token.type === 'comment');
  for (const token of commentTokens) {
    for (const hit of collectMatches(token.value, ['comment'], MAX_MATCHES_PER_RULE)) {
      signals.push(signalForMatch(hit.rule, file, token.line, hit.evidence, flags, 'doc'));
    }
    for (const url of extractUrls(token.value)) addDomain(out.domains, url.host, 'mention', token.line);
  }

  for (const entry of analysis.strings || []) {
    for (const url of extractUrls(entry.value)) addDomain(out.domains, url.host, entry.context || 'mention', entry.line);
  }
  for (const entry of analysis.imports || []) {
    if (!entry.module) continue;
    if (/^https?:/i.test(entry.module)) {
      const url = extractUrls(entry.module)[0];
      if (url) addDomain(out.domains, url.host, 'sink', entry.line);
    }
  }

  for (const item of semanticSignals(tokens)) {
    signals.push(metaSignal(item.ruleId, file, item.line, item.evidence, flags, {
      family: item.family, severity: item.severity, confidence: item.confidence, kind: item.kind,
    }));
  }

  for (const call of analysis.calls || []) {
    const name = String(call.name || '');
    const short = name.split('.').pop() || '';
    const args = call.args || [];
    const first = args[0];
    const isExec = EXEC_NAMES.has(short) || name.startsWith('child_process.') || name.startsWith('node:child_process.');
    const isEval = DYN_EVAL_NAMES.has(short);
    const isNet = NETWORK_NAMES.has(short) || name.startsWith('axios.') || /^https?\./.test(name) || name === 'window.fetch';
    if (isExec) {
      // test/tooling 里的 process.execPath / process.argv[0] 视为写死的解释器路径。
      const literalCommand = Boolean(first) && (first.kind === 'string'
        || (isSelfExecutableArg(first) && (flags.testish || flags.tooling)));
      const dynamicScript = isDynamicInterpreterCall(first, args, call.literalStrings || []);
      if (dynamicScript) {
        // 解释器写死，但 -c/-e/EncodedCommand 后的脚本来自变量或表达式。
        structural('exec.dynamic-command', call.line, name + '( 解释器执行动态脚本 )');
      } else if (first && first.kind === 'dynamic' && !literalCommand) {
        // 命令本身来自变量：只有这种情况才是高危的动态命令。
        structural('exec.dynamic-command', call.line, name + '( 动态命令 )');
      } else if (args.slice(1).some((arg) => arg.kind === 'dynamic' && arg.nonLiteral !== false)) {
        // 命令写死、参数动态：降一档单独记，不再升级成动态命令。
        structural('exec.dynamic-args', call.line, name + '( 动态参数 )');
      }
    }
    if (isEval && args.some((arg) => arg.kind === 'dynamic')) {
      structural('exec.dynamic-eval', call.line, name + '( 非字面量 )');
    }
    if ((short === 'require' || short === 'import' || short === 'Import') && args.some((arg) => arg.kind === 'dynamic')) {
      structural('exec.dynamic-require-call', call.line, name + '( 动态模块名 )');
    }
    if (isNet && first && first.kind === 'dynamic') {
      const constEndpoint = resolveConstEndpoint(first, analysis.constants);
      if (constEndpoint) {
        // 同文件单次 const 字面量 URL：即使经由变量传入，仍然是确定的网络目标。
        for (const url of extractUrls(constEndpoint)) addDomain(out.domains, url.host, 'sink', call.line);
      } else if (isLocalEndpointArg(first)) {
        structural('network.dynamic-endpoint-local', call.line, name + '( 同源/本机目标 )');
      } else if (isConfigEndpointArg(first)) {
        structural('network.dynamic-endpoint-config', call.line, name + '( 目标来自配置：' + first.value + ' )');
      } else if (isVariableEndpointArg(first)) {
        structural('network.dynamic-endpoint-var', call.line, name + '( 目标来自变量：' + first.value + ' )');
      } else if (!hasLiteralEndpointProperty(first, call, analysis.properties || [])) {
        structural('network.dynamic-endpoint', call.line, name + '( 动态目标 )');
      }
    }
  }

  // 模板字面量 ${...} 里的代码：外层模板整体被 masked，必须把表达式当 JS 再扫一次。
  if (depth < 8) {
    for (const token of tokens) {
      if (token.type !== 'template' || !token.expressions || !token.expressions.length) continue;
      for (const expression of token.expressions) {
        const line = expression.line || token.line;
        const fragment = '\n'.repeat(Math.max(0, line - 1)) + text.slice(expression.start, expression.end);
        if (!fragment.trim()) continue;
        analyzeJsPass(fragment, file, flags, out, state, depth + 1);
      }
    }
  }

  if (depth === 0) {
    state.minified = Boolean(analysis.minified);
    for (const error of analysis.errors || []) out.notes.push('JS 解析提示：' + String(error).slice(0, 120));
  }
}

function analyzeJsFile(text: string, file: string, flags: ContextFlags, out: ScanOut): void {
  const state: JsPassState = { entropy: null };
  analyzeJsPass(text, file, flags, out, state, 0);
  const signals = out.signals;
  if (state.entropy) {
    const entropy = state.entropy;
    signals.push(metaSignal('secret.entropy', file, entropy.line, redactSecret(entropy.value), flags, {
      family: 'credential', severity: 'medium', confidence: 'low', kind: 'string',
    }));
  }

  const hidden = hiddenCharSignal(text, file, flags, 'code');
  if (hidden) signals.push(hidden);

  if (state.minified) {
    signals.push(metaSignal('obf.minified', file, 0, '构建产物/压缩代码', flags, {
      family: 'obfuscation', severity: 'low', confidence: 'medium', kind: 'code',
    }));
  }
}

function analyzePlainCode(text: string, file: string, flags: ContextFlags, out: ScanOut): void {
  // data: URI 的 base64 载荷先遮掉，避免长编码串被当成 Base64/密钥。
  const masked = maskDataUris(text);
  for (const hit of collectMatches(masked, ['code', 'string', 'comment'], MAX_MATCHES_PER_RULE)) {
    out.signals.push(signalForMatch(hit.rule, file, hit.line, hit.evidence, flags, 'code'));
  }
  const lines = text.split(/\r?\n/);
  lines.forEach((line: string, index: number) => {
    if (/fetch|axios|request|http\.|https?\.|WebSocket|socket/i.test(line)) {
      for (const url of extractUrls(line)) addDomain(out.domains, url.host, 'sink', index + 1);
    } else {
      for (const url of extractUrls(line)) addDomain(out.domains, url.host, 'mention', index + 1);
    }
    for (const host of extractBareHosts(line)) addDomain(out.domains, host.host, 'mention', index + 1);
  });
  const hidden = hiddenCharSignal(text, file, flags, 'code');
  if (hidden) out.signals.push(hidden);
  // 高熵每文件最多一条，URL/路径/哈希等上下文在 checkLine 里排掉。
  const entropyCandidate = collectEntropyCandidate(masked);
  if (entropyCandidate) {
    out.signals.push(metaSignal('secret.entropy', file, entropyCandidate.line, redactSecret(entropyCandidate.value), flags, {
      family: 'credential', severity: 'medium', confidence: 'low', kind: 'code',
    }));
  }
}

export function sanitizeSignals(signals: Signal[], showInjectionText: boolean): Signal[] {
  for (const signal of signals) {
    const rule = RULE_MAP.get(signal.ruleId);
    const family = rule ? rule.family : signal.family;
    const first = signal.evidence && signal.evidence[0];
    if (!first) continue;
    if (String(signal.ruleId).startsWith('secret.') && !String(first.text).startsWith('[已隐藏')) {
      first.text = '[已隐藏，长度 ' + String(first.text).length + '，不把密钥写进报告]';
    }
    if (family === 'injection' && signal.ruleId !== 'text.hidden-chars' && !showInjectionText) {
      first.text = '[疑似注入原文已隐藏，请打开文件对应行核对]';
    }
  }
  return signals;
}

/** 扫描单个文件；只读，不执行被审代码。 */
export function scanFile(root: string, entry: ScanEntry, options: ScanFileOptions = {}): ScanOut {
  const abs = path.join(root, entry.rel.split('/').join(path.sep));
  const info = classifyPath(entry.rel);
  // declaration/vendor/dist 等弱上下文会传给 match 降置信度。
  const flags = contextFlags(entry.rel);
  const out: ScanOut = {
    file: entry.rel,
    kind: info.kind,
    size: entry.size,
    sha256: null,
    signals: [],
    domains: [],
    binaries: [],
    archives: [],
    manifest: null,
    patch: null,
    lock: null,
    notes: [],
    errors: [],
    gaps: [],
    truncated: false,
    analysisTruncated: false,
  };

  if (info.kind === 'skip') return out;
  if (info.kind === 'media') {
    // 媒体不分析，但仍把完整字节计入内容指纹；读不到时留下 gap 而不是静默。
    const hashed = hashFile(abs);
    if (hashed.error) {
      out.errors.push('读取失败：' + hashed.error);
      out.gaps.push({ kind: 'read-error', file: entry.rel, reason: hashed.error });
    } else {
      out.sha256 = hashed.hash;
    }
    return out;
  }

  let buffer: Buffer | null = null;
  if (info.kind === 'archive' || info.kind === 'native' || info.kind === 'compiled') {
    const read = readBuffer(abs, LIMITS.maxFileBytes);
    if (!read.buffer) {
      const reason = read.tooBig ? '文件超过单文件读取上限' : (read.error || '读取失败');
      out.truncated = Boolean(read.tooBig);
      out.errors.push(reason);
      out.gaps.push({ kind: read.tooBig ? 'file-too-large' : 'read-error', file: entry.rel, reason });
      return out;
    }
    buffer = read.buffer;
    out.sha256 = sha256(buffer);
  } else {
    const read = readText(abs, LIMITS.maxReadBytes);
    if (read.error) {
      out.errors.push('读取失败：' + read.error);
      out.gaps.push({ kind: 'read-error', file: entry.rel, reason: read.error });
      return out;
    }
    // 完整文件摘要与“分析窗口”分离：1 MiB 只限制分析文本，不限制指纹覆盖。
    // 未超分析窗口时复用同一份 buffer 直接哈希，避免小文件读两遍、每个文件分配 1 MiB。
    if (!read.truncated) {
      out.sha256 = sha256(read.buffer);
    } else {
      const hashed = hashFile(abs);
      if (hashed.error) {
        out.errors.push('读取失败：' + hashed.error);
        out.gaps.push({ kind: 'read-error', file: entry.rel, reason: hashed.error });
        return out;
      }
      out.sha256 = hashed.hash;
    }
    if (read.truncated) {
      out.truncated = true;
      out.analysisTruncated = true;
      const message = '文本文件超过分析上限（' + LIMITS.maxReadBytes + ' 字节），只分析了前段';
      out.errors.push(message);
      out.gaps.push({ kind: 'read-limit', file: entry.rel, reason: message });
    }
    const slice = read.buffer;
    if (!slice.length) return out;
    if (textLooksBinary(slice) || info.kind === 'native' || info.kind === 'compiled') {
      buffer = slice;
    } else {
      const text = slice.toString('utf8').replace(/^\uFEFF/, '');
      if (!text) return out;
      out.kind = info.kind;
      try {
        analyzeText(text, abs, entry.rel, info, flags, out, options);
      } catch (error) {
        const message = errorMessage(error);
        out.errors.push(message.slice(0, 200));
        out.signals.push(metaSignal('scan.error', entry.rel, 0, '文件分析失败：' + message.slice(0, 160), flags, {
          family: 'coverage', severity: 'medium', confidence: 'high', kind: 'code',
        }));
      }
      out.signals = sanitizeSignals(capSignals(dedupeStructuralSignals(out.signals)), options.showInjectionText === true);
      finalizeDomains(out);
      return out;
    }
  }

  // 二进制/压缩包
  if (info.kind === 'archive') {
    const archive = inspectArchive(buffer, entry.rel);
    out.archives.push({
      file: entry.rel, format: archive.format, files: archive.totals.files,
      bytes: archive.totals.bytes, encrypted: archive.risk.encrypted,
      nestedExecutable: archive.risk.nestedExecutable.slice(0, 10),
      scripts: archive.risk.scripts.slice(0, 10), pathTraversal: archive.risk.pathTraversal.slice(0, 10),
      huge: archive.risk.huge,
    });
    if (archive.truncated) {
      out.truncated = true;
      out.analysisTruncated = true;
      const archiveReason = archive.truncatedReason || 'archive-truncated';
      const message = '压缩包只解析了部分内容：' + archiveReason;
      out.errors.push(message);
      out.gaps.push({ kind: 'archive-truncated', file: entry.rel, reason: archiveReason });
    }
    if (archive.risk.pathTraversal.length) {
      out.signals.push(metaSignal('archive.path-traversal', entry.rel, 0, archive.risk.pathTraversal.slice(0, 5).join(', '), flags, {
        family: 'obfuscation', severity: 'high', confidence: 'high', kind: 'binary',
      }));
    }
    if (archive.risk.nestedExecutable.length) {
      out.signals.push(metaSignal('archive.nested-executable', entry.rel, 0, archive.risk.nestedExecutable.slice(0, 5).join(', '), flags, {
        family: 'obfuscation', severity: 'high', confidence: 'medium', kind: 'binary',
      }));
    }
    if (archive.risk.scripts.length) {
      out.signals.push(metaSignal('archive.scripts', entry.rel, 0, archive.risk.scripts.slice(0, 5).join(', '), flags, {
        family: 'obfuscation', severity: 'info', confidence: 'medium', kind: 'binary',
      }));
    }
    if (archive.risk.encrypted) {
      out.signals.push(metaSignal('archive.encrypted', entry.rel, 0, '压缩包含加密条目', flags, {
        family: 'obfuscation', severity: 'medium', confidence: 'high', kind: 'binary',
      }));
    }
    if (archive.risk.huge) {
      out.signals.push(metaSignal('archive.huge', entry.rel, 0, '解压后体积/压缩比异常', flags, {
        family: 'obfuscation', severity: 'medium', confidence: 'high', kind: 'binary',
      }));
    }
    out.signals.push(metaSignal('archive.contents', entry.rel, 0, archive.format + '，' + archive.totals.files + ' 个条目，未解压', flags, {
      family: 'coverage', severity: 'info', confidence: 'high', kind: 'binary',
    }));
    out.signals = capSignals(out.signals);
    return out;
  }

  const format = sniffFormat(buffer);
  const binary = analyzeBinary(buffer);
  out.binaries.push({
    file: entry.rel, format: binary.format, size: binary.size, sha256: binary.sha256,
    packed: binary.packer, signed: binary.signed, entropy: Number(binary.entropy.toFixed(2)),
  });
  if (binary.sectionEntropy && binary.sectionEntropy.truncated) {
    const summary = binary.sectionEntropy;
    const reason = '节熵分析跳过 ' + summary.skippedSections + ' 个节（重叠 ' + summary.overlapSections + ' / 预算 ' + summary.budgetSkippedSections + '）';
    out.analysisTruncated = true;
    out.truncated = true;
    out.errors.push(reason);
    out.gaps.push({ kind: 'binary-section-limit', file: entry.rel, reason });
  }
  const native = info.kind === 'native' || binary.format === 'pe' || binary.format === 'elf' || binary.format === 'macho';
  const packed = Boolean(binary.packer);
  const unsigned = binary.signed === false;
  // 普通原生二进制只是「读不了」，加壳/未签名才升到 medium；打包本身不再算 high。
  out.signals.push(metaSignal(native ? 'binary.native' : 'binary.compiled', entry.rel, 0, (binary.format || 'unknown') + '，' + Math.round(binary.size / 1024) + ' KB', flags, {
    family: 'obfuscation',
    severity: native ? (packed || unsigned ? 'medium' : 'low') : 'medium',
    confidence: native ? 'high' : 'medium',
    kind: 'binary',
  }));
  if (packed) {
    out.signals.push(metaSignal('binary.packed', entry.rel, 0, '加壳/打包：' + binary.packer, flags, {
      family: 'obfuscation', severity: 'medium', confidence: 'high', kind: 'binary',
    }));
  }
  for (const url of binary.strings.urls || []) {
    const host = extractUrls(url)[0];
    if (host) addDomain(out.domains, host.host, 'binary', 0);
  }
  for (const line of binary.strings.commands || []) {
    out.notes.push('二进制字符串命令：' + trimEvidence(line, 120));
  }
  out.signals = capSignals(out.signals);
  finalizeDomains(out);
  return out;
}

const DECLARATION_ACCEPT = (rule: { id?: unknown; severity?: string }): boolean => String(rule.id).startsWith('secret.') || rule.severity === 'critical';

/**
 * 类型声明（.d.ts/.d.mts/.d.cts）：只跑 secret.* 与 critical 规则。
 * 声明文件里的 import(x)/类型体操不是运行时代码，跳过结构/能力分析以免误报。
 */
function analyzeDeclaration(text: string, file: string, flags: ContextFlags, out: ScanOut): void {
  const { tokens, masked } = tokenize(text) as Lexed;
  for (const hit of collectMatches(masked, ['code'], MAX_MATCHES_PER_RULE, DECLARATION_ACCEPT)) {
    out.signals.push(signalForMatch(hit.rule, file, hit.line, hit.evidence, flags, 'code'));
  }
  for (const token of tokens) {
    if (token.type !== 'string' && token.type !== 'template') continue;
    if (DATA_URI_PREFIX_RE.test(token.value)) continue;
    for (const hit of collectMatches(token.value, ['string'], MAX_MATCHES_PER_RULE, DECLARATION_ACCEPT)) {
      out.signals.push(signalForMatch(hit.rule, file, token.line, hit.evidence, flags, 'string'));
    }
  }
}

function analyzeText(text: string, abs: string, rel: string, info: ClassifyInfo, flags: ContextFlags, out: ScanOut, options: ScanFileOptions): void {
  if (info.kind === 'env') {
    const example = /^\.env\.(?:example|sample|template)$/i.test(info.base);
    out.signals.push(metaSignal(example ? 'config.env-example' : 'credential.env-committed', rel, 0, example ? '示例环境变量文件' : '提交了环境变量文件（内容不展示）', flags, {
      family: example ? 'supply' : 'credential',
      severity: example ? 'info' : 'high',
      confidence: 'high',
      kind: 'config',
    }));
    return;
  }

  if (info.kind === 'manifest') {
    const result = analyzeManifest(text, rel, flags);
    out.manifest = result.manifest;
    out.signals.push(...result.signals);
    out.notes.push(...result.notes);
    return;
  }

  if (info.kind === 'patch') {
    const facts = scanPatch(text);
    out.patch = facts;
    const signals = patchSignals(facts, rel, flags, (ruleId, file, line, evidence, ctxFlags) => {
      const meta = PATCH_META[ruleId];
      return metaSignal(ruleId, file, line, evidence, ctxFlags, meta);
    });
    out.signals.push(...signals);
    if (facts.inserts.length) out.notes.push('patch 会插入：' + facts.inserts.map((item) => item.id).join('、'));
    return;
  }

  if (info.kind === 'lock') {
    const lock = analyzeLock(text, info.base);
    out.lock = { name: info.base, ...lock };
    if ('error' in lock) {
      out.notes.push('锁文件解析失败：' + lock.error);
      return;
    }
    if (lock.nonRegistry && lock.nonRegistry.length) {
      out.signals.push(metaSignal('supply.lock-nonregistry', rel, 0, lock.nonRegistry.slice(0, 5).map((item) => item.name + ' -> ' + item.resolved).join('; '), flags, {
        family: 'supply', severity: 'high', confidence: 'high', kind: 'config',
      }));
    }
    if (lock.installScripts && lock.installScripts.length) {
      out.signals.push(metaSignal('supply.lock-install-scripts', rel, 0, lock.installScripts.slice(0, 8).join(', '), flags, {
        family: 'supply', severity: 'medium', confidence: 'high', kind: 'config',
      }));
    }
    if (lock.missingIntegrity) {
      out.signals.push(metaSignal('supply.lock-missing-integrity', rel, 0, lock.missingIntegrity + ' 个依赖缺少 integrity', flags, {
        family: 'supply', severity: 'low', confidence: 'medium', kind: 'config',
      }));
    }
    return;
  }

  if (info.kind === 'doc' || info.kind === 'config' || info.kind === 'text') {
    const result = analyzeDoc(text, rel, flags, { kinds: info.kind === 'config' ? ['config'] : ['doc'] });
    out.signals.push(...result.signals);
    for (const item of result.domains) addDomain(out.domains, item.host, item.context, item.line);
    return;
  }

  if (info.kind === 'code') {
    if (flags.declaration) analyzeDeclaration(text, rel, flags, out);
    else if (isJsLike(info.ext)) analyzeJsFile(text, rel, flags, out);
    else analyzePlainCode(text, rel, flags, out);
    return;
  }
}
