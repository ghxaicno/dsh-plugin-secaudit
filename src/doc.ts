/**
 * 文档/配置分析：提示注入、隐藏字符、HTML 注释、Base64 载荷、域名。
 * 高熵密钥只在代码上下文（scan.js）扫描，文档这里不做，避免把说明文字里的 URL/示例当成密钥。
 */
import { collectMatches, signalForMatch, metaSignal } from './match.js';
import { extractUrls, extractBareHosts } from './domains.js';
import { lineFromIndex, lineIndex } from './util.js';
import type { Confidence, ContextFlags, Severity, Signal } from './schema.js';

const HIDDEN_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\uE000-\uF8FF]/g;
const PUA_RE = /[\uE000-\uF8FF]/;
const ZERO_WIDTH_RE = /[\u200B-\u200F\u2060-\u2064\uFEFF]/;
const BIDI_RE = /[\u202A-\u202E\u2066-\u2069]/;
const HTML_COMMENT_RE = /<!--([\s\S]{0,4000}?)-->/g;
const BASE64_RE = /[A-Za-z0-9+/]{200,}={0,2}/g;
const DATA_URI_RE = /data:[a-z0-9.+-]+\/[a-z0-9.+-]+(?:;[a-z0-9.+-]+)*,[^\s"'`<>()]+/gi;

interface HiddenInfo {
  count: number;
  label: string;
  severity: Severity;
  confidence: Confidence;
  index: number;
}

interface DocDomain {
  host: string;
  context: string;
  line: number;
  count: number;
}

/** 隐藏字符分级：双向控制 high、零宽 medium、私用区(PUA) low。 */
function classifyHidden(text: unknown): HiddenInfo | null {
  const source = String(text || '');
  const matches = source.match(HIDDEN_RE);
  if (!matches || !matches.length) return null;
  const bidi = BIDI_RE.test(source);
  const zero = ZERO_WIDTH_RE.test(source);
  const pua = PUA_RE.test(source);
  const categories: string[] = [];
  if (bidi) categories.push('双向控制');
  if (zero) categories.push('零宽');
  if (pua) categories.push('私用区');
  return {
    count: matches.length,
    label: categories.join('+'),
    severity: bidi ? 'high' : zero ? 'medium' : 'low',
    confidence: bidi ? 'high' : zero ? 'medium' : 'low',
    index: source.search(HIDDEN_RE),
  };
}

/** 隐藏字符信号；代码和文档共用，kind 由调用方指定。 */
export function hiddenCharSignal(text: string, file: string, flags: ContextFlags, kind = 'doc', lines: number[] | null = null): Signal | null {
  const info = classifyHidden(text);
  if (!info) return null;
  return metaSignal('text.hidden-chars', file, lineFromIndex(lines || lineIndex(text), Math.max(0, info.index)), info.count + ' 个' + info.label + '字符', flags, {
    family: 'injection',
    severity: info.severity,
    confidence: info.confidence,
    kind,
  });
}

/** 把 data: URI 载荷换成等长空格：规则看不到 base64 内容，行号/偏移不变。 */
export function maskDataUris(text: unknown): string {
  const source = String(text || '');
  if (source.indexOf('data:') < 0) return source;
  return source.replace(DATA_URI_RE, (value) => value.replace(/[^\r\n]/g, ' '));
}

function htmlCommentSignals(text: string, file: string, flags: ContextFlags, lines: number[]): Signal[] {
  const re = new RegExp(HTML_COMMENT_RE.source, 'g');
  let match: RegExpExecArray | null;
  while ((match = re.exec(text)) !== null) {
    const inner = match[1];
    const hits = collectMatches(inner, ['doc', 'comment'], 3);
    if (!hits.length) continue;
    return [metaSignal('prompt.html-comment', file, lineFromIndex(lines, match.index), 'HTML 注释里藏着对 AI 的指令（' + hits[0].rule.title + '）', flags, {
      family: 'injection',
      severity: 'high',
      confidence: 'high',
      kind: 'doc',
    })];
  }
  return [];
}

function base64Signals(text: string, file: string, flags: ContextFlags, lines: number[]): Signal[] {
  const re = new RegExp(BASE64_RE.source, 'g');
  let match: RegExpExecArray | null;
  let checked = 0;
  while ((match = re.exec(text)) !== null && checked < 3) {
    checked += 1;
    let decoded = '';
    try { decoded = Buffer.from(match[0], 'base64').toString('utf8').slice(0, 8192); } catch { continue; }
    if (!decoded || decoded.replace(/[^\x20-\x7e\u4e00-\u9fff]/g, '').length < 20) continue;
    const hits = collectMatches(decoded, ['doc', 'comment'], 1);
    if (!hits.length) continue;
    return [metaSignal('prompt.base64', file, lineFromIndex(lines, match.index), 'Base64 里编码了对 AI 的指令（' + hits[0].rule.title + '）', flags, {
      family: 'injection',
      severity: 'high',
      confidence: 'high',
      kind: 'doc',
    })];
  }
  return [];
}

/**
 * @param {string} text
 * @param {string} file
 * @param {object} flags
 * @param {{kinds?: string[]}} options
 */
export function analyzeDoc(text: string, file: string, flags: ContextFlags, options: { kinds?: string[] } = {}): { signals: Signal[]; domains: DocDomain[] } {
  const kinds = Array.isArray(options.kinds) && options.kinds.length ? options.kinds : ['doc'];
  const signals: Signal[] = [];
  const domains: DocDomain[] = [];
  const lines = lineIndex(text);

  // 先把 HTML 注释和 data: URI 载荷遮掉，避免普通规则把隐藏内容也报一遍。
  const masked = maskDataUris(text.replace(HTML_COMMENT_RE, (value) => value.replace(/[^\n]/g, ' ')));
  for (const hit of collectMatches(masked, kinds)) {
    signals.push(signalForMatch(hit.rule, file, hit.line, hit.evidence, flags, 'doc'));
  }

  const hidden = hiddenCharSignal(text, file, flags, 'doc', lines);
  if (hidden) signals.push(hidden);
  signals.push(...htmlCommentSignals(text, file, flags, lines));
  signals.push(...base64Signals(text, file, flags, lines));

  const context = kinds.includes('config') ? 'config' : 'mention';
  for (const item of extractUrls(text)) {
    domains.push({ host: item.host, context, line: lineFromIndex(lines, item.index), count: 1 });
  }
  for (const item of extractBareHosts(text)) {
    if (!item.host.includes('.')) continue;
    domains.push({ host: item.host, context: 'mention', line: lineFromIndex(lines, item.index), count: 1 });
  }

  return { signals, domains };
}
