/**
 * 高熵字符串检测：规则表没覆盖的疑似密钥（只给低置信度信号）。
 *
 * 候选约束（用来压误报）：
 * - 只由字母/数字/下划线/连字符组成，长度 20-128；
 * - 必须同时包含大写、小写、数字（纯小写哈希、普通单词、模型 ID 通常直接被排除）；
 * - 紧邻 : / . @ - 或路径分隔符的片段视为 URL/路径/哈希的一部分，整体跳过；
 * - options.checkLine 可再做按行/按上下文否决（例如 sha256/uuid/URL 内部）。
 */

export function shannon(value: unknown): number {
  const text = String(value || '');
  if (!text.length) return 0;
  const counts = new Map<string, number>();
  for (const char of text) counts.set(char, (counts.get(char) || 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / text.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const TOKEN_RE = /[A-Za-z0-9_-]{20,128}/g;
const TOKEN_CHAR_RE = /[A-Za-z0-9_-]/;
const ADJACENT_EXCLUDE_RE = /[:/.@\\-]/;
const DATA_URI_SPAN_RE = /data:[a-z0-9.+-]+\/[a-z0-9.+-]+(?:;[a-z0-9.+-]+)*,[^\s"'`<>()]+/gi;

/** 一次扫描算好 data: URI 区间，候选按位置递增走指针，避免每个候选切整个前缀。 */
function dataUriRanges(source: string): Array<[number, number]> {
  const ranges: Array<[number, number]> = [];
  const re = new RegExp(DATA_URI_SPAN_RE.source, 'gi');
  let match: RegExpExecArray | null;
  while ((match = re.exec(source)) !== null) {
    ranges.push([match.index, match.index + match[0].length]);
    if (ranges.length >= 4096) break;
  }
  return ranges;
}

function inRanges(ranges: Array<[number, number]>, cursor: { value: number }, index: number): boolean {
  while (cursor.value < ranges.length && ranges[cursor.value][1] <= index) cursor.value += 1;
  const range = ranges[cursor.value];
  return Boolean(range && index >= range[0] && index < range[1]);
}

/**
 * 找出疑似高熵密钥片段。
 * @param {string} text
 * @param {{max?: number, minEntropy?: number, checkLine?: (value: string, index: number, source: string) => boolean}} [options]
 * @returns {{value: string, index: number, entropy: number}[]}
 */
export function findEntropySecrets(text: unknown, options: { max?: unknown; minEntropy?: unknown; checkLine?: unknown } = {}): Array<{ value: string; index: number; entropy: number }> {
  const max = Number(options.max) > 0 ? Number(options.max) : 20;
  const minEntropy = Number(options.minEntropy) > 0 ? Number(options.minEntropy) : 4.2;
  const checkLine = typeof options.checkLine === 'function'
    ? options.checkLine as (value: string, index: number, source: string) => boolean
    : null;
  const source = String(text || '');
  const found: Array<{ value: string; index: number; entropy: number }> = [];
  const re = new RegExp(TOKEN_RE.source, 'g');
  const ranges = dataUriRanges(source);
  const cursor = { value: 0 };
  let match: RegExpExecArray | null;
  while ((match = re.exec(source)) !== null && found.length < max) {
    const value = match[0];
    if (!/[A-Z]/.test(value) || !/[a-z]/.test(value) || !/[0-9]/.test(value)) continue;
    const before = match.index > 0 ? source.charAt(match.index - 1) : '';
    const after = source.charAt(match.index + value.length);
    // 相邻字符说明这是 URL/路径/哈希/带前缀标识符的一段，不单独当密钥。
    if (ADJACENT_EXCLUDE_RE.test(before) || ADJACENT_EXCLUDE_RE.test(after)) continue;
    // 前面还有同类字符：候选是更长整段的一部分，跳过。
    if (TOKEN_CHAR_RE.test(before)) continue;
    // 后面还有同类字符：超过 128 位被截断，整段无法判断，跳过。
    if (TOKEN_CHAR_RE.test(after)) continue;
    // 常见编码文本/文件名/哈希前缀，排除明显不是密钥的
    if (/^(?:sha256|sha512|md5|base64|data)/i.test(value)) continue;
    if (inRanges(ranges, cursor, match.index)) continue;
    // 先算便宜的 Shannon，再调用可能做按行/上下文扫描的 checkLine。
    const entropy = shannon(value);
    if (entropy < minEntropy) continue;
    if (checkLine && checkLine(value, match.index, source) === false) continue;
    found.push({ value, index: match.index, entropy });
  }
  return found;
}

export function redactSecret(value: unknown): string {
  const text = String(value || '');
  return '[已隐藏，长度 ' + text.length + '，前缀 ' + text.slice(0, 4) + '…]';
}
