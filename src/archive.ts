/**
 * secaudit 2.0 压缩包清单：只解析，不真正解压 ZIP。
 *
 * ZIP 自己解析 End of Central Directory + 中央目录（ZIP64 尽力而为）；
 * tar/gzip 复用 extract.js 的 listTar。所有解析失败都写 notes，不抛异常。
 */
import { LIMITS } from './const.js';
import { listTar } from './extract.js';
import type { TarListing } from './extract.js';

const CD_SIG = 0x02014b50;
const ZIP64_LOCATOR_SIG = 0x07064b50;
const ZIP64_EOCD_SIG = 0x06064b50;
const EOCD_BYTES = Buffer.from([0x50, 0x4b, 0x05, 0x06]);

const NESTED_EXECUTABLE_EXT = new Set(['.exe', '.dll', '.node', '.so', '.dylib']);
const SCRIPT_EXT = new Set(['.bat', '.cmd', '.ps1', '.sh', '.js']);
const MAX_RISK_ITEMS = 200;
const DEFAULT_MAX_ENTRIES = 30000;
/** 清单检查不保留解压后的 tar；默认只允许 32 MiB，避免很小的 gzip 把内存放大到数百 MB。 */
const DEFAULT_MAX_OUTPUT_BYTES = 32 * 1024 * 1024;
const DEFAULT_HUGE_BYTES = LIMITS.maxDownloadBytes;
const BOMB_RATIO = 100;
const BOMB_MIN_BYTES = 10 * 1024 * 1024;

type ArchiveKind = 'zip' | 'gzip' | 'tar' | 'unknown';
type ArchiveTruncatedReason =
  | 'zip-no-central-dir'
  | 'zip-cd-out-of-range'
  | 'zip-cd-truncated'
  | 'zip-entry-truncated'
  | 'zip-entry-limit'
  | 'zip-entry-count'
  | 'tar-failed'
  | 'gzip-limit'
  | 'gzip-failed'
  | 'entry-limit'
  | 'header-truncated'
  | 'entry-truncated';

interface ArchiveEntry {
  name: string;
  size: number;
  compressedSize: number;
  encrypted: boolean;
  isDir: boolean;
}

interface Zip64End {
  entries: number | null;
  cdSize: number | null;
  cdOffset: number | null;
}

interface ZipSizes {
  size: number;
  compressedSize: number;
}

interface ParsedArchive {
  entries: ArchiveEntry[];
  compressedBytes: number;
  truncated: boolean;
  truncatedReason: ArchiveTruncatedReason | null;
}

interface ZipParseContext {
  maxEntries: number;
  notes: string[];
}

interface TarParseContext {
  maxEntries: number;
  notes: string[];
  maxOutputBytes: number;
}

interface InspectOptions {
  maxEntries?: unknown;
  hugeBytes?: unknown;
  maxOutputBytes?: unknown;
}

interface NameVerdict {
  traversal: boolean;
  nested: boolean;
  script: boolean;
}

interface ArchiveRisk {
  encrypted: boolean;
  pathTraversal: string[];
  nestedExecutable: string[];
  scripts: string[];
  huge: boolean;
  truncated: boolean;
}

interface InspectResult {
  format: ArchiveKind;
  entries: ArchiveEntry[];
  totals: { files: number; bytes: number; ratio: number };
  risk: ArchiveRisk;
  notes: string[];
  truncated: boolean;
  truncatedReason: ArchiveTruncatedReason | null;
  limits: { maxEntries: number; maxOutputBytes: number };
}

function toBuffer(value: unknown): Buffer {
  if (Buffer.isBuffer(value)) return value;
  if (value instanceof Uint8Array) return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  if (value instanceof ArrayBuffer) return Buffer.from(value);
  return Buffer.alloc(0);
}

function positive(value: unknown, fallback: number): number {
  const number = Number(value);
  return Number.isFinite(number) && number > 0 ? Math.floor(number) : fallback;
}

function readU16(buffer: Buffer, offset: number): number | null {
  if (offset < 0 || offset + 2 > buffer.length) return null;
  return buffer.readUInt16LE(offset);
}

function readU32(buffer: Buffer, offset: number): number | null {
  if (offset < 0 || offset + 4 > buffer.length) return null;
  return buffer.readUInt32LE(offset);
}

function readU64(buffer: Buffer, offset: number): number | null {
  if (offset < 0 || offset + 8 > buffer.length) return null;
  try {
    const value = buffer.readBigUInt64LE(offset);
    return value > BigInt(Number.MAX_SAFE_INTEGER) ? null : Number(value);
  } catch {
    return null;
  }
}

function isZipMagic(buffer: Buffer): boolean {
  if (buffer.length < 4) return false;
  if (buffer[0] !== 0x50 || buffer[1] !== 0x4b) return false;
  if (buffer[2] === 0x03 && buffer[3] === 0x04) return true;
  if (buffer[2] === 0x05 && buffer[3] === 0x06) return true;
  if (buffer[2] === 0x07 && buffer[3] === 0x08) return true;
  return false;
}

function isGzipMagic(buffer: Buffer): boolean {
  return buffer.length >= 2 && buffer[0] === 0x1f && buffer[1] === 0x8b;
}

function hasUstar(buffer: Buffer): boolean {
  if (buffer.length < 265) return false;
  return buffer.toString('latin1', 257, 262) === 'ustar';
}

function checksumOk(buffer: Buffer): boolean {
  if (buffer.length < 512) return false;
  let sum = 0;
  for (let i = 0; i < 512; i += 1) sum += i >= 148 && i < 156 ? 32 : buffer[i];
  let recorded = 0;
  let digits = 0;
  for (let i = 148; i < 156; i += 1) {
    const byte = buffer[i];
    if (byte === 0 || byte === 32) continue;
    if (byte < 0x30 || byte > 0x37) return false;
    recorded = recorded * 8 + (byte - 0x30);
    digits += 1;
  }
  return digits > 0 && recorded === sum;
}

function looksLikeTar(buffer: Buffer): boolean {
  if (buffer.length < 512) return false;
  return hasUstar(buffer) || checksumOk(buffer);
}

function detectFormat(buffer: Buffer): ArchiveKind {
  if (isZipMagic(buffer)) return 'zip';
  if (isGzipMagic(buffer)) return 'gzip';
  if (looksLikeTar(buffer)) return 'tar';
  return 'unknown';
}

function findEocd(buffer: Buffer): number {
  let index = buffer.lastIndexOf(EOCD_BYTES);
  while (index >= 0) {
    const commentLength = readU16(buffer, index + 20);
    if (commentLength !== null && index + 22 + commentLength === buffer.length) return index;
    index = index > 0 ? buffer.lastIndexOf(EOCD_BYTES, index - 1) : -1;
  }
  return -1;
}

function readZip64End(buffer: Buffer, eocdOffset: number, notes: string[]): Zip64End | null {
  const locator = eocdOffset - 20;
  if (locator < 0) return null;
  if (readU32(buffer, locator) !== ZIP64_LOCATOR_SIG) return null;
  const recordOffset = readU64(buffer, locator + 8);
  if (recordOffset === null || recordOffset + 56 > buffer.length) return null;
  if (readU32(buffer, recordOffset) !== ZIP64_EOCD_SIG) return null;
  notes.push('ZIP64 结构，按 64 位中央目录解析');
  return {
    entries: readU64(buffer, recordOffset + 32),
    cdSize: readU64(buffer, recordOffset + 40),
    cdOffset: readU64(buffer, recordOffset + 48),
  };
}

function readZip64Sizes(extra: Buffer, size: number, compressedSize: number): ZipSizes {
  const result: ZipSizes = { size, compressedSize };
  const needSize = size === 0xffffffff;
  const needCompressed = compressedSize === 0xffffffff;
  let offset = 0;
  while (offset + 4 <= extra.length) {
    const id = extra.readUInt16LE(offset);
    const length = extra.readUInt16LE(offset + 2);
    const start = offset + 4;
    if (start + length > extra.length) break;
    if (id === 0x0001) {
      let cursor = start;
      if (needSize && cursor + 8 <= start + length) {
        try { result.size = Number(extra.readBigUInt64LE(cursor)); } catch { /* ignore */ }
        cursor += 8;
      }
      if (needCompressed && cursor + 8 <= start + length) {
        try { result.compressedSize = Number(extra.readBigUInt64LE(cursor)); } catch { /* ignore */ }
        cursor += 8;
      }
      break;
    }
    offset = start + length;
  }
  return result;
}

function parseZip(buffer: Buffer, ctx: ZipParseContext): ParsedArchive {
  const notes = ctx.notes;
  const maxEntries = ctx.maxEntries;
  const eocd = findEocd(buffer);
  if (eocd < 0) {
    notes.push('没有找到 ZIP 中央目录（可能被截断）');
    return { entries: [], compressedBytes: 0, truncated: true, truncatedReason: 'zip-no-central-dir' };
  }
  let total = readU16(buffer, eocd + 10);
  let cdSize = readU32(buffer, eocd + 12);
  let cdOffset = readU32(buffer, eocd + 16);
  if (total === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    const zip64 = readZip64End(buffer, eocd, notes);
    if (zip64) {
      if (zip64.entries !== null) total = zip64.entries;
      if (zip64.cdSize !== null) cdSize = zip64.cdSize;
      if (zip64.cdOffset !== null) cdOffset = zip64.cdOffset;
    } else {
      notes.push('ZIP64 定位信息缺失，按截断值尽力解析');
    }
  }
  if (cdOffset === null || cdOffset === undefined || cdOffset >= buffer.length) {
    notes.push('中央目录偏移越界');
    return { entries: [], compressedBytes: 0, truncated: true, truncatedReason: 'zip-cd-out-of-range' };
  }
  let truncated = false;
  let truncatedReason: ArchiveTruncatedReason | null = null;
  if (cdSize !== null && cdOffset + cdSize > buffer.length) {
    notes.push('中央目录长度超出文件，按可得数据解析');
    truncated = true;
    truncatedReason = 'zip-cd-truncated';
  }

  const entries: ArchiveEntry[] = [];
  let compressedBytes = 0;
  let offset = cdOffset;
  while (offset + 46 <= buffer.length) {
    if (readU32(buffer, offset) !== CD_SIG) break;
    const flags = readU16(buffer, offset + 8) || 0;
    // 中央目录：+20 是压缩后大小，+24 是解压后大小（与本地文件头不同）。
    let compressedSize = readU32(buffer, offset + 20) || 0;
    let size = readU32(buffer, offset + 24) || 0;
    const nameLength = readU16(buffer, offset + 28) || 0;
    const extraLength = readU16(buffer, offset + 30) || 0;
    const commentLength = readU16(buffer, offset + 32) || 0;
    const next = offset + 46 + nameLength + extraLength + commentLength;
    if (next > buffer.length) {
      notes.push('中央目录条目越界，停止解析');
      truncated = true;
      truncatedReason = 'zip-entry-truncated';
      break;
    }
    if (size === 0xffffffff || compressedSize === 0xffffffff) {
      if (extraLength > 0) {
        const extra = buffer.subarray(offset + 46 + nameLength, offset + 46 + nameLength + extraLength);
        const fixed = readZip64Sizes(extra, size, compressedSize);
        size = fixed.size;
        compressedSize = fixed.compressedSize;
      }
    }
    const name = buffer.subarray(offset + 46, offset + 46 + nameLength).toString('utf8');
    const isDir = /[\\/]$/.test(name);
    entries.push({
      name,
      size: Number.isFinite(size) ? size : 0,
      compressedSize: Number.isFinite(compressedSize) ? compressedSize : 0,
      encrypted: (flags & 1) === 1,
      isDir,
    });
    compressedBytes += Number.isFinite(compressedSize) && compressedSize > 0 ? compressedSize : 0;
    offset = next;
    if (entries.length >= maxEntries) {
      if (offset + 4 <= buffer.length && readU32(buffer, offset) === CD_SIG) {
        notes.push('ZIP 条目数超过上限，已截断');
        truncated = true;
        truncatedReason = 'zip-entry-limit';
      }
      break;
    }
  }
  if (!entries.length && total) notes.push('EOCD 声明 ' + total + ' 个条目，但中央目录解析为空');
  if (truncated && !entries.length) notes.push('ZIP 条目全部解析失败');
  if (!truncated && total != null && entries.length < total) {
    notes.push('ZIP 条目数少于 EOCD 声明，可能被截断');
    truncated = true;
    truncatedReason = 'zip-entry-count';
  }
  return { entries, compressedBytes, truncated, truncatedReason };
}

function parseTarContainer(buffer: Buffer, format: 'gzip' | 'tar', ctx: TarParseContext): ParsedArchive {
  const notes = ctx.notes;
  let listed: TarListing;
  try {
    // listTar 内部负责 gzip 上限与条目数早停，不再先全量解压/遍历后再 slice。
    listed = listTar(buffer, { maxEntries: ctx.maxEntries, maxOutputBytes: ctx.maxOutputBytes });
  } catch {
    notes.push('tar 解析失败');
    return { entries: [], compressedBytes: buffer.length, truncated: true, truncatedReason: 'tar-failed' };
  }
  const entries: ArchiveEntry[] = listed.entries.map((entry) => ({
    name: entry.name,
    size: entry.size,
    compressedSize: -1,
    encrypted: false,
    isDir: entry.type === 'dir' || /[\\/]$/.test(entry.name),
  }));
  let compressedBytes = buffer.length;
  if (format === 'tar') {
    compressedBytes = entries.reduce((sum, entry) => sum + (entry.isDir ? 0 : entry.size), 0);
  }
  if (listed.truncatedReason === 'gzip-limit' || listed.truncatedReason === 'gzip-failed') {
    notes.push(listed.truncatedReason === 'gzip-limit'
      ? 'gzip 解压超过检查上限，无法列出内容'
      : 'gzip 解压失败，无法列出内容');
    return {
      entries: [],
      compressedBytes: buffer.length,
      truncated: true,
      truncatedReason: listed.truncatedReason,
    };
  }
  if (listed.truncated) {
    if (listed.truncatedReason === 'entry-limit') notes.push('tar 条目数超过上限，已截断');
    else notes.push('tar 解析失败或截断' + (listed.error ? '：' + listed.error : ''));
  }
  return {
    entries,
    compressedBytes,
    truncated: Boolean(listed.truncated),
    truncatedReason: listed.truncatedReason || null,
  };
}

function classifyName(name: unknown): NameVerdict {
  const normalized = String(name || '').replace(/\\/g, '/');
  const traversal = normalized.startsWith('/')
    || /^[A-Za-z]:/.test(normalized)
    || normalized.split('/').includes('..');
  const match = /\.([A-Za-z0-9]+)$/.exec(normalized);
  const ext = match ? '.' + match[1].toLowerCase() : '';
  return {
    traversal,
    nested: NESTED_EXECUTABLE_EXT.has(ext),
    script: SCRIPT_EXT.has(ext),
  };
}

function pushRisk(list: string[], name: string): void {
  if (list.length < MAX_RISK_ITEMS && !list.includes(name)) list.push(name);
}

/**
 * 列出压缩包内容并给出风险提示，不真正解压。
 * @param {Buffer|Uint8Array} buffer 压缩包字节
 * @param {string} fileName 原始文件名（仅用于说明，不决定格式）
 * @param {object} [options] maxEntries / hugeBytes / maxOutputBytes（gzip 清单检查默认 32 MiB）
 * @returns {{format: string, entries: Array<object>, totals: object, risk: object, notes: string[],
 *   truncated: boolean, truncatedReason: string|null, limits: object}}
 */
export function inspectArchive(buffer: unknown, fileName: string = '', options: InspectOptions = {}): InspectResult {
  const data = toBuffer(buffer);
  const name = String(fileName == null ? '' : fileName);
  const notes: string[] = [];
  const format = detectFormat(data);
  const maxEntries = positive(options.maxEntries, DEFAULT_MAX_ENTRIES);
  const hugeBytes = positive(options.hugeBytes, DEFAULT_HUGE_BYTES);
  const maxOutputBytes = positive(options.maxOutputBytes, DEFAULT_MAX_OUTPUT_BYTES);

  let entries: ArchiveEntry[] = [];
  let compressedBytes = 0;
  let truncated = false;
  let truncatedReason: ArchiveTruncatedReason | null = null;
  if (format === 'zip') {
    const parsed = parseZip(data, { maxEntries, notes });
    entries = parsed.entries;
    compressedBytes = parsed.compressedBytes;
    truncated = Boolean(parsed.truncated);
    truncatedReason = parsed.truncatedReason || null;
  } else if (format === 'gzip' || format === 'tar') {
    const parsed = parseTarContainer(data, format, { maxEntries, notes, maxOutputBytes });
    entries = parsed.entries;
    compressedBytes = parsed.compressedBytes;
    truncated = Boolean(parsed.truncated);
    truncatedReason = parsed.truncatedReason || null;
  } else {
    notes.push('不是可识别的 ZIP/TAR/GZIP');
    if (name) notes.push('文件名 ' + name + ' 不作为格式依据');
  }

  const files = entries.filter((entry) => !entry.isDir);
  const bytes = files.reduce((sum, entry) => sum + (Number.isFinite(entry.size) && entry.size > 0 ? entry.size : 0), 0);
  if (format === 'zip' && compressedBytes <= 0) compressedBytes = data.length;
  const ratio = compressedBytes > 0 ? Math.round((bytes / compressedBytes) * 1000) / 1000 : 0;

  const risk: ArchiveRisk = {
    encrypted: false, pathTraversal: [], nestedExecutable: [], scripts: [],
    huge: false, truncated,
  };
  for (const entry of entries) {
    if (entry.encrypted) risk.encrypted = true;
    const verdict = classifyName(entry.name);
    if (verdict.traversal) pushRisk(risk.pathTraversal, entry.name);
    if (verdict.nested) pushRisk(risk.nestedExecutable, entry.name);
    if (verdict.script) pushRisk(risk.scripts, entry.name);
  }
  const gzipLimit = truncatedReason === 'gzip-limit';
  risk.huge = gzipLimit || bytes > hugeBytes || (bytes > BOMB_MIN_BYTES && ratio > BOMB_RATIO);

  if (risk.encrypted) notes.push('含加密条目，内容无法列出');
  if (risk.pathTraversal.length) notes.push('含可疑路径条目 ' + risk.pathTraversal.length + ' 个（解压前会被拦截）');
  if (risk.nestedExecutable.length) notes.push('含嵌套可执行文件 ' + risk.nestedExecutable.length + ' 个');
  if (risk.huge && !gzipLimit) notes.push('解压后体积异常（' + bytes + ' 字节）');

  return {
    format,
    entries,
    totals: { files: files.length, bytes, ratio },
    risk,
    notes,
    truncated,
    truncatedReason,
    limits: { maxEntries, maxOutputBytes },
  };
}
