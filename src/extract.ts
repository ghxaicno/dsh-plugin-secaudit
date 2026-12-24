/**
 * secaudit 2.0 归档处理：安全的相对路径、tar 清单、tar.gz 解压。
 *
 * 只做静态处理：不执行包内任何内容；符号链接/硬链接只记录，不创建。
 */
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

import { LIMITS } from './const.js';

const TAR_BLOCK = 512;
const MAX_TAR_ENTRIES = 200000;

export type ArchiveFormat = 'tar' | 'gzip';
type TarEntryType = 'file' | 'dir' | 'hardlink' | 'symlink' | 'other';
type TarTruncatedReason = 'entry-limit' | 'header-truncated' | 'entry-truncated';
type TarListTruncatedReason = TarTruncatedReason | 'gzip-limit' | 'gzip-failed';

interface TarEntry {
  name: string;
  size: number;
  mode: number;
  type: TarEntryType;
  mtime: number;
  linkTarget: string;
  data: Buffer;
}

type TarVisitor = (entry: TarEntry) => boolean | void;

interface TarWalkStatus {
  count: number;
  truncated: boolean;
  reason: TarTruncatedReason | null;
  error: string | null;
}

interface DecompressedTar {
  tar: Buffer;
  format: ArchiveFormat;
}

/** listTar 返回的条目（不含数据内容，仅元信息）。 */
export interface TarListingEntry {
  name: string;
  size: number;
  mode: number;
  type: TarEntryType;
  mtime: number;
  linkTarget: string;
}

export interface TarListingLink {
  name: string;
  target: string;
  type: TarEntryType;
}

export interface TarListing {
  format: ArchiveFormat;
  entries: TarListingEntry[];
  links: TarListingLink[];
  truncated: boolean;
  truncatedReason: TarListTruncatedReason | null;
  error: string | null;
  maxEntries: number;
}

export interface ListTarOptions {
  maxEntries?: unknown;
  maxOutputBytes?: unknown;
}

export interface ExtractTarGzOptions {
  maxOutputBytes?: unknown;
  maxBytes?: unknown;
  maxFiles?: unknown;
  maxEntries?: unknown;
}

export interface ExtractTarGzResult {
  files: string[];
  links: TarListingLink[];
  bytes: number;
  truncated: boolean;
  truncatedReason: TarTruncatedReason | null;
  error: null;
  maxEntries: number;
}

interface ErrorDetail {
  code: string;
  message: string;
}

function errorDetail(error: unknown): ErrorDetail {
  if (error !== null && typeof error === 'object') {
    const record = error as { code?: unknown; message?: unknown };
    return {
      code: record.code ? String(record.code) : '',
      message: record.message ? String(record.message) : '',
    };
  }
  return { code: '', message: '' };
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

function tarError(code: string, message: string): Error & { code?: string } {
  const error = new Error(message) as Error & { code?: string };
  error.code = code;
  return error;
}

/**
 * 只接受相对、无 .. 的 posix 路径；不合法返回空串。
 * 拒绝：绝对路径（/ 或盘符）、UNC、内部空段、..、NUL/控制字符、冒号（Windows ADS）。
 * 末尾斜杠表示目录，会被规范化掉。
 */
export function safeRel(name: unknown): string {
  let value = String(name == null ? '' : name);
  if (!value || value.includes('\u0000')) return '';
  value = value.replace(/\\/g, '/');
  while (value.startsWith('./')) value = value.slice(2);
  if (value.startsWith('/')) return '';
  if (/^[A-Za-z]:/.test(value)) return '';
  const parts = value.split('/');
  const out: string[] = [];
  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i];
    if (part === '.') continue;
    if (part === '') {
      if (i === parts.length - 1) continue;
      return '';
    }
    if (part === '..') return '';
    if (part.includes(':') || /[\u0000-\u001f\u007f]/.test(part)) return '';
    out.push(part);
  }
  return out.length ? out.join('/') : '';
}

function tarCstr(header: Buffer, offset: number, length: number): string {
  let end = offset;
  const limit = Math.min(header.length, offset + length);
  while (end < limit && header[end] !== 0) end += 1;
  return header.subarray(offset, end).toString('utf8');
}

function tarOctal(header: Buffer, offset: number, length: number): number {
  let value = 0;
  let digits = 0;
  const limit = offset + length;
  for (let i = offset; i < limit; i += 1) {
    const byte = header[i];
    if (byte === 0) break;
    if (byte === 0x20) continue;
    if (byte < 0x30 || byte > 0x37) return 0;
    value = value * 8 + (byte - 0x30);
    digits += 1;
  }
  return digits ? value : 0;
}

/** tar 数字字段：八进制，或 GNU base-256（首字节 0x80 标记）。 */
function tarNumber(header: Buffer, offset: number, length: number): number {
  if (header[offset] & 0x80) {
    if (header[offset] === 0xff) return 0;
    let value = header[offset] & 0x7f;
    for (let i = 1; i < length; i += 1) {
      value = value * 256 + header[offset + i];
      if (!Number.isSafeInteger(value)) return 0;
    }
    return value;
  }
  return tarOctal(header, offset, length);
}

function isZeroBlock(block: Buffer): boolean {
  for (let i = 0; i < block.length; i += 1) if (block[i] !== 0) return false;
  return true;
}

/** pax（type x）记录：'<长度> key=value\n'，返回 key -> value。 */
function parsePax(data: Buffer): Record<string, string> {
  const records: Record<string, string> = {};
  let offset = 0;
  while (offset < data.length) {
    const space = data.indexOf(0x20, offset);
    if (space < 0 || space - offset > 12) break;
    const length = Number.parseInt(data.subarray(offset, space).toString('ascii'), 10);
    if (!Number.isInteger(length) || length <= 0 || offset + length > data.length) break;
    const record = data.subarray(space + 1, offset + length).toString('utf8').replace(/\n$/, '');
    const eq = record.indexOf('=');
    if (eq > 0) records[record.slice(0, eq)] = record.slice(eq + 1);
    offset += length;
  }
  return records;
}

function hasMoreTarData(tar: Buffer, offset: number): boolean {
  if (offset >= tar.length) return false;
  const end = Math.min(tar.length, offset + TAR_BLOCK);
  for (let i = offset; i < end; i += 1) if (tar[i] !== 0) return true;
  return false;
}

/**
 * 逐个遍历 tar 条目（已应用 GNU longname / pax 覆盖）。
 * visitor 收到 { name, size, mode, type, mtime, linkTarget, data }；返回 false 可提前结束。
 * 返回可识别的遍历状态，不再静默截断/忽略越界。
 * @returns {{count: number, truncated: boolean, reason: null|'entry-limit'|'header-truncated'|'entry-truncated', error: null|string}}
 */
function walkTar(tar: Buffer, visitor: TarVisitor, maxEntries: number = MAX_TAR_ENTRIES): TarWalkStatus {
  let offset = 0;
  let longName = '';
  let longLink = '';
  let pax: Record<string, string> = {};
  let count = 0;
  while (offset < tar.length) {
    if (count >= maxEntries) {
      if (hasMoreTarData(tar, offset)) {
        return { count, truncated: true, reason: 'entry-limit', error: null };
      }
      break;
    }
    if (offset + TAR_BLOCK > tar.length) {
      if (hasMoreTarData(tar, offset)) {
        return { count, truncated: true, reason: 'header-truncated', error: 'tar 头部不足一个块' };
      }
      break;
    }
    const header = tar.subarray(offset, offset + TAR_BLOCK);
    if (isZeroBlock(header)) break;
    const typeflag = header[156] === 0 ? '0' : String.fromCharCode(header[156]);
    const size = tarNumber(header, 124, 12);
    const dataStart = offset + TAR_BLOCK;
    const dataEnd = dataStart + size;
    if (size < 0 || dataEnd > tar.length) {
      return { count, truncated: true, reason: 'entry-truncated', error: 'tar 条目数据越界' };
    }
    const data = tar.subarray(dataStart, dataEnd);
    offset = dataStart + Math.ceil(size / TAR_BLOCK) * TAR_BLOCK;

    if (typeflag === 'L') {
      longName = data.toString('utf8').replace(/\0+$/, '').replace(/\n$/, '');
      continue;
    }
    if (typeflag === 'K') {
      longLink = data.toString('utf8').replace(/\0+$/, '').replace(/\n$/, '');
      continue;
    }
    if (typeflag === 'x') {
      pax = Object.assign({}, pax, parsePax(data));
      continue;
    }
    if (typeflag === 'g') continue;

    const baseName = tarCstr(header, 0, 100);
    const prefix = tarCstr(header, 345, 155);
    let name = prefix ? prefix + '/' + baseName : baseName;
    if (pax.path) name = pax.path;
    else if (longName) name = longName;
    const linkTarget = pax.linkpath || longLink || tarCstr(header, 157, 100);
    const mode = tarNumber(header, 100, 8);
    const mtime = tarNumber(header, 136, 12);
    longName = '';
    longLink = '';
    pax = {};

    let type: TarEntryType = 'other';
    if (typeflag === '0' || typeflag === '7') type = 'file';
    else if (typeflag === '5') type = 'dir';
    else if (typeflag === '1') type = 'hardlink';
    else if (typeflag === '2') type = 'symlink';

    count += 1;
    if (visitor({ name, size, mode, type, mtime, linkTarget, data }) === false) break;
  }
  return { count, truncated: false, reason: null, error: null };
}

function decompressTar(buffer: Buffer, maxOutputBytes: unknown): DecompressedTar {
  if (buffer.length >= 2 && buffer[0] === 0x1f && buffer[1] === 0x8b) {
    const limit = positive(maxOutputBytes, LIMITS.maxExtractBytes);
    try {
      return { tar: zlib.gunzipSync(buffer, { maxOutputLength: limit }), format: 'gzip' };
    } catch (error) {
      const detail = errorDetail(error);
      const code = detail.code || 'unknown';
      const limitHit = code === 'ERR_BUFFER_TOO_LARGE' || /larger than|too large|maxOutputLength/i.test(detail.message);
      throw tarError(
        limitHit ? 'SECAUDIT_GZIP_LIMIT' : 'SECAUDIT_GZIP_FAILED',
        'gzip 解压失败或解压后超过 ' + Math.round(limit / 1024 / 1024) + ' MB 上限（' + code + '）',
      );
    }
  }
  return { tar: buffer, format: 'tar' };
}

/**
 * 列出归档条目（不解压到磁盘）。
 * @param {Buffer|Uint8Array} buffer
 * @param {{maxEntries?: number, maxOutputBytes?: number}} [options]
 * @returns {{format: 'tar'|'gzip', entries: Array<object>, links: Array<object>, truncated: boolean,
 *   truncatedReason: null|string, error: null|string, maxEntries: number}}
 */
export function listTar(buffer: unknown, options: ListTarOptions = {}): TarListing {
  const source = toBuffer(buffer);
  const maxEntries = positive(options.maxEntries, MAX_TAR_ENTRIES);
  const maxOutputBytes = positive(options.maxOutputBytes, LIMITS.maxExtractBytes);
  let decompressed: DecompressedTar;
  try {
    decompressed = decompressTar(source, maxOutputBytes);
  } catch (error) {
    const detail = errorDetail(error);
    const code = detail.code || 'SECAUDIT_GZIP_FAILED';
    return {
      format: source.length >= 2 && source[0] === 0x1f && source[1] === 0x8b ? 'gzip' : 'tar',
      entries: [],
      links: [],
      truncated: true,
      truncatedReason: code === 'SECAUDIT_GZIP_LIMIT' ? 'gzip-limit' : 'gzip-failed',
      error: detail.message || String(error),
      maxEntries,
    };
  }
  const { tar, format } = decompressed;
  const entries: TarListingEntry[] = [];
  const status = walkTar(tar, (entry) => {
    entries.push({
      name: entry.name,
      size: entry.size,
      mode: entry.mode,
      type: entry.type,
      mtime: entry.mtime,
      linkTarget: entry.linkTarget,
    });
    }, maxEntries);
  const links = entries
    .filter((entry) => entry.type === 'symlink' || entry.type === 'hardlink')
    .map((entry): TarListingLink => ({ name: entry.name, target: entry.linkTarget, type: entry.type }));
  return {
    format,
    entries,
    links,
    truncated: status.truncated,
    truncatedReason: status.reason,
    error: status.error,
    maxEntries,
  };
}

/**
 * 解 tar.gz（或未压缩 tar）到 dest。只写普通文件和目录，链接只记录。
 * 超限、gzip 失败等异常会先把本次创建的内容清理掉再抛出。
 * @returns {{files: string[], links: object[], bytes: number, truncated: boolean,
 *   truncatedReason: null|'entry-limit', error: null, maxEntries: number}}
 * 条目数达到 maxEntries 时返回已安全写出的部分并带 truncated=true；
 * 头部/数据被截断等畸形输入抛带 code 的错误并清理本次创建的文件。
 */
export function extractTarGz(buffer: unknown, dest: unknown, options: ExtractTarGzOptions = {}): ExtractTarGzResult {
  if (!dest) throw new Error('缺少解压目标目录');
  const source = toBuffer(buffer);
  const root = path.resolve(String(dest));
  const maxOutputBytes = positive(options.maxOutputBytes, LIMITS.maxExtractBytes);
  const maxBytes = positive(options.maxBytes, LIMITS.maxExtractBytes);
  const maxFiles = positive(options.maxFiles, LIMITS.maxExtractFiles);
  const maxEntries = positive(options.maxEntries, MAX_TAR_ENTRIES);

  const files: string[] = [];
  const links: TarListingLink[] = [];
  const createdFiles: string[] = [];
  const createdDirs: string[] = [];
  let rootCreated = false;
  let bytes = 0;
  let traversal: TarWalkStatus | null = null;

  const ensureDir = (dir: string): void => {
    const absolute = path.resolve(dir);
    if (!fs.existsSync(root)) {
      fs.mkdirSync(root, { recursive: true });
      rootCreated = true;
    }
    const rel = path.relative(root, absolute);
    if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
      fs.mkdirSync(absolute, { recursive: true });
      return;
    }
    let current = root;
    for (const part of rel.split(path.sep)) {
      current = path.join(current, part);
      if (!fs.existsSync(current)) {
        fs.mkdirSync(current);
        createdDirs.push(current);
      }
    }
  };

  const cleanup = () => {
    for (let i = createdFiles.length - 1; i >= 0; i -= 1) {
      try { fs.rmSync(createdFiles[i], { force: true }); } catch { /* ignore */ }
    }
    for (let i = createdDirs.length - 1; i >= 0; i -= 1) {
      try { fs.rmdirSync(createdDirs[i]); } catch { /* ignore */ }
    }
    if (rootCreated) {
      try { fs.rmSync(root, { recursive: true, force: true }); } catch { /* ignore */ }
    }
  };

  try {
    const { tar } = decompressTar(source, maxOutputBytes);
    const status = walkTar(tar, (entry) => {
      if (entry.type === 'symlink' || entry.type === 'hardlink') {
        links.push({ name: entry.name, target: entry.linkTarget, type: entry.type });
        return;
      }
      const rel = safeRel(entry.name);
      if (!rel) return;
      const target = path.join(root, ...rel.split('/'));
      if (entry.type === 'dir') {
        ensureDir(target);
        return;
      }
      if (entry.type !== 'file') return;
      if (bytes + entry.data.length > maxBytes) throw new Error('解包体积超过上限');
      if (files.length >= maxFiles) throw new Error('解包文件数超过上限');
      ensureDir(path.dirname(target));
      fs.writeFileSync(target, entry.data);
      createdFiles.push(target);
      bytes += entry.data.length;
      files.push(rel);
    }, maxEntries);
    if (status.error) {
      throw tarError(
        status.reason === 'entry-truncated' ? 'SECAUDIT_TAR_TRUNCATED' : 'SECAUDIT_TAR_MALFORMED',
        status.error,
      );
    }
    traversal = status;
  } catch (error) {
    cleanup();
    throw error;
  }
  return {
    files,
    links,
    bytes,
    truncated: Boolean(traversal && traversal.truncated),
    truncatedReason: traversal && traversal.truncated ? traversal.reason : null,
    error: null,
    maxEntries,
  };
}

/** 解包后通常有一层顶级目录（GitHub 的 owner-repo-sha / npm 的 package）。 */
export function resolveExtractRoot(dir: string): string {
  let entries: fs.Dirent[];
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return dir; }
  const dirs = entries.filter((entry) => entry.isDirectory());
  const others = entries.filter((entry) => !entry.isDirectory());
  if (dirs.length === 1 && others.length === 0) return path.join(dir, dirs[0].name);
  return dir;
}
