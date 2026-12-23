/**
 * secaudit 2.0 二进制分析：格式识别 + PE/ELF/Mach-O 元数据 + 字符串指标。
 *
 * 纯静态、零执行；对畸形文件不抛异常，问题写进 notes。
 * 输入大小由调用方控制（这里是内存处理，不再二次限制）。
 */
import { hostOf, sha256 } from './util.js';

export type BinaryFormat = 'zip' | 'gzip' | 'elf' | 'pe' | 'macho' | 'unknown';

/** result.sections 里的一个节（PE/ELF 通用）。 */
export interface BinarySection {
  name: string;
  size: number;
  entropy: number;
}

/** 从字符串里提取出的指标；每类最多 maxPerCategory 条。 */
export interface BinaryStrings {
  urls: string[];
  domains: string[];
  ips: string[];
  commands: string[];
}

/** 节熵预算的统计摘要。 */
export interface SectionEntropySummary {
  budgetBytes: number;
  usedBytes: number;
  computedSections: number;
  overlapSections: number;
  budgetSkippedSections: number;
  skippedSections: number;
  truncated: boolean;
}

/** analyzeBinary 的选项：外部动态配置可能给字符串/数字，统一交给 positive() 收敛。 */
export interface BinaryOptions {
  maxStrings?: unknown;
  maxPerCategory?: unknown;
  maxSectionEntropyBytes?: unknown;
  sectionEntropyBudgetBytes?: unknown;
}

/** 解析过程中逐步填充的字段（sectionEntropy 在返回前统一汇总）。 */
export interface BinaryResultFields {
  format: BinaryFormat;
  arch: string | null;
  bits: number | null;
  size: number;
  sha256: string;
  entropy: number;
  sections: BinarySection[];
  packer: string | null;
  signed: boolean | null;
  imports: string[];
  strings: BinaryStrings;
  notes: string[];
}

export interface BinaryResult extends BinaryResultFields {
  sectionEntropy: SectionEntropySummary;
}

/** PE 节表里供 RVA 换算用的字段。 */
interface PeSection {
  name: string;
  virtualSize: number;
  virtualAddress: number;
  rawSize: number;
  rawPointer: number;
}

/** 解析函数之间传递的原始元数据。 */
interface BinaryMeta {
  sections?: PeSection[];
}

interface SectionEntropyTracker {
  limitBytes: number;
  usedBytes: number;
  ranges: Array<[number, number]>;
  computedSections: number;
  overlapSections: number;
  budgetSkippedSections: number;
}

interface ElfSectionHeader {
  nameOffset: number | null;
  type: number | null;
  dataOffset: number | null;
  size: number | null;
}

const PE_MACHINE: Record<number, string> = {
  0x014c: 'x86',
  0x8664: 'x64',
  0x01c0: 'arm',
  0x01c2: 'thumb',
  0x01c4: 'armv7',
  0xaa64: 'arm64',
  0x0200: 'ia64',
  0x5032: 'riscv32',
  0x5064: 'riscv64',
  0x6264: 'loongarch64',
};

const ELF_MACHINE: Record<number, string> = {
  0x02: 'sparc',
  0x03: 'x86',
  0x08: 'mips',
  0x12: 'sparc64',
  0x14: 'ppc',
  0x15: 'ppc64',
  0x16: 's390',
  0x28: 'arm',
  0x2a: 'superh',
  0x3e: 'x64',
  0x8c: 'tilegx',
  0xb7: 'arm64',
  0xf3: 'riscv',
};

const MACHO_CPU: Record<number, string> = {
  7: 'x86',
  12: 'arm',
  18: 'ppc',
  0x01000007: 'x64',
  0x0100000c: 'arm64',
  0x01000012: 'ppc64',
};

const MAX_STRINGS = 20000;
const MAX_STRING_LENGTH = 8192;
const MAX_PER_CATEGORY = 100;
const MAX_IMPORTS = 100;
const MAX_SECTIONS = 512;
const DEFAULT_SECTION_ENTROPY_BUDGET = 32 * 1024 * 1024;
const SECTION_ENTROPY_FACTOR = 2;

const UPX_MAGIC = Buffer.from('UPX!', 'latin1');
const MPRESS_MAGIC = Buffer.from('MPRESS', 'latin1');

/** 看起来像文件扩展名/代码标识符的「伪 TLD」，避免把 example.js 当域名。 */
const PSEUDO_TLD = new Set([
  'js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'json', 'jsonc', 'json5', 'map', 'min',
  'css', 'scss', 'less', 'html', 'htm', 'md', 'mdx', 'txt', 'rst', 'yml', 'yaml',
  'toml', 'ini', 'cfg', 'conf', 'xml', 'lock', 'log', 'bak', 'tmp', 'old',
  'exe', 'dll', 'node', 'so', 'dylib', 'sys', 'msi', 'bin', 'dat', 'img', 'iso',
  'zip', 'gz', 'tgz', 'tar', 'rar', '7z', 'xz', 'bz2', 'wasm', 'py', 'pyc', 'pyo',
  'rb', 'go', 'rs', 'java', 'class', 'jar', 'php', 'vue', 'svelte', 'sh', 'bash',
  'bat', 'cmd', 'ps1', 'psm1', 'lua', 'pl', 'pm', 'swift', 'dart', 'scala',
  'png', 'jpg', 'jpeg', 'gif', 'svg', 'ico', 'webp', 'bmp', 'tif', 'tiff',
  'woff', 'woff2', 'ttf', 'otf', 'eot', 'mp3', 'mp4', 'webm', 'ogg', 'wav', 'flac',
  'exports', 'require', 'module', 'process', 'global', 'window', 'document',
  'constructor', 'prototype', 'length', 'toString', 'valueOf', 'call', 'apply', 'bind',
  'then', 'catch', 'finally', 'keys', 'values', 'entries', 'assign', 'create',
  'log', 'warn', 'error', 'info', 'debug', 'trace', 'dir', 'table', 'assert',
  'env', 'argv', 'pid', 'cwd', 'homedir', 'platform', 'arch', 'version', 'versions',
  'exit', 'nextTick', 'stdin', 'stdout', 'stderr', 'push', 'pop', 'shift', 'unshift',
  'slice', 'split', 'join', 'replace', 'match', 'test', 'exec', 'includes',
  'indexOf', 'forEach', 'filter', 'reduce', 'concat', 'sort', 'trim', 'charAt',
  'startsWith', 'endsWith', 'from', 'of', 'all', 'race', 'resolve', 'reject',
]);

const COMMAND_PATTERNS = [
  /\bpowershell\b/i,
  /\bpwsh\b/i,
  /\bcmd(?:\.exe)?\b/i,
  /\/bin\/(?:ba|z|da)?sh\b/i,
  /\b(?:ba|z)?sh\s+-c\b/i,
  /\bcurl\b/i,
  /\bwget\b/i,
  /\bcertutil\b/i,
  /\bbitsadmin\b/i,
  /\bmshta\b/i,
  /\bregsvr32\b/i,
  /\brundll32\b/i,
  /\bInvoke-(?:WebRequest|Expression|RestMethod)\b/i,
  /\bchmod\s+\+x\b/i,
  /\bnc\s+-e\b/i,
  /\bnetcat\b/i,
  /\bbase64\s+-d\b/i,
  /\/dev\/tcp\//i,
  /\bpython(?:3)?\s+-c\b/i,
  /\bnode\s+-e\b/i,
  /\bschtasks\b/i,
  /\bwhoami\b/i,
  /\bnet\s+user\b/i,
];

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

function readU16(buffer: Buffer, offset: number, little = true): number | null {
  if (offset < 0 || offset + 2 > buffer.length) return null;
  return little ? buffer.readUInt16LE(offset) : buffer.readUInt16BE(offset);
}

function readU32(buffer: Buffer, offset: number, little = true): number | null {
  if (offset < 0 || offset + 4 > buffer.length) return null;
  return little ? buffer.readUInt32LE(offset) : buffer.readUInt32BE(offset);
}

function readU64(buffer: Buffer, offset: number, little = true): number | null {
  if (offset < 0 || offset + 8 > buffer.length) return null;
  try {
    const value = little ? buffer.readBigUInt64LE(offset) : buffer.readBigUInt64BE(offset);
    return value > BigInt(Number.MAX_SAFE_INTEGER) ? null : Number(value);
  } catch {
    return null;
  }
}

/** 香农熵（0-8），保留 3 位小数。 */
function entropy(buffer: Uint8Array): number {
  if (!buffer || !buffer.length) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buffer.length; i += 1) counts[buffer[i]] += 1;
  let value = 0;
  for (let i = 0; i < 256; i += 1) {
    const count = counts[i];
    if (!count) continue;
    const probability = count / buffer.length;
    value -= probability * Math.log2(probability);
  }
  return Math.round(value * 1000) / 1000;
}

function createSectionEntropyTracker(data: Buffer, options: BinaryOptions): SectionEntropyTracker {
  const explicit = positive(options.maxSectionEntropyBytes, 0)
    || positive(options.sectionEntropyBudgetBytes, 0);
  const limitBytes = explicit > 0
    ? explicit
    : Math.min(DEFAULT_SECTION_ENTROPY_BUDGET, Math.max(1, data.length * SECTION_ENTROPY_FACTOR));
  return {
    limitBytes,
    usedBytes: 0,
    ranges: [],
    computedSections: 0,
    overlapSections: 0,
    budgetSkippedSections: 0,
  };
}

function sectionEntropyFor(tracker: SectionEntropyTracker, data: Buffer, offset: number, size: number): number {
  if (!Number.isFinite(offset) || !Number.isFinite(size) || size <= 0) return 0;
  const start = Math.max(0, Math.floor(offset));
  const end = Math.min(data.length, start + Math.floor(size));
  if (end <= start) return 0;
  for (const [seenStart, seenEnd] of tracker.ranges) {
    if (start < seenEnd && end > seenStart) {
      tracker.overlapSections += 1;
      return 0;
    }
  }
  const length = end - start;
  if (tracker.usedBytes + length > tracker.limitBytes) {
    tracker.budgetSkippedSections += 1;
    return 0;
  }
  tracker.ranges.push([start, end]);
  tracker.usedBytes += length;
  tracker.computedSections += 1;
  return entropy(data.subarray(start, end));
}

function summarizeSectionEntropy(tracker: SectionEntropyTracker): SectionEntropySummary {
  const skippedSections = tracker.overlapSections + tracker.budgetSkippedSections;
  return {
    budgetBytes: tracker.limitBytes,
    usedBytes: tracker.usedBytes,
    computedSections: tracker.computedSections,
    overlapSections: tracker.overlapSections,
    budgetSkippedSections: tracker.budgetSkippedSections,
    skippedSections,
    truncated: skippedSections > 0,
  };
}

/** 只认文件头特征，不读内容；无法识别返回 'unknown'。 */
export function sniffFormat(buffer: unknown): BinaryFormat {
  const data = toBuffer(buffer);
  if (data.length >= 4 && data[0] === 0x50 && data[1] === 0x4b) {
    const pair = data[2] * 256 + data[3];
    if (pair === 0x0304 || pair === 0x0506 || pair === 0x0708) return 'zip';
  }
  if (data.length >= 2 && data[0] === 0x1f && data[1] === 0x8b) return 'gzip';
  if (data.length >= 4 && data[0] === 0x7f && data[1] === 0x45 && data[2] === 0x4c && data[3] === 0x46) return 'elf';
  if (data.length >= 2 && data[0] === 0x4d && data[1] === 0x5a) return 'pe';
  if (data.length >= 4) {
    const a = data[0];
    const b = data[1];
    const c = data[2];
    const d = data[3];
    if (a === 0xfe && b === 0xed && c === 0xfa && (d === 0xce || d === 0xcf)) return 'macho';
    if ((a === 0xce || a === 0xcf) && b === 0xfa && c === 0xed && d === 0xfe) return 'macho';
    if (a === 0xca && b === 0xfe && c === 0xba && (d === 0xbe || d === 0xbf)) {
      const count = data.length >= 8 ? data.readUInt32BE(4) : 0;
      if (count > 0 && count <= 32) return 'macho';
    }
  }
  return 'unknown';
}

function rvaToOffset(sections: PeSection[], rva: number): number | null {
  for (const section of sections) {
    const span = Math.max(section.virtualSize, section.rawSize);
    if (rva >= section.virtualAddress && rva < section.virtualAddress + span) {
      const offset = section.rawPointer + (rva - section.virtualAddress);
      return offset >= 0 ? offset : null;
    }
  }
  return null;
}

function readPeImports(data: Buffer, importRva: number, sections: PeSection[]): string[] | null {
  const start = rvaToOffset(sections, importRva);
  if (start === null || start >= data.length) return null;
  const names: string[] = [];
  for (let i = 0; i < 128; i += 1) {
    const offset = start + i * 20;
    if (offset + 20 > data.length) break;
    const nameRva = data.readUInt32LE(offset + 12);
    if (!nameRva) break;
    const nameOffset = rvaToOffset(sections, nameRva);
    if (nameOffset === null || nameOffset >= data.length) continue;
    let end = nameOffset;
    while (end < data.length && end - nameOffset < 256 && data[end] !== 0) end += 1;
    const name = data.toString('latin1', nameOffset, end).trim();
    if (name) names.push(name);
    if (names.length >= MAX_IMPORTS) break;
  }
  return names;
}

function parsePe(data: Buffer, result: BinaryResultFields, notes: string[], meta: BinaryMeta, entropyTracker: SectionEntropyTracker): void {
  if (data.length < 0x40) {
    notes.push('PE: DOS 头不足 64 字节');
    return;
  }
  const peOffset = data.readUInt32LE(0x3c);
  if (peOffset < 0x40 || peOffset + 24 > data.length) {
    notes.push('PE: e_lfanew 越界');
    return;
  }
  if (data.readUInt32LE(peOffset) !== 0x00004550) {
    notes.push('PE: 缺少 PE 签名');
    return;
  }
  const machine = data.readUInt16LE(peOffset + 4);
  result.arch = (PE_MACHINE as Record<string, string>)[machine] || 'machine-0x' + machine.toString(16);
  const sectionCount = data.readUInt16LE(peOffset + 6);
  const optionalSize = data.readUInt16LE(peOffset + 20);
  const optionalOffset = peOffset + 24;
  const magic = readU16(data, optionalOffset);
  if (magic === 0x10b) result.bits = 32;
  else if (magic === 0x20b) result.bits = 64;
  else notes.push('PE: 可选头 magic 异常');

  let importRva = 0;
  if (magic === 0x10b || magic === 0x20b) {
    const countOffset = optionalOffset + (magic === 0x20b ? 108 : 92);
    const dirsOffset = optionalOffset + (magic === 0x20b ? 112 : 96);
    const dirCount = readU32(data, countOffset) || 0;
    if (dirCount > 16) notes.push('PE: 数据目录数量异常（' + dirCount + '）');
    const securitySize = readU32(data, dirsOffset + 36);
    if (securitySize === null) result.signed = null;
    else result.signed = securitySize > 0;
    importRva = readU32(data, dirsOffset + 8) || 0;
  }

  const sectionOffset = optionalOffset + optionalSize;
  if (sectionCount > 96) notes.push('PE: 节数量异常（' + sectionCount + '）');
  const capped = Math.min(sectionCount, 96);
  if (sectionOffset + capped * 40 > data.length) notes.push('PE: 节表越界，按可得数据解析');
  const readable = Math.max(0, Math.min(capped, Math.floor((data.length - sectionOffset) / 40)));
  const sections: PeSection[] = [];
  for (let i = 0; i < readable; i += 1) {
    const offset = sectionOffset + i * 40;
    const rawName = data.toString('latin1', offset, offset + 8).replace(/\0.*$/, '').trim();
    const name = rawName || 'section' + i;
    const virtualSize = data.readUInt32LE(offset + 8);
    const virtualAddress = data.readUInt32LE(offset + 12);
    const rawSize = data.readUInt32LE(offset + 16);
    const rawPointer = data.readUInt32LE(offset + 20);
    let sectionEntropy = 0;
    if (rawSize > 0 && rawPointer < data.length) {
      sectionEntropy = sectionEntropyFor(entropyTracker, data, rawPointer, rawSize);
    }
    sections.push({ name, virtualSize, virtualAddress, rawSize, rawPointer });
    result.sections.push({ name, size: rawSize, entropy: sectionEntropy });
  }
  meta.sections = sections;

  if (importRva) {
    const imports = readPeImports(data, importRva, sections);
    if (imports === null) notes.push('PE: 导入表无法解析');
    else result.imports = imports;
  }
}

function elfSectionName(names: Buffer, offset: number | null | undefined): string {
  if (!names.length || offset === null || offset === undefined || offset < 0 || offset >= names.length) return '';
  let end = offset;
  while (end < names.length && names[end] !== 0) end += 1;
  return names.subarray(offset, end).toString('utf8');
}

function parseElf(data: Buffer, result: BinaryResultFields, notes: string[], entropyTracker: SectionEntropyTracker): void {
  if (data.length < 16) {
    notes.push('ELF: 文件标识不完整');
    return;
  }
  const bits = data[4] === 1 ? 32 : data[4] === 2 ? 64 : null;
  if (bits === null) {
    notes.push('ELF: EI_CLASS 异常');
    return;
  }
  if (data[5] !== 1 && data[5] !== 2) {
    notes.push('ELF: EI_DATA 异常');
    return;
  }
  const little = data[5] === 1;
  const headerSize = bits === 64 ? 64 : 52;
  if (data.length < headerSize) {
    notes.push('ELF: 文件头不完整');
    return;
  }
  result.bits = bits;
  const machine = readU16(data, 18, little);
  result.arch = machine === null ? null : ((ELF_MACHINE as Record<string, string>)[machine] || 'machine-0x' + machine.toString(16));

  const shoff = bits === 64 ? readU64(data, 40, little) : readU32(data, 32, little);
  const shentsize = readU16(data, bits === 64 ? 58 : 46, little);
  let shnum = readU16(data, bits === 64 ? 60 : 48, little);
  const shstrndx = readU16(data, bits === 64 ? 62 : 50, little);
  if (shoff === null || shoff === 0) {
    notes.push('ELF: 没有节头表');
    return;
  }
  if (shoff >= data.length) {
    notes.push('ELF: 节头表偏移越界');
    return;
  }
  const minEntry = bits === 64 ? 64 : 40;
  if (shentsize === null || shentsize < minEntry) {
    notes.push('ELF: 节头大小异常');
    return;
  }
  const readable = Math.floor((data.length - shoff) / shentsize);
  if (shnum === null || shnum === 0) shnum = readable;
  if (shnum > readable) {
    notes.push('ELF: 节头数量越界，按可得数据解析');
    shnum = readable;
  }
  if (shnum > MAX_SECTIONS) {
    notes.push('ELF: 节数量异常，已截断');
    shnum = MAX_SECTIONS;
  }

  const headers: ElfSectionHeader[] = [];
  for (let i = 0; i < shnum; i += 1) {
    const offset = shoff + i * shentsize;
    headers.push({
      nameOffset: readU32(data, offset, little),
      type: readU32(data, offset + 4, little),
      dataOffset: bits === 64 ? readU64(data, offset + 24, little) : readU32(data, offset + 16, little),
      size: bits === 64 ? readU64(data, offset + 32, little) : readU32(data, offset + 20, little),
    });
  }

  let names: Buffer = Buffer.alloc(0);
  if (shstrndx !== null && shstrndx < headers.length) {
    const table = headers[shstrndx];
    if (table && table.dataOffset !== null && table.dataOffset < data.length && table.size !== null) {
      names = data.subarray(table.dataOffset, Math.min(table.dataOffset + table.size, data.length));
    }
  }
  if (!names.length) notes.push('ELF: 节名表不可读，节名留空');

  for (let i = 0; i < headers.length; i += 1) {
    const header = headers[i];
    if (i === 0 && header.nameOffset === 0 && header.type === 0) continue;
    const name = elfSectionName(names, header.nameOffset) || 'section' + i;
    const size = header.size === null ? 0 : header.size;
    let sectionEntropy = 0;
    if (header.type !== 8 && header.dataOffset !== null && header.dataOffset < data.length && size > 0) {
      sectionEntropy = sectionEntropyFor(entropyTracker, data, header.dataOffset, size);
    }
    result.sections.push({ name, size, entropy: sectionEntropy });
  }
}

function parseMacho(data: Buffer, result: BinaryResultFields, notes: string[]): void {
  if (data.length < 8) {
    notes.push('Mach-O: 头部不完整');
    return;
  }
  const firstBE = data.readUInt32BE(0);
  if (firstBE === 0xcafebabe || firstBE === 0xcafebabf) {
    const count = data.readUInt32BE(4);
    notes.push('Mach-O: FAT 通用二进制（' + count + ' 个架构）');
    if (count > 0 && count <= 32 && data.length >= 8 + 20) {
      const cpu = data.readUInt32BE(8);
      result.arch = (MACHO_CPU as Record<string, string>)[cpu] || 'cpu-0x' + cpu.toString(16);
      result.bits = (cpu & 0x01000000) ? 64 : 32;
    }
    return;
  }
  const little = data[0] === 0xce || data[0] === 0xcf;
  const magic = little ? data.readUInt32LE(0) : firstBE;
  if (magic !== 0xfeedface && magic !== 0xfeedfacf) {
    notes.push('Mach-O: magic 异常');
    return;
  }
  result.bits = magic === 0xfeedfacf ? 64 : 32;
  if (data.length < 28) {
    notes.push('Mach-O: 头部不完整');
    return;
  }
  const cputype = little ? data.readUInt32LE(4) : data.readUInt32BE(4);
  const filetype = little ? data.readUInt32LE(12) : data.readUInt32BE(12);
  result.arch = (MACHO_CPU as Record<string, string>)[cputype] || 'cpu-0x' + cputype.toString(16);
  notes.push('Mach-O: filetype=' + filetype);
}

function detectPacker(data: Buffer, result: BinaryResultFields, notes: string[], meta: BinaryMeta): string | null {
  const binaryish = result.format === 'pe' || result.format === 'elf' || result.format === 'macho';
  const sections = meta.sections || [];
  if (data.includes(UPX_MAGIC) || sections.some((section) => /^UPX[0-9]?$/i.test(section.name))) {
    notes.push('检测到 UPX 加壳特征');
    return 'upx';
  }
  if (data.includes(MPRESS_MAGIC)) {
    notes.push('检测到 MPRESS 加壳特征');
    return 'mpress';
  }
  if (binaryish && result.entropy >= 7.2) {
    notes.push('整体熵很高，可能加壳或加密（无法识别具体加壳器）');
    return 'unknown';
  }
  return null;
}

/** 提取 ASCII >= 5 与 UTF-16LE >= 5 的连续字符串。 */
function collectStrings(data: Buffer, limit: number): { list: string[]; truncated: boolean } {
  const list: string[] = [];
  let truncated = false;
  const push = (text: string): boolean => {
    if (text.length < 5) return true;
    if (list.length >= limit) {
      truncated = true;
      return false;
    }
    list.push(text);
    return true;
  };

  let start = -1;
  for (let i = 0; i < data.length; i += 1) {
    const byte = data[i];
    if (byte >= 0x20 && byte <= 0x7e) {
      if (start < 0) start = i;
      continue;
    }
    if (start >= 0) {
      if (!push(data.toString('latin1', start, i))) return { list, truncated };
      start = -1;
    }
  }
  if (start >= 0) {
    if (!push(data.toString('latin1', start, data.length))) return { list, truncated };
  }

  for (let i = 0; i + 1 < data.length; i += 1) {
    if (data[i] >= 0x20 && data[i] <= 0x7e && data[i + 1] === 0) {
      let end = i + 2;
      while (end + 1 < data.length && data[end] >= 0x20 && data[end] <= 0x7e && data[end + 1] === 0) end += 2;
      if ((end - i) / 2 >= 5) {
        if (!push(data.toString('utf16le', i, end))) return { list, truncated };
      }
      i = end - 1;
    }
  }
  return { list, truncated };
}

function trimUrl(value: unknown): string {
  let url = String(value || '').trim();
  while (url && /[.,;:'")\]}>]$/.test(url)) url = url.slice(0, -1);
  return url;
}

function compactCommand(value: unknown): string {
  return String(value || '').trim().replace(/\s+/g, ' ').slice(0, 200);
}

function isLikelyDomain(value: unknown): boolean {
  const host = String(value || '').toLowerCase();
  if (!host || host.length > 253 || host.includes('..')) return false;
  const dot = host.lastIndexOf('.');
  if (dot <= 0) return false;
  const tld = host.slice(dot + 1);
  if (!/^[a-z]{2,24}$/.test(tld)) return false;
  if (PSEUDO_TLD.has(tld)) return false;
  return true;
}

function extractIndicators(strings: string[], maxPerCategory: number): BinaryStrings {
  const urls: string[] = [];
  const domains: string[] = [];
  const ips: string[] = [];
  const commands: string[] = [];
  const urlSeen = new Set<string>();
  const domainSeen = new Set<string>();
  const ipSeen = new Set<string>();
  const commandSeen = new Set<string>();

  const addUrl = (value: unknown): void => {
    if (urls.length >= maxPerCategory) return;
    const url = trimUrl(value);
    if (!url || urlSeen.has(url)) return;
    urlSeen.add(url);
    urls.push(url);
  };
  const addDomain = (value: unknown): void => {
    if (domains.length >= maxPerCategory) return;
    const domain = String(value || '').toLowerCase().replace(/\.$/, '');
    if (!domain || domainSeen.has(domain) || !isLikelyDomain(domain)) return;
    domainSeen.add(domain);
    domains.push(domain);
  };
  const addIp = (value: unknown): void => {
    if (ips.length >= maxPerCategory) return;
    const ip = String(value || '');
    if (!ip || ipSeen.has(ip)) return;
    ipSeen.add(ip);
    ips.push(ip);
  };
  const addCommand = (value: unknown): void => {
    if (commands.length >= maxPerCategory) return;
    const command = compactCommand(value);
    if (!command || commandSeen.has(command)) return;
    commandSeen.add(command);
    commands.push(command);
  };

  const domainPattern = /(?<![A-Za-z0-9._-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24})(?![A-Za-z0-9-])/g;
  const ipPattern = /(?<![0-9.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![0-9.])/g;

  for (const raw of strings) {
    const text = raw.length > MAX_STRING_LENGTH ? raw.slice(0, MAX_STRING_LENGTH) : raw;
    if (!text) continue;

    for (const match of text.matchAll(/https?:\/\/[^\s"'<>^{}|\\]+/gi)) {
      addUrl(match[0]);
      const host = hostOf(match[0]);
      if (host) addDomain(host);
    }
    for (const match of text.matchAll(domainPattern)) addDomain(match[1]);
    for (const match of text.matchAll(ipPattern)) {
      const parts = [match[1], match[2], match[3], match[4]].map(Number);
      if (parts.every((part) => part <= 255)) addIp(parts.join('.'));
    }
    for (const pattern of COMMAND_PATTERNS) {
      if (pattern.test(text)) {
        addCommand(text);
        break;
      }
    }
  }

  return { urls, domains, ips, commands };
}

/** 取异常的可读信息；非 Error 的抛出值保持原来的展示方式。 */
function errorText(error: unknown): string {
  const message = error && (typeof error === 'object' || typeof error === 'function')
    ? (error as { message?: unknown }).message
    : undefined;
  return message ? String(message) : String(error);
}

/**
 * 分析单个二进制文件（内存中）。
 * @param {Buffer|Uint8Array} buffer
 * @param {BinaryOptions} [options]
 * @returns {BinaryResult}
 */
export function analyzeBinary(buffer: unknown, options: BinaryOptions | null = {}): BinaryResult {
  const data = toBuffer(buffer);
  const opts = options || {};
  const maxStrings = positive(opts.maxStrings, MAX_STRINGS);
  const maxPerCategory = positive(opts.maxPerCategory, MAX_PER_CATEGORY);
  const entropyTracker = createSectionEntropyTracker(data, opts);

  const notes: string[] = [];
  const result: BinaryResultFields = {
    format: sniffFormat(data),
    arch: null,
    bits: null,
    size: data.length,
    sha256: sha256(data),
    entropy: entropy(data),
    sections: [],
    packer: null,
    signed: null,
    imports: [],
    strings: { urls: [], domains: [], ips: [], commands: [] },
    notes,
  };
  const meta: BinaryMeta = {};

  try {
    if (!data.length) notes.push('空文件');
    if (result.format === 'pe') parsePe(data, result, notes, meta, entropyTracker);
    else if (result.format === 'elf') parseElf(data, result, notes, entropyTracker);
    else if (result.format === 'macho') parseMacho(data, result, notes);
    else if (result.format === 'unknown') notes.push('未识别的二进制格式');

    result.packer = detectPacker(data, result, notes, meta);

    const collected = collectStrings(data, maxStrings);
    if (collected.truncated) notes.push('字符串数量达到上限，已截断');
    result.strings = extractIndicators(collected.list, maxPerCategory);
  } catch (error) {
    notes.push('解析异常：' + errorText(error));
  }
  if (entropyTracker.overlapSections) {
    notes.push(result.format.toUpperCase() + ': ' + entropyTracker.overlapSections + ' 个节与已计算范围重叠，已跳过节熵');
  }
  if (entropyTracker.budgetSkippedSections) {
    notes.push(result.format.toUpperCase() + ': 节熵累计达到 ' + Math.round(entropyTracker.limitBytes / 1024) + ' KB 预算，跳过 ' + entropyTracker.budgetSkippedSections + ' 个节');
  }
  return { ...result, sectionEntropy: summarizeSectionEntropy(entropyTracker) };
}
