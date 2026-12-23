import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { performance } from 'node:perf_hooks';

import { extractTarGz, listTar } from '../lib/extract.js';
import { inspectArchive } from '../lib/archive.js';
import { analyzeBinary } from '../lib/binary.js';

const BLOCK = 512;

function octal(value, width) {
  return Math.max(0, Math.floor(value)).toString(8).padStart(width - 1, '0') + '\u0000';
}

function tarHeader(options = {}) {
  const header = Buffer.alloc(BLOCK, 0);
  header.write(options.name || '', 0, 100, 'utf8');
  header.write(octal(options.mode == null ? 0o644 : options.mode, 8), 100, 8, 'latin1');
  header.write(octal(options.size || 0, 12), 124, 12, 'latin1');
  header.write(octal(1700000000, 12), 136, 12, 'latin1');
  header.write(options.type || '0', 156, 1, 'latin1');
  header.write('ustar', 257, 6, 'latin1');
  header.write('00', 263, 2, 'latin1');
  return header;
}

function makeTar(items) {
  const blocks = [];
  for (const item of items) {
    const data = item.data ? Buffer.from(item.data) : Buffer.alloc(0);
    blocks.push(tarHeader({ name: item.name, size: data.length }));
    if (data.length) {
      blocks.push(data);
      const pad = (BLOCK - (data.length % BLOCK)) % BLOCK;
      if (pad) blocks.push(Buffer.alloc(pad));
    }
  }
  blocks.push(Buffer.alloc(BLOCK), Buffer.alloc(BLOCK));
  return Buffer.concat(blocks);
}

function makeZipWithSizes(name, compressedSize, size) {
  const nameBytes = Buffer.from(name, 'utf8');
  const local = Buffer.alloc(30 + nameBytes.length);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt16LE(20, 4);
  local.writeUInt32LE(compressedSize, 18);
  local.writeUInt32LE(size, 22);
  local.writeUInt16LE(nameBytes.length, 26);
  nameBytes.copy(local, 30);
  const central = Buffer.alloc(46 + nameBytes.length);
  central.writeUInt32LE(0x02014b50, 0);
  central.writeUInt16LE(20, 4);
  central.writeUInt16LE(20, 6);
  central.writeUInt32LE(compressedSize, 20);
  central.writeUInt32LE(size, 24);
  central.writeUInt16LE(nameBytes.length, 28);
  nameBytes.copy(central, 46);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(1, 8);
  eocd.writeUInt16LE(1, 10);
  eocd.writeUInt32LE(central.length, 12);
  eocd.writeUInt32LE(local.length, 16);
  return Buffer.concat([local, central, eocd]);
}

function tempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'secaudit-reg-caps-'));
}

function fillPattern(buffer, offset, patternOffset = 0) {
  for (let i = 0; i < buffer.length; i += 1) buffer[offset + i] = (i + patternOffset) & 0xff;
}

function buildElfWithRanges(options = {}) {
  const count = options.count;
  const size = options.size;
  const tableOffset = 0x100;
  const tableEntries = count + 1;
  const firstData = options.firstData != null
    ? options.firstData
    : Math.ceil((tableOffset + tableEntries * 64) / 0x100) * 0x100;
  const fileSize = options.fileSize != null
    ? options.fileSize
    : firstData + size * (options.overlap ? 1 : count);
  const buffer = Buffer.alloc(fileSize, 0);
  buffer[0] = 0x7f;
  buffer[1] = 0x45;
  buffer[2] = 0x4c;
  buffer[3] = 0x46;
  buffer[4] = 2;
  buffer[5] = 1;
  buffer[6] = 1;
  buffer.writeUInt16LE(2, 16);
  buffer.writeUInt16LE(0x3e, 18);
  buffer.writeUInt32LE(1, 20);
  buffer.writeBigUInt64LE(BigInt(tableOffset), 40);
  buffer.writeUInt16LE(64, 58);
  buffer.writeUInt16LE(tableEntries, 60);
  buffer.writeUInt16LE(0, 62);

  for (let i = 1; i <= count; i += 1) {
    const entry = tableOffset + i * 64;
    const rawOffset = options.overlap ? firstData : firstData + (i - 1) * size;
    buffer.writeUInt32LE(1, entry + 4);
    buffer.writeBigUInt64LE(BigInt(rawOffset), entry + 24);
    buffer.writeBigUInt64LE(BigInt(size), entry + 32);
  }
  if (options.overlap) {
    fillPattern(buffer.subarray(firstData, firstData + size), 0, 0);
  } else {
    for (let i = 0; i < count; i += 1) {
      fillPattern(buffer.subarray(firstData + i * size, firstData + (i + 1) * size), 0, i * 37);
    }
  }
  return buffer;
}

function buildPeWithSections(count, rawPointer, rawSize, fileSize) {
  const peOffset = 0x80;
  const optionalSize = 0xf0;
  const sectionTable = peOffset + 24 + optionalSize;
  const buffer = Buffer.alloc(fileSize, 0);
  buffer.write('MZ', 0, 'latin1');
  buffer.writeUInt32LE(peOffset, 0x3c);
  buffer.writeUInt32LE(0x00004550, peOffset);
  buffer.writeUInt16LE(0x8664, peOffset + 4);
  buffer.writeUInt16LE(count, peOffset + 6);
  buffer.writeUInt16LE(optionalSize, peOffset + 20);
  buffer.writeUInt16LE(0x20b, peOffset + 24);
  const dirs = peOffset + 24 + 112;
  buffer.writeUInt32LE(16, peOffset + 24 + 108);
  buffer.writeUInt32LE(0, dirs + 36);
  for (let i = 0; i < count; i += 1) {
    const section = sectionTable + i * 40;
    buffer.write(('.s' + i).slice(0, 8), section, 'latin1');
    buffer.writeUInt32LE(rawSize, section + 8);
    buffer.writeUInt32LE(0x1000 + i * 0x1000, section + 12);
    buffer.writeUInt32LE(rawSize, section + 16);
    buffer.writeUInt32LE(rawPointer, section + 20);
  }
  fillPattern(buffer.subarray(rawPointer, rawPointer + rawSize), 0, 0);
  return buffer;
}

test('listTar maxEntries=2 早停并区分恰好等于上限', () => {
  const three = makeTar([
    { name: 'a.txt', data: 'a' },
    { name: 'b.txt', data: 'b' },
    { name: 'c.txt', data: 'c' },
  ]);
  const limited = listTar(three, { maxEntries: 2 });
  assert.deepEqual(limited.entries.map((entry) => entry.name), ['a.txt', 'b.txt']);
  assert.equal(limited.truncated, true);
  assert.equal(limited.truncatedReason, 'entry-limit');
  assert.equal(limited.error, null);
  assert.equal(limited.maxEntries, 2);

  const two = makeTar([
    { name: 'a.txt', data: 'a' },
    { name: 'b.txt', data: 'b' },
  ]);
  const exact = listTar(two, { maxEntries: 2 });
  assert.equal(exact.entries.length, 2);
  assert.equal(exact.truncated, false);
  assert.equal(exact.truncatedReason, null);
});

test('extractTarGz 达到 maxEntries 返回已解包部分和 truncated', () => {
  const dir = tempDir();
  try {
    const tar = makeTar([
      { name: 'a.txt', data: 'a' },
      { name: 'b.txt', data: 'b' },
      { name: 'c.txt', data: 'c' },
    ]);
    const result = extractTarGz(tar, dir, { maxEntries: 2 });
    assert.deepEqual(result.files, ['a.txt', 'b.txt']);
    assert.equal(result.truncated, true);
    assert.equal(result.truncatedReason, 'entry-limit');
    assert.equal(result.error, null);
    assert.equal(fs.existsSync(path.join(dir, 'c.txt')), false);
    assert.equal(fs.readFileSync(path.join(dir, 'b.txt'), 'utf8'), 'b');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('listTar/extractTarGz 对截断的 tar 条目报可识别错误', () => {
  const header = tarHeader({ name: 'broken.bin', size: 1024 });
  const broken = Buffer.concat([header, Buffer.alloc(100, 1)]);
  const listed = listTar(broken);
  assert.deepEqual(listed.entries, []);
  assert.equal(listed.truncated, true);
  assert.equal(listed.truncatedReason, 'entry-truncated');
  assert.ok(listed.error.includes('越界'));

  const parent = tempDir();
  const dest = path.join(parent, 'nested-out');
  try {
    assert.throws(
      () => extractTarGz(broken, dest),
      (error) => error && error.code === 'SECAUDIT_TAR_TRUNCATED' && /越界/.test(error.message),
    );
    assert.equal(fs.existsSync(dest), false);
  } finally {
    fs.rmSync(parent, { recursive: true, force: true });
  }
});

test('inspectArchive 对 60k 条目 tgz 在 maxEntries 早停而不是全量遍历后再 slice', () => {
  const count = 60000;
  const poisonAt = 1000;
  const blocks = [];
  for (let i = 0; i < count; i += 1) {
    blocks.push(tarHeader({ name: 'f' + String(i).padStart(5, '0') + '.txt', size: i === poisonAt ? 0o77777777777 : 0 }));
  }
  blocks.push(Buffer.alloc(BLOCK), Buffer.alloc(BLOCK));
  const gz = zlib.gzipSync(Buffer.concat(blocks), { level: 1 });
  const started = performance.now();
  const result = inspectArchive(gz, 'many.tgz', { maxEntries: 1000 });
  const elapsed = performance.now() - started;

  assert.equal(result.format, 'gzip');
  assert.equal(result.entries.length, 1000);
  assert.equal(result.entries[999].name, 'f00999.txt');
  assert.equal(result.truncated, true);
  assert.equal(result.truncatedReason, 'entry-limit');
  assert.equal(result.risk.truncated, true);
  assert.equal(result.limits.maxEntries, 1000);
  assert.ok(result.notes.some((note) => note.includes('条目数超过上限')));
  assert.ok(elapsed < 1000, '早停检查不应超过 1s，实际 ' + elapsed.toFixed(1) + 'ms');
});

test('inspectArchive 默认 32MiB gzip 检查上限拒绝 64MiB 零包，且上限可配置', () => {
  const bomb = zlib.gzipSync(Buffer.alloc(64 * 1024 * 1024, 0x41), { level: 1 });
  const started = performance.now();
  const limited = inspectArchive(bomb, 'zero.tgz');
  const elapsed = performance.now() - started;
  assert.equal(limited.format, 'gzip');
  assert.deepEqual(limited.entries, []);
  assert.equal(limited.truncated, true);
  assert.equal(limited.truncatedReason, 'gzip-limit');
  assert.equal(limited.risk.truncated, true);
  assert.equal(limited.risk.huge, true);
  assert.equal(limited.limits.maxOutputBytes, 32 * 1024 * 1024);
  assert.ok(limited.notes.some((note) => note.includes('gzip') && note.includes('上限')));
  assert.ok(elapsed < 2000, 'gzip 上限应尽早失败，实际 ' + elapsed.toFixed(1) + 'ms');

  const smallTar = makeTar([{ name: 'a.txt', data: Buffer.alloc(4096, 0x42) }]);
  const small = zlib.gzipSync(smallTar);
  const overridden = inspectArchive(small, 'small.tgz', { maxOutputBytes: 4096 });
  assert.equal(overridden.truncatedReason, 'gzip-limit');
  const allowed = inspectArchive(small, 'small.tgz', { maxOutputBytes: 1024 * 1024 });
  assert.equal(allowed.truncated, false);
  assert.equal(allowed.entries.length, 1);
});

test('inspectArchive 按 ZIP 中央目录区分压缩后大小与解压后大小', () => {
  const zip = makeZipWithSizes('payload.bin', 20, 100);
  const result = inspectArchive(zip, 'sizes.zip');
  assert.equal(result.entries.length, 1);
  assert.equal(result.entries[0].compressedSize, 20);
  assert.equal(result.entries[0].size, 100);
  assert.equal(result.totals.bytes, 100);
  assert.equal(result.totals.ratio, 5);
});

test('analyzeBinary 1MiB ELF 的 512 个重叠节只算一次熵并快速返回', () => {
  const buffer = buildElfWithRanges({ count: 511, size: 0, overlap: true, fileSize: 1024 * 1024 });
  const firstData = Math.ceil((0x100 + 512 * 64) / 0x100) * 0x100;
  const sectionSize = buffer.length - firstData;
  // 先按实际节大小重写各节 size/offset，再填充高熵数据。
  for (let i = 1; i <= 511; i += 1) {
    const entry = 0x100 + i * 64;
    buffer.writeBigUInt64LE(BigInt(firstData), entry + 24);
    buffer.writeBigUInt64LE(BigInt(sectionSize), entry + 32);
  }
  fillPattern(buffer.subarray(firstData), 0, 0);

  const started = performance.now();
  const result = analyzeBinary(buffer);
  const elapsed = performance.now() - started;
  assert.equal(result.format, 'elf');
  assert.equal(result.sections.length, 511);
  assert.equal(result.sections[0].entropy, 8);
  assert.equal(result.sections[1].entropy, 0);
  assert.equal(result.sectionEntropy.computedSections, 1);
  assert.equal(result.sectionEntropy.overlapSections, 510);
  assert.equal(result.sectionEntropy.budgetSkippedSections, 0);
  assert.equal(result.sectionEntropy.usedBytes, sectionSize);
  assert.equal(result.sectionEntropy.truncated, true);
  assert.ok(result.notes.some((note) => note.includes('重叠')));
  assert.ok(elapsed < 500, '重叠节应立即跳过，实际 ' + elapsed.toFixed(1) + 'ms');
});

test('analyzeBinary PE 96 个重叠节同样跳过，正常非重叠节保留各自熵', () => {
  const overlappingPe = buildPeWithSections(96, 0x2000, 0x8000, 0x10000);
  const overlapResult = analyzeBinary(overlappingPe);
  assert.equal(overlapResult.format, 'pe');
  assert.equal(overlapResult.sectionEntropy.computedSections, 1);
  assert.equal(overlapResult.sectionEntropy.overlapSections, 95);
  assert.equal(overlapResult.sectionEntropy.truncated, true);
  assert.equal(overlapResult.sections[0].entropy, 8);
  assert.ok(overlapResult.notes.some((note) => note.includes('重叠')));

  const normalElf = buildElfWithRanges({ count: 2, size: 256, overlap: false });
  const normalResult = analyzeBinary(normalElf);
  assert.equal(normalResult.sections.length, 2);
  assert.equal(normalResult.sections[0].entropy, 8);
  assert.equal(normalResult.sections[1].entropy, 8);
  assert.equal(normalResult.sectionEntropy.computedSections, 2);
  assert.equal(normalResult.sectionEntropy.skippedSections, 0);
  assert.equal(normalResult.sectionEntropy.truncated, false);
});

test('analyzeBinary 节熵累计预算封顶并报告 skipped/truncated', () => {
  const buffer = buildElfWithRanges({ count: 4, size: 256, overlap: false });
  const result = analyzeBinary(buffer, { maxSectionEntropyBytes: 600 });
  assert.equal(result.sectionEntropy.budgetBytes, 600);
  assert.equal(result.sectionEntropy.usedBytes, 512);
  assert.equal(result.sectionEntropy.computedSections, 2);
  assert.equal(result.sectionEntropy.budgetSkippedSections, 2);
  assert.equal(result.sectionEntropy.skippedSections, 2);
  assert.equal(result.sectionEntropy.truncated, true);
  assert.equal(result.sections[0].entropy, 8);
  assert.equal(result.sections[1].entropy, 8);
  assert.equal(result.sections[2].entropy, 0);
  assert.ok(result.notes.some((note) => note.includes('预算')));
});
