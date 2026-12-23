import test from 'node:test';
import assert from 'node:assert/strict';
import zlib from 'node:zlib';

import { inspectArchive } from '../lib/archive.js';

const BLOCK = 512;

function zipEntryBytes(name, data) {
  return { name, data: data ? Buffer.from(data) : Buffer.alloc(0) };
}

function makeZip(entries, options = {}) {
  const localParts = [];
  const centralParts = [];
  let localOffset = 0;
  for (const raw of entries) {
    const entry = zipEntryBytes(raw.name, raw.data);
    const name = Buffer.from(entry.name, 'utf8');
    const data = entry.data;
    const flags = raw.flags || 0;
    const method = raw.method == null ? 0 : raw.method;

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(flags, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(0, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(0, 28);
    localParts.push(local, name, data);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(flags, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt32LE(0, 16);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(localOffset, 42);
    centralParts.push(central, name);

    localOffset += 30 + name.length + data.length;
  }
  const localBuf = Buffer.concat(localParts);
  const centralBuf = Buffer.concat(centralParts);

  if (options.zip64) {
    const recordOffset = localBuf.length + centralBuf.length;
    const zip64 = Buffer.alloc(56);
    zip64.writeUInt32LE(0x06064b50, 0);
    zip64.writeBigUInt64LE(44n, 4);
    zip64.writeUInt16LE(45, 12);
    zip64.writeUInt16LE(45, 14);
    zip64.writeUInt32LE(0, 16);
    zip64.writeUInt32LE(0, 20);
    zip64.writeBigUInt64LE(BigInt(entries.length), 24);
    zip64.writeBigUInt64LE(BigInt(entries.length), 32);
    zip64.writeBigUInt64LE(BigInt(centralBuf.length), 40);
    zip64.writeBigUInt64LE(BigInt(localBuf.length), 48);
    const locator = Buffer.alloc(20);
    locator.writeUInt32LE(0x07064b50, 0);
    locator.writeUInt32LE(0, 4);
    locator.writeBigUInt64LE(BigInt(recordOffset), 8);
    locator.writeUInt32LE(1, 16);
    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(0x06054b50, 0);
    eocd.writeUInt16LE(0, 4);
    eocd.writeUInt16LE(0, 6);
    eocd.writeUInt16LE(0xffff, 8);
    eocd.writeUInt16LE(0xffff, 10);
    eocd.writeUInt32LE(0xffffffff, 12);
    eocd.writeUInt32LE(0xffffffff, 16);
    eocd.writeUInt16LE(0, 20);
    return Buffer.concat([localBuf, centralBuf, zip64, locator, eocd]);
  }

  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(localBuf.length, 16);
  eocd.writeUInt16LE(0, 20);
  return Buffer.concat([localBuf, centralBuf, eocd]);
}

function octal(value, width) {
  return Math.max(0, Math.floor(value)).toString(8).padStart(width - 1, '0') + '\u0000';
}

function tarHeader(options = {}) {
  const header = Buffer.alloc(BLOCK, 0);
  header.write(options.name || '', 0, 100, 'utf8');
  header.write(octal(0o644, 8), 100, 8, 'latin1');
  header.write(octal(0, 12), 124, 12, 'latin1');
  header.write(octal(0, 12), 136, 12, 'latin1');
  header.write(octal(options.size || 0, 12), 124, 12, 'latin1');
  header.write(options.type || '0', 156, 1, 'latin1');
  header.write(options.linkTarget || '', 157, 100, 'utf8');
  header.write('ustar', 257, 6, 'latin1');
  header.write('00', 263, 2, 'latin1');
  return header;
}

function makeTar(items) {
  const blocks = [];
  for (const item of items) {
    const data = item.data ? Buffer.from(item.data) : Buffer.alloc(0);
    if (item.type === '5' || item.type === '2') {
      blocks.push(tarHeader({ name: item.name, size: 0, type: item.type, linkTarget: item.linkTarget || '' }));
      continue;
    }
    blocks.push(tarHeader({ name: item.name, size: data.length, type: item.type || '0' }));
    if (data.length) {
      blocks.push(data);
      const pad = (BLOCK - (data.length % BLOCK)) % BLOCK;
      if (pad) blocks.push(Buffer.alloc(pad));
    }
  }
  blocks.push(Buffer.alloc(BLOCK), Buffer.alloc(BLOCK));
  return Buffer.concat(blocks);
}

test('inspectArchive 解析 ZIP 中央目录并统计', () => {
  const zip = makeZip([
    { name: 'package/index.js', data: 'console.log(1)\n' },
    { name: 'assets/', data: '' },
    { name: 'docs/readme.md', data: 'hello' },
  ]);
  const result = inspectArchive(zip, 'demo.zip');
  assert.equal(result.format, 'zip');
  assert.equal(result.entries.length, 3);
  assert.deepEqual(result.entries[0], {
    name: 'package/index.js',
    size: 15,
    compressedSize: 15,
    encrypted: false,
    isDir: false,
  });
  assert.equal(result.entries[1].isDir, true);
  assert.equal(result.totals.files, 2);
  assert.equal(result.totals.bytes, 20);
  assert.equal(result.totals.ratio, 1);
  assert.deepEqual(result.risk.encrypted, false);
  assert.deepEqual(result.risk.pathTraversal, []);
  assert.deepEqual(result.risk.scripts, ['package/index.js']);
  assert.equal(result.risk.huge, false);
  assert.deepEqual(result.notes, []);
});

test('inspectArchive 识别 ZIP 加密位', () => {
  const zip = makeZip([{ name: 'secret.txt', data: 'ciphertext', flags: 1 }]);
  const result = inspectArchive(zip, 'secret.zip');
  assert.equal(result.format, 'zip');
  assert.equal(result.entries[0].encrypted, true);
  assert.equal(result.risk.encrypted, true);
  assert.ok(result.notes.some((note) => note.includes('加密')));
});

test('inspectArchive 标记路径穿越、嵌套可执行和脚本', () => {
  const zip = makeZip([
    { name: '../evil.js', data: 'x' },
    { name: '/abs/path.sh', data: 'x' },
    { name: 'C:\\Windows\\x.dll', data: 'x' },
    { name: 'bin/tool.exe', data: 'x' },
    { name: 'install/run.ps1', data: 'x' },
    { name: 'lib/app.js', data: 'x' },
  ]);
  const result = inspectArchive(zip, 'risk.zip');
  assert.deepEqual(result.risk.pathTraversal, ['../evil.js', '/abs/path.sh', 'C:\\Windows\\x.dll']);
  assert.deepEqual(result.risk.nestedExecutable, ['C:\\Windows\\x.dll', 'bin/tool.exe']);
  assert.deepEqual(result.risk.scripts, ['../evil.js', '/abs/path.sh', 'install/run.ps1', 'lib/app.js']);
  assert.ok(result.notes.some((note) => note.includes('可疑路径')));
  assert.ok(result.notes.some((note) => note.includes('嵌套可执行')));
});

test('inspectArchive 用 hugeBytes 判定超大解压体积', () => {
  const zip = makeZip([{ name: 'big.bin', data: Buffer.alloc(100, 7) }]);
  const normal = inspectArchive(zip, 'big.zip');
  assert.equal(normal.risk.huge, false);
  const smallLimit = inspectArchive(zip, 'big.zip', { hugeBytes: 10 });
  assert.equal(smallLimit.risk.huge, true);
  assert.ok(smallLimit.notes.some((note) => note.includes('体积异常')));
});

test('inspectArchive 对无法识别的数据返回 unknown', () => {
  const result = inspectArchive(Buffer.from('this is just text, not an archive'), 'mystery.zip');
  assert.equal(result.format, 'unknown');
  assert.deepEqual(result.entries, []);
  assert.deepEqual(result.totals, { files: 0, bytes: 0, ratio: 0 });
  assert.equal(result.risk.huge, false);
  assert.ok(result.notes[0].includes('不是可识别'));
});

test('inspectArchive 对截断的 ZIP 不抛异常', () => {
  const truncated = Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), Buffer.alloc(100, 1)]);
  const result = inspectArchive(truncated, 'broken.zip');
  assert.equal(result.format, 'zip');
  assert.deepEqual(result.entries, []);
  assert.ok(result.notes.some((note) => note.includes('中央目录')));
});

test('inspectArchive 对越界中央目录偏移给出提示', () => {
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(1, 8);
  eocd.writeUInt16LE(1, 10);
  eocd.writeUInt32LE(0, 12);
  eocd.writeUInt32LE(0x7fffffff, 16);
  const result = inspectArchive(eocd, 'weird.zip');
  assert.equal(result.format, 'zip');
  assert.deepEqual(result.entries, []);
  assert.ok(result.notes.some((note) => note.includes('偏移越界')));
});

test('inspectArchive 解析空 ZIP', () => {
  const empty = makeZip([]);
  const result = inspectArchive(empty, 'empty.zip');
  assert.equal(result.format, 'zip');
  assert.deepEqual(result.entries, []);
  assert.deepEqual(result.totals, { files: 0, bytes: 0, ratio: 0 });
  assert.deepEqual(result.notes, []);
});

test('inspectArchive 解析 ZIP64 中央目录', () => {
  const zip = makeZip([
    { name: 'a.txt', data: 'hello' },
    { name: 'b.txt', data: 'world' },
  ], { zip64: true });
  const result = inspectArchive(zip, 'big.zip');
  assert.equal(result.format, 'zip');
  assert.equal(result.entries.length, 2);
  assert.equal(result.totals.files, 2);
  assert.equal(result.totals.bytes, 10);
  assert.ok(result.notes.some((note) => note.includes('ZIP64')));
});

test('inspectArchive 列出 tar 条目', () => {
  const tar = makeTar([
    { name: 'pkg/a.txt', data: 'hello' },
    { type: '5', name: 'pkg/' },
    { type: '2', name: 'pkg/link', linkTarget: 'a.txt' },
    { name: '../evil.sh', data: 'x' },
  ]);
  const result = inspectArchive(tar, 'demo.tar');
  assert.equal(result.format, 'tar');
  assert.equal(result.entries.length, 4);
  assert.equal(result.entries[0].name, 'pkg/a.txt');
  assert.equal(result.entries[0].size, 5);
  assert.equal(result.entries[0].compressedSize, -1);
  assert.equal(result.entries[0].encrypted, false);
  assert.equal(result.entries[1].isDir, true);
  assert.equal(result.totals.files, 3);
  assert.equal(result.totals.bytes, 6);
  assert.equal(result.totals.ratio, 1);
  assert.deepEqual(result.risk.pathTraversal, ['../evil.sh']);
  assert.deepEqual(result.risk.scripts, ['../evil.sh']);
  assert.equal(result.risk.encrypted, false);
});

test('inspectArchive 列出 gzip 压缩的 tar', () => {
  const tar = makeTar([
    { name: 'pkg/big.txt', data: Buffer.alloc(4096, 0x42) },
    { name: 'pkg/small.txt', data: 'hi' },
  ]);
  const gz = zlib.gzipSync(tar);
  const result = inspectArchive(gz, 'demo.tar.gz');
  assert.equal(result.format, 'gzip');
  assert.deepEqual(result.entries.map((entry) => entry.name), ['pkg/big.txt', 'pkg/small.txt']);
  assert.equal(result.entries[0].size, 4096);
  assert.equal(result.entries[0].compressedSize, -1);
  assert.equal(result.totals.files, 2);
  assert.equal(result.totals.bytes, 4098);
  assert.ok(result.totals.ratio > 1);
});

test('inspectArchive 对非 tar 的 gzip 内容不抛异常', () => {
  const gz = zlib.gzipSync(Buffer.from('plain payload, not a tar'));
  const result = inspectArchive(gz, 'single.gz');
  assert.equal(result.format, 'gzip');
  assert.deepEqual(result.entries, []);
  assert.deepEqual(result.totals, { files: 0, bytes: 0, ratio: 0 });
});

test('inspectArchive 对 gzip 解压失败给出 notes', () => {
  const broken = Buffer.concat([Buffer.from([0x1f, 0x8b]), Buffer.alloc(64, 0x11)]);
  const result = inspectArchive(broken, 'broken.gz');
  assert.equal(result.format, 'gzip');
  assert.deepEqual(result.entries, []);
  assert.ok(result.notes.some((note) => note.includes('gzip')));
});
