import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

import { extractTarGz, listTar, resolveExtractRoot, safeRel } from '../lib/extract.js';

const BLOCK = 512;

function octal(value, width) {
  return Math.max(0, Math.floor(value)).toString(8).padStart(width - 1, '0') + '\u0000';
}

function fixChecksum(header) {
  header.write('        ', 148, 8, 'latin1');
  let sum = 0;
  for (let i = 0; i < BLOCK; i += 1) sum += header[i];
  header.write(sum.toString(8).padStart(6, '0'), 148, 6, 'latin1');
  header[154] = 0;
  header[155] = 32;
}

function tarHeader(options = {}) {
  const header = Buffer.alloc(BLOCK, 0);
  header.write(options.name || '', 0, 100, 'utf8');
  header.write(octal(options.mode == null ? 0o644 : options.mode, 8), 100, 8, 'latin1');
  header.write(octal(0, 8), 108, 8, 'latin1');
  header.write(octal(0, 8), 116, 8, 'latin1');
  header.write(octal(options.size || 0, 12), 124, 12, 'latin1');
  header.write(octal(options.mtime == null ? 1700000000 : options.mtime, 12), 136, 12, 'latin1');
  header.write('        ', 148, 8, 'latin1');
  header.write(options.type || '0', 156, 1, 'latin1');
  header.write(options.linkTarget || '', 157, 100, 'utf8');
  header.write('ustar', 257, 6, 'latin1');
  header.write('00', 263, 2, 'latin1');
  fixChecksum(header);
  return header;
}

function padBlock(buffer) {
  const pad = (BLOCK - (buffer.length % BLOCK)) % BLOCK;
  return pad ? Buffer.concat([buffer, Buffer.alloc(pad)]) : buffer;
}

/** 把 raw 块按顺序拼成 tar，末尾补两个空块。 */
function packTar(blocks) {
  return Buffer.concat([...blocks, Buffer.alloc(BLOCK), Buffer.alloc(BLOCK)]);
}

function fileBlocks(name, data, options = {}) {
  const payload = Buffer.from(data);
  return [tarHeader({ name, size: payload.length, ...options }), padBlock(payload)];
}

function makeTar(items) {
  const blocks = [];
  for (const item of items) {
    if (item.type === '5') {
      blocks.push(tarHeader({ name: item.name, size: 0, type: '5', mode: item.mode == null ? 0o755 : item.mode }));
      continue;
    }
    if (item.type === '2' || item.type === '1') {
      blocks.push(tarHeader({ name: item.name, size: 0, type: item.type, linkTarget: item.linkTarget || '' }));
      continue;
    }
    blocks.push(...fileBlocks(item.name, item.data, { mtime: item.mtime }));
  }
  return packTar(blocks);
}

function metaBlocks(type, text) {
  const payload = Buffer.from(text);
  return [tarHeader({ name: '././@Meta', size: payload.length, type }), padBlock(payload)];
}

function tempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'secaudit-extract-test-'));
}

function cleanup(dir) {
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* ignore */ }
}

test('safeRel 接受合法相对路径并规范化', () => {
  assert.equal(safeRel('a/b.txt'), 'a/b.txt');
  assert.equal(safeRel('a\\b.txt'), 'a/b.txt');
  assert.equal(safeRel('./x/y'), 'x/y');
  assert.equal(safeRel('././x'), 'x');
  assert.equal(safeRel('a/./b'), 'a/b');
  assert.equal(safeRel('package/'), 'package');
  assert.equal(safeRel('a/'), 'a');
  assert.equal(safeRel('...'), '...');
  assert.equal(safeRel(null), '');
});

test('safeRel 拒绝穿越、绝对路径、盘符和空段', () => {
  assert.equal(safeRel('../x'), '');
  assert.equal(safeRel('a/../b'), '');
  assert.equal(safeRel('a/b/../../../c'), '');
  assert.equal(safeRel('..'), '');
  assert.equal(safeRel('/etc/passwd'), '');
  assert.equal(safeRel('//server/share/x'), '');
  assert.equal(safeRel('\\\\server\\share\\x'), '');
  assert.equal(safeRel('C:\\Windows\\system32'), '');
  assert.equal(safeRel('c:/x'), '');
  assert.equal(safeRel('a//b'), '');
  assert.equal(safeRel('a:b'), '');
  assert.equal(safeRel(''), '');
  assert.equal(safeRel('.'), '');
});

test('listTar 解析普通文件、目录和链接', () => {
  const tar = makeTar([
    { type: '5', name: 'package/' },
    { name: 'package/index.js', data: 'console.log(1)\n' },
    { type: '2', name: 'package/link', linkTarget: 'index.js' },
    { type: '1', name: 'package/hard', linkTarget: 'index.js' },
  ]);
  const result = listTar(tar);
  assert.equal(result.format, 'tar');
  assert.equal(result.entries.length, 4);

  const dir = result.entries.find((entry) => entry.name === 'package/');
  assert.equal(dir.type, 'dir');
  assert.equal(dir.size, 0);

  const file = result.entries.find((entry) => entry.name === 'package/index.js');
  assert.equal(file.type, 'file');
  assert.equal(file.size, 15);
  assert.equal(file.mode, 0o644);
  assert.equal(file.mtime, 1700000000);
  assert.equal(file.linkTarget, '');

  const link = result.entries.find((entry) => entry.name === 'package/link');
  assert.equal(link.type, 'symlink');
  assert.equal(link.linkTarget, 'index.js');
  assert.equal(result.links.length, 2);
  assert.deepEqual(result.links[0], { name: 'package/link', target: 'index.js', type: 'symlink' });
});

test('listTar 支持 GNU longname（type L）', () => {
  const longName = 'deep/'.repeat(20) + 'file.txt';
  assert.ok(longName.length > 100);
  const payload = Buffer.from(longName + '\u0000');
  const blocks = [
    tarHeader({ name: '././@LongLink', size: payload.length, type: 'L' }),
    padBlock(payload),
    ...fileBlocks('truncated', 'x'),
  ];
  const result = listTar(packTar(blocks));
  assert.equal(result.entries.length, 1);
  assert.equal(result.entries[0].name, longName);
});

function paxRecord(body) {
  let total = body.length + 2;
  while (String(total).length + 1 + body.length !== total) {
    total = String(total).length + 1 + body.length;
  }
  return String(total) + ' ' + body;
}

test('listTar 支持 pax path（type x）', () => {
  const record = paxRecord('path=pax/inside.txt\n');
  assert.equal(record, '23 path=pax/inside.txt\n');
  assert.equal(Buffer.byteLength(record), 23);
  const blocks = [...metaBlocks('x', record), ...fileBlocks('ignored.txt', 'ok')];
  const result = listTar(packTar(blocks));
  assert.equal(result.entries.length, 1);
  assert.equal(result.entries[0].name, 'pax/inside.txt');
});

test('listTar 支持 base-256 size', () => {
  const data = Buffer.alloc(700, 0x41);
  const header = tarHeader({ name: 'big.bin', size: 0 });
  for (let i = 124; i < 136; i += 1) header[i] = 0;
  header[124] = 0x80;
  header[135] = 700 & 0xff;
  header[134] = (700 >> 8) & 0xff;
  fixChecksum(header);
  const tar = packTar([header, padBlock(data)]);
  const result = listTar(tar);
  assert.equal(result.entries.length, 1);
  assert.equal(result.entries[0].name, 'big.bin');
  assert.equal(result.entries[0].size, 700);
});

test('listTar 支持 gzip 压缩的 tar', () => {
  const tar = makeTar([{ name: 'a.txt', data: 'hello' }]);
  const gz = zlib.gzipSync(tar);
  const result = listTar(gz);
  assert.equal(result.format, 'gzip');
  assert.equal(result.entries.length, 1);
  assert.equal(result.entries[0].name, 'a.txt');
  assert.equal(result.entries[0].size, 5);
});

test('listTar 对垃圾数据不抛异常', () => {
  const result = listTar(Buffer.from('this is definitely not a tar archive'));
  assert.equal(result.format, 'tar');
  assert.deepEqual(result.entries, []);
  assert.deepEqual(result.links, []);

  const weird = zlib.gzipSync(Buffer.from('plain text, not tar'));
  const gz = listTar(weird);
  assert.equal(gz.format, 'gzip');
  assert.deepEqual(gz.entries, []);
});

test('extractTarGz 只在磁盘写普通文件并记录链接', () => {
  const dir = tempDir();
  try {
    const tar = makeTar([
      { type: '5', name: 'pkg/' },
      { name: 'pkg/a.txt', data: 'hello' },
      { name: 'pkg/nested/b.txt', data: 'world!' },
      { type: '2', name: 'pkg/link', linkTarget: '../etc/passwd' },
    ]);
    const result = extractTarGz(tar, dir);
    assert.deepEqual(result.files, ['pkg/a.txt', 'pkg/nested/b.txt']);
    assert.equal(result.bytes, 11);
    assert.equal(result.links.length, 1);
    assert.equal(result.links[0].type, 'symlink');
    assert.equal(result.links[0].target, '../etc/passwd');
    assert.equal(fs.readFileSync(path.join(dir, 'pkg', 'a.txt'), 'utf8'), 'hello');
    assert.equal(fs.readFileSync(path.join(dir, 'pkg', 'nested', 'b.txt'), 'utf8'), 'world!');
    assert.ok(!fs.existsSync(path.join(dir, 'pkg', 'link')));
  } finally {
    cleanup(dir);
  }
});

test('extractTarGz 拒绝路径穿越和绝对路径', () => {
  const dir = tempDir();
  const outside = 'evil-' + process.pid + '.txt';
  try {
    const tar = makeTar([
      { name: '../' + outside, data: 'pwn' },
      { name: '/abs/path.txt', data: 'pwn' },
      { name: 'C:\\Windows\\pwn.txt', data: 'pwn' },
      { name: 'ok.txt', data: 'fine' },
    ]);
    const result = extractTarGz(tar, dir);
    assert.deepEqual(result.files, ['ok.txt']);
    assert.equal(result.bytes, 4);
    assert.ok(!fs.existsSync(path.join(dir, '..', outside)));
    assert.ok(!fs.existsSync(path.join(dir, 'abs')));
    assert.equal(fs.readFileSync(path.join(dir, 'ok.txt'), 'utf8'), 'fine');
    // listTar 仍然原样列出恶意路径，供报告展示
    const listed = listTar(tar).entries.map((entry) => entry.name);
    assert.ok(listed.includes('../' + outside));
    assert.ok(listed.includes('/abs/path.txt'));
  } finally {
    cleanup(dir);
  }
});

test('extractTarGz 超限时抛错并清理已写文件', () => {
  const dir = tempDir();
  try {
    const tar = makeTar([
      { name: 'a.bin', data: Buffer.alloc(32, 1) },
      { name: 'b.bin', data: Buffer.alloc(32, 2) },
    ]);
    assert.throws(() => extractTarGz(tar, dir, { maxBytes: 10 }), /超过上限/);
    assert.deepEqual(fs.readdirSync(dir), []);

    assert.throws(() => extractTarGz(tar, dir, { maxFiles: 1 }), /文件数超过上限/);
    assert.deepEqual(fs.readdirSync(dir), []);

    const missing = path.join(dir, 'should-not-exist');
    assert.throws(() => extractTarGz(tar, missing, { maxBytes: 10 }), /超过上限/);
    assert.ok(!fs.existsSync(missing));
  } finally {
    cleanup(dir);
  }
});

test('extractTarGz gzip 解压上限生效', () => {
  const dir = tempDir();
  try {
    const gz = zlib.gzipSync(Buffer.alloc(4096, 0x41));
    assert.throws(() => extractTarGz(gz, dir, { maxOutputBytes: 100 }), /gzip 解压失败/);
    assert.deepEqual(fs.readdirSync(dir), []);
  } finally {
    cleanup(dir);
  }
});

test('extractTarGz 创建目录并支持 gzip 输入', () => {
  const dir = tempDir();
  try {
    const tar = makeTar([
      { type: '5', name: 'empty/deep/' },
      { name: 'empty/deep/file.txt', data: 'x' },
    ]);
    const result = extractTarGz(zlib.gzipSync(tar), dir);
    assert.deepEqual(result.files, ['empty/deep/file.txt']);
    assert.ok(fs.statSync(path.join(dir, 'empty', 'deep')).isDirectory());
    assert.equal(fs.readFileSync(path.join(dir, 'empty', 'deep', 'file.txt'), 'utf8'), 'x');
  } finally {
    cleanup(dir);
  }
});

test('extractTarGz 处理空 tar', () => {
  const dir = tempDir();
  try {
    const result = extractTarGz(packTar([]), dir);
    assert.deepEqual(result.files, []);
    assert.deepEqual(result.links, []);
    assert.equal(result.bytes, 0);
  } finally {
    cleanup(dir);
  }
});

test('resolveExtractRoot 识别单层顶层目录', () => {
  const dir = tempDir();
  try {
    fs.mkdirSync(path.join(dir, 'owner-repo-sha'));
    fs.writeFileSync(path.join(dir, 'owner-repo-sha', 'package.json'), '{}');
    assert.equal(resolveExtractRoot(dir), path.join(dir, 'owner-repo-sha'));

    fs.mkdirSync(path.join(dir, 'second'));
    assert.equal(resolveExtractRoot(dir), dir);

    const flat = tempDir();
    try {
      fs.writeFileSync(path.join(flat, 'index.js'), '');
      assert.equal(resolveExtractRoot(flat), flat);
    } finally {
      cleanup(flat);
    }

    assert.equal(resolveExtractRoot(path.join(dir, 'nope')), path.join(dir, 'nope'));
  } finally {
    cleanup(dir);
  }
});
