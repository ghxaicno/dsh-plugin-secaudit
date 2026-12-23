import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

process.env.DSH_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'secaudit-allow-home-'));
const {
  evaluateAllowlist, targetKeys, addAllowEntry, removeAllowEntry, loadAllowlist,
} = await import('../lib/allowlist.js');

const spec = { kind: 'npm', pkg: 'demo', version: '1.0.0' };
const fingerprint = { sha256: 'a'.repeat(64), sha512: 'sha512-demo' };
const DAY = 24 * 60 * 60 * 1000;
const HARD = [{ ruleId: 'dsh.patch-js', title: '!!js', file: 'cordis.patch.yml' }];

function tempFile() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secaudit-allow-'));
  return path.join(dir, 'allow.json');
}

function entry(extra = {}) {
  return {
    match: 'npm:demo@1.0.0',
    sha256: 'a'.repeat(64),
    reason: '人工审过',
    addedAt: '2026-01-01T00:00:00.000Z',
    expiresAt: '2099-01-01T00:00:00.000Z',
    ...extra,
  };
}

function evaluate(entries, now, findings = []) {
  return evaluateAllowlist({
    allowlist: { entries },
    spec, origin: { meta: { version: '1.0.0' } }, scan: {}, findings, fingerprint, now,
  });
}

test('targetKeys 生成 npm/github/local 键（2.1 兼容）', () => {
  assert.deepEqual(targetKeys(spec, { meta: { version: '1.0.0' } }), ['npm:demo@1.0.0']);
  assert.deepEqual(targetKeys({ kind: 'local', dir: 'C:\\Plugins\\Demo\\' }, {}), ['local:c:/plugins/demo']);
  assert.deepEqual(
    targetKeys({ kind: 'github', repo: 'owner/repo', ref: 'main' }, { meta: { commit: 'abc123' } }),
    ['github:owner/repo@abc123'],
  );
});

test('哈希不匹配不命中', () => {
  const allowlist = { entries: [{ match: 'npm:demo@1.0.0', sha256: 'other', reason: 'x', expiresAt: '2099-01-01T00:00:00Z' }] };
  const result = evaluateAllowlist({ allowlist, spec, origin: { meta: {} }, scan: {}, findings: [], fingerprint });
  assert.equal(result.matched, false);
  assert.equal(result.hashMismatch, true);
});

test('命中且绑哈希：weak=false；2.1 格式条目可直接读取', () => {
  const file = tempFile();
  fs.writeFileSync(file, JSON.stringify({
    entries: [{ match: 'npm:demo@1.0.0', sha256: fingerprint.sha256, reason: '旧的 2.1 条目', expiresAt: '2099-01-01T00:00:00Z' }],
  }), 'utf8');
  const allowlist = loadAllowlist(file);
  assert.equal(allowlist.error, null);
  const result = evaluateAllowlist({ allowlist, spec, origin: { meta: {} }, scan: {}, findings: [], fingerprint });
  assert.equal(result.matched, true);
  assert.equal(result.weak, false);
  assert.equal(result.expiresAt, '2099-01-01T00:00:00.000Z');
});

test('过期条目不命中', () => {
  const allowlist = { entries: [{ match: 'npm:demo@1.0.0', expiresAt: '2000-01-01T00:00:00Z' }] };
  const result = evaluateAllowlist({ allowlist, spec, origin: { meta: {} }, scan: {}, findings: [], fingerprint });
  assert.equal(result.matched, false);
});

test('非法 expiresAt 直接判不匹配，不能当成永不过期', () => {
  const result = evaluate([entry({ expiresAt: 'not-a-date', acceptHard: false })], Date.parse('2026-01-02T00:00:00Z'));
  assert.equal(result.matched, false);
  assert.equal(result.invalidExpiry, true);
});

test('acceptHard 缺哈希/到期/原因/addedAt 时给出拒绝原因', () => {
  const noFields = evaluate([{ match: 'npm:demo@1.0.0', acceptHard: true }], Date.now(), HARD);
  assert.equal(noFields.hardOverridden, false);
  assert.match(noFields.acceptHardRejectReason, /sha256|sha512/);

  const noExpiry = evaluate([entry({ expiresAt: undefined, acceptHard: true })], Date.now(), HARD);
  assert.equal(noExpiry.hardOverridden, false);
  assert.match(noExpiry.acceptHardRejectReason, /expiresAt/);

  const noReason = evaluate([entry({ reason: '', acceptHard: true })], Date.now(), HARD);
  assert.equal(noReason.hardOverridden, false);
  assert.match(noReason.acceptHardRejectReason, /reason/);

  const noAdded = evaluate([entry({ addedAt: undefined, acceptHard: true })], Date.now(), HARD);
  assert.equal(noAdded.hardOverridden, false);
  assert.match(noAdded.acceptHardRejectReason, /addedAt/);
});

test('acceptHard 的 7 天上限固定从 addedAt 计算，不随评估时间滑动', () => {
  const added = Date.parse('2026-01-01T00:00:00.000Z');
  const expires = '2026-02-01T00:00:00.000Z';
  const beforeCap = evaluate([entry({ addedAt: new Date(added).toISOString(), expiresAt: expires, acceptHard: true })], added + 6 * DAY, HARD);
  assert.equal(beforeCap.matched, true);
  assert.equal(beforeCap.hardOverridden, true);
  assert.equal(beforeCap.expiresAt, new Date(added + 7 * DAY).toISOString());

  const afterCap = evaluate([entry({ addedAt: new Date(added).toISOString(), expiresAt: expires, acceptHard: true })], added + 8 * DAY, HARD);
  assert.equal(afterCap.matched, true, '原始 expiresAt 还没到，但覆盖已失效');
  assert.equal(afterCap.hardOverridden, false);
  assert.match(afterCap.acceptHardRejectReason, /7 天上限/);
});

test('addAllowEntry 校验日期、拒绝无效硬覆盖，并把 acceptHard 到期时间夹到 addedAt+7天', () => {
  const file = tempFile();
  assert.throws(() => addAllowEntry({ match: 'npm:demo@1.0.0', expiresAt: 'bad-date' }, file), /ISO|合法时间/);
  assert.throws(() => addAllowEntry({ match: 'npm:demo@1.0.0', acceptHard: true, reason: 'x', expiresAt: '2099-01-01T00:00:00Z' }, file), /sha256|sha512/);
  assert.throws(() => addAllowEntry({ match: 'npm:demo@1.0.0', acceptHard: true, reason: 'x', sha256: 'a'.repeat(64), expiresAt: '2000-01-01T00:00:00Z' }, file), /晚于当前时间/);

  const before = Date.now();
  const entries = addAllowEntry({
    match: 'npm:demo@1.0.0', reason: '人工接受', sha256: 'a'.repeat(64),
    expiresAt: '2099-01-01T00:00:00Z', acceptHard: true,
  }, file);
  const saved = entries[0];
  const addedAt = Date.parse(saved.addedAt);
  assert.ok(addedAt >= before && addedAt <= Date.now() + 1000);
  assert.equal(Date.parse(saved.expiresAt), addedAt + 7 * DAY, '写盘时固化 7 天上限');
  const ok = evaluateAllowlist({
    allowlist: loadAllowlist(file), spec, origin: { meta: {} }, scan: {}, findings: HARD, fingerprint, now: Date.now(),
  });
  assert.equal(ok.hardOverridden, true);
});

test('更新同 match 条目不会刷新 addedAt，也不能延长 acceptHard 上限', () => {
  const file = tempFile();
  const added = Date.now() - 2 * DAY;
  const legacy = [{
    match: 'npm:demo@1.0.0', reason: '旧同意', sha256: 'a'.repeat(64), acceptHard: true,
    addedAt: new Date(added).toISOString(), expiresAt: new Date(added + 30 * DAY).toISOString(),
  }];
  fs.writeFileSync(file, JSON.stringify({ entries: legacy }), 'utf8');
  const entries = addAllowEntry({
    match: 'npm:demo@1.0.0', reason: '更新备注', expiresAt: new Date(Date.now() + 60 * DAY).toISOString(), acceptHard: true,
  }, file);
  assert.equal(Date.parse(entries[0].addedAt), added, 'addedAt 应保留原值');
  assert.equal(Date.parse(entries[0].expiresAt), added + 7 * DAY);
  const result = evaluateAllowlist({ allowlist: { entries }, spec, origin: { meta: {} }, scan: {}, findings: HARD, fingerprint, now: Date.now() });
  assert.equal(result.hardOverridden, true);
  assert.equal(result.expiresAt, new Date(added + 7 * DAY).toISOString());
});

test('removeAllowEntry 按索引删除，写操作只动临时文件', () => {
  const file = tempFile();
  addAllowEntry({ match: 'npm:demo@1.0.0', reason: 'a' }, file);
  addAllowEntry({ match: 'npm:other@2.0.0', reason: 'b' }, file);
  assert.equal(loadAllowlist(file).entries.length, 2);
  const left = removeAllowEntry(0, file);
  assert.deepEqual(left.map((item) => item.match), ['npm:other@2.0.0']);
  assert.equal(loadAllowlist(file).entries.length, 1);
});
