import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';

import {
  identityFromScan, identityFromInstallTarget, isSelfTarget, parseNpmSpec,
  normalizeRegistry, DEFAULT_NPM_REGISTRY, exactVersion,
} from '../lib/identity.js';

const SHA = '0123456789abcdef0123456789abcdef01234567';

test('parseNpmSpec/normalizeRegistry/exactVersion 只接受可精确绑定的输入', () => {
  assert.deepEqual(parseNpmSpec('npm:@Scope/Demo@1.2.3'), { pkg: '@scope/demo', version: '1.2.3' });
  assert.deepEqual(parseNpmSpec('demo'), { pkg: 'demo', version: null });
  assert.equal(parseNpmSpec('demo@latest').version, 'latest');
  assert.equal(parseNpmSpec('demo@^1.2.3').version, '^1.2.3');
  assert.equal(parseNpmSpec('owner/repo'), null);
  assert.equal(exactVersion('v1.2.3-beta.1'), '1.2.3-beta.1');
  assert.equal(exactVersion('latest'), null);
  assert.equal(exactVersion('^1.2.3'), null);
  assert.equal(normalizeRegistry(''), DEFAULT_NPM_REGISTRY);
  assert.equal(normalizeRegistry('registry.npmjs.org/'), 'https://registry.npmjs.org');
  assert.equal(normalizeRegistry('https://registry.npmmirror.com/'), 'https://registry.npmmirror.com');
  assert.equal(normalizeRegistry('ftp://example.com'), null);
});

test('本地身份：显式路径、file URL 与扫描 local spec 使用同一 key 并解析真实路径', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'secaudit-id-'));
  fs.writeFileSync(path.join(root, 'package.json'), '{"name":"id-demo"}');
  const scan = identityFromScan({ kind: 'local', dir: root, label: root }, { meta: {} });
  assert.equal(scan.pinned, true);
  const byPath = identityFromInstallTarget(root);
  const byFileUrl = identityFromInstallTarget(pathToFileURL(root).href);
  assert.equal(byPath.key, scan.key);
  assert.equal(byFileUrl.key, scan.key);
  assert.equal(byPath.dir, fs.realpathSync(root));
  assert.equal(identityFromInstallTarget(path.join(root, 'missing')).pinned, false);
});

test('npm 身份：扫描使用解析版本，安装必须同包同精确版本同 registry', () => {
  const spec = { kind: 'npm', pkg: 'Demo', version: null, label: 'demo' };
  const scan = identityFromScan(spec, { meta: { version: '2.1.0', integrity: 'sha512-x', tarball: 'https://registry.npmjs.org/demo/-/demo-2.1.0.tgz' } });
  assert.equal(scan.pinned, true);
  assert.equal(scan.version, '2.1.0');
  assert.match(scan.key, /npm:https:\/\/registry\.npmjs\.org::demo@2\.1\.0$/);
  assert.equal(identityFromInstallTarget('demo@2.1.0').key, scan.key);
  assert.equal(identityFromInstallTarget('npm:demo@2.1.0').key, scan.key);
  assert.equal(identityFromInstallTarget('demo@2.1.0', { registry: 'https://registry.npmjs.org/' }).key, scan.key);
  assert.notEqual(identityFromInstallTarget('demo@2.1.0', { registry: 'https://registry.npmmirror.com' }).key, scan.key);
  assert.equal(identityFromInstallTarget('demo').pinned, false);
  assert.equal(identityFromInstallTarget('demo@latest').pinned, false);
  assert.equal(identityFromScan(spec, { meta: { version: 'latest' } }).pinned, false);
});

test('GitHub 身份：按完整 commit 绑定，分支名不可解析为可安装身份', () => {
  const spec = { kind: 'github', repo: 'Owner/Repo', ref: 'main', subdir: null, label: 'Owner/Repo' };
  const scan = identityFromScan(spec, { meta: { commit: SHA } });
  assert.equal(scan.pinned, true);
  assert.match(scan.key, /^github:owner\/repo@0123456789abcdef0123456789abcdef01234567$/);
  assert.equal(identityFromInstallTarget('https://github.com/owner/repo/tree/' + SHA).key, scan.key);
  assert.equal(identityFromInstallTarget('owner/repo#' + SHA).key, scan.key);
  assert.equal(identityFromInstallTarget('https://github.com/owner/repo/tree/main').pinned, false);
  assert.equal(identityFromScan(spec, { meta: {} }).pinned, false);
  const sub = identityFromScan({ ...spec, subdir: 'packages/plugin' }, { meta: { commit: SHA } });
  assert.match(sub.key, /#packages\/plugin$/);
  assert.equal(identityFromInstallTarget('https://github.com/owner/repo/tree/' + SHA).key, scan.key, 'subdir 不同不能共用票据');
});

test('自装豁免只认精确 @ugoiaxnuhc/dsh-plugin-secaudit 或当前包根', () => {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  assert.equal(isSelfTarget('@ugoiaxnuhc/dsh-plugin-secaudit'), true);
  assert.equal(isSelfTarget('npm:@ugoiaxnuhc/dsh-plugin-secaudit'), true);
  assert.equal(isSelfTarget(root), true);
  assert.equal(isSelfTarget('secaudit'), false);
  assert.equal(isSelfTarget('@local/secaudit'), false);
  assert.equal(isSelfTarget('@evil/secaudit'), false);
  assert.equal(isSelfTarget('https://github.com/evil/secaudit'), false);
  assert.equal(isSelfTarget('@ugoiaxnuhc/dsh-plugin-secaudit@1.0.0'), false);
});
