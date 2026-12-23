import test from 'node:test';
import assert from 'node:assert/strict';

import { isTrustedHost, isPrivateHost, isNonRoutableHost, extractUrls } from '../lib/domains.js';
import { classifyPath } from '../lib/classify.js';
import { normalizeConfig, normalizeOptions } from '../lib/options.js';

test('可信域按点分隔后缀匹配', () => {
  assert.equal(isTrustedHost('api.github.com'), true);
  assert.equal(isTrustedHost('evil-github.com'), false);
  assert.equal(isTrustedHost('localhost'), true);
  assert.equal(isTrustedHost('10.1.2.3'), true);
  assert.equal(isPrivateHost('192.168.1.1'), true);
  assert.equal(isNonRoutableHost('example.com'), true);
  assert.equal(isNonRoutableHost('foo.test'), true);
});

test('extractUrls 去尾部标点并解析主机', () => {
  const found = extractUrls('see https://example.org/a, and wss://api.deepseek.com/ws.');
  assert.equal(found.length, 2);
  assert.equal(found[0].host, 'example.org');
  assert.equal(found[1].host, 'api.deepseek.com');
});

test('classifyPath 区分 manifest/lock/patch/media/code', () => {
  assert.equal(classifyPath('package.json').kind, 'manifest');
  assert.equal(classifyPath('package-lock.json').kind, 'lock');
  assert.equal(classifyPath('cordis.patch.yml').kind, 'patch');
  assert.equal(classifyPath('sound.wav').kind, 'media');
  assert.equal(classifyPath('lib/a.js').kind, 'code');
  assert.equal(classifyPath('.env').kind, 'env');
  assert.equal(classifyPath('.env.example').kind, 'env');
});

test('normalizeConfig 夹取非法值，normalizeOptions 接受工具参数', () => {
  const config = normalizeConfig({ gateTtlMinutes: 999, maxFiles: 1, keepScans: -5, workerThreads: 99, gateEnabled: 'yes' });
  assert.equal(config.gateTtlMinutes, 60);
  assert.equal(config.maxFiles, 50);
  assert.equal(config.keepScans, 10);
  assert.equal(config.workerThreads, 8);
  assert.equal(config.gateEnabled, true);
  const options = normalizeOptions(config, { target: 'x', skip: 'vendor, tmp', allowDomains: 'a.com,b.com', full: true });
  assert.deepEqual(options.skip, ['vendor', 'tmp']);
  assert.deepEqual(options.allowDomains, ['a.com', 'b.com']);
  assert.equal(options.full, true);
});
