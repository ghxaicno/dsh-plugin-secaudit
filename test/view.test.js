/**
 * secaudit 本地审查台页面（lib/view.js）测试。
 * 只验证服务端渲染出的 HTML 骨架：内联资源、nonce、无外部资源、无 innerHTML 拼数据、API 路径与主要文案。
 */
import test from 'node:test';
import assert from 'node:assert/strict';

import { renderViewHtml } from '../lib/view.js';
import { ENGINE_VERSION } from '../lib/const.js';

test('renderViewHtml 返回完整的 HTML 文档', () => {
  const html = renderViewHtml({ nonce: 'abc' });
  assert.equal(typeof html, 'string');
  assert.ok(html.length > 2000, '页面太短，可能没有内联样式/脚本');
  assert.ok(html.startsWith('<!DOCTYPE html>'));
  assert.ok(html.includes('<html lang="zh-CN">'));
  assert.ok(html.includes('</html>'));
});

test('包含中文标题「安全审查台」', () => {
  const html = renderViewHtml({ nonce: 'abc' });
  assert.ok(html.includes('安全审查台'));
});

test('包含本地审查台 API 路径', () => {
  const html = renderViewHtml({ nonce: 'abc' });
  const paths = [
    '/local-secaudit/api/scans',
    '/local-secaudit/api/scan',
    '/local-secaudit/api/job',
    '/local-secaudit/api/allowlist',
    '/local-secaudit/api/config',
    '/local-secaudit/api/status',
  ];
  for (const path of paths) {
    assert.ok(html.includes(path), '缺少 API 路径：' + path);
  }
});

test('不引用任何外部资源', () => {
  const html = renderViewHtml({ nonce: 'abc' });
  assert.equal(html.includes('http://'), false);
  assert.equal(html.includes('https://'), false);
  assert.equal(html.includes('<link'), false);
  assert.equal(html.includes(' src='), false);
});

test('nonce 会加到 script 和 style 标签上', () => {
  const html = renderViewHtml({ nonce: 'abc' });
  assert.ok(html.includes('<script nonce="abc">'));
  assert.ok(html.includes('<style nonce="abc">'));
  assert.equal((html.match(/<script/g) || []).length, 1);
  assert.equal((html.match(/<style/g) || []).length, 1);
});

test('nonce 为空时不带 nonce 属性', () => {
  const html = renderViewHtml({});
  assert.equal(html.includes('nonce='), false);
  assert.ok(html.includes('<script>'));
  assert.ok(html.includes('<style>'));
});

test('传入 version 会渲染到页面顶部', () => {
  const html = renderViewHtml({ nonce: 'abc', version: '9.9.9-test' });
  assert.ok(html.includes('9.9.9-test'));
});

test('未传 version 时用引擎版本兜底', () => {
  const html = renderViewHtml({});
  assert.ok(html.includes(ENGINE_VERSION));
});

test('页面数据渲染不使用 innerHTML', () => {
  const html = renderViewHtml({ nonce: 'abc' });
  assert.equal(html.includes('innerHTML'), false);
  assert.equal(html.includes('.innerHTML ='), false);
});

test('所有 fetch 使用 same-origin 凭据', () => {
  const html = renderViewHtml({ nonce: 'abc' });
  assert.ok(html.includes("credentials: 'same-origin'"));
});

test('包含主要功能文案与 hash 路由', () => {
  const html = renderViewHtml({ nonce: 'abc' });
  const texts = [
    '概览',
    '历史',
    '白名单',
    '设置',
    '五问五答',
    '复制摘要',
    '重新扫描',
    '还没有扫描记录，在对话里说『审一下 xxx』',
    '#tab=allowlist',
    '#tab=settings',
    '#scan=',
  ];
  for (const text of texts) {
    assert.ok(html.includes(text), '缺少文案或路由：' + text);
  }
});

test('nonce 与 version 会被 HTML 转义', () => {
  const html = renderViewHtml({ nonce: 'a"b', version: '<x>' });
  assert.equal(html.includes('nonce="a"b"'), false);
  assert.ok(html.includes('&quot;'));
  assert.ok(html.includes('&lt;x&gt;'));
});
