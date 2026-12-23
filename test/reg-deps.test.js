import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { LIMITS } from '../lib/const.js';
import { fetchBuffer, fetchJson } from '../lib/fetch.js';
import { auditDependencies, clearDependencyCache } from '../lib/deps.js';

const QUERY = 'https://api.osv.dev/v1/querybatch';
const DETAIL = 'https://api.osv.dev/v1/vulns/';
const NPM = 'https://registry.npmjs.org/-/npm/v1/security/advisories/bulk';

function responseJson(value, status = 200) {
  return new Response(JSON.stringify(value), { status, headers: { 'content-type': 'application/json' } });
}

function makeFetch(routes) {
  const calls = [];
  const impl = async (url, init = {}) => {
    const href = String(url);
    const body = init.body && typeof init.body === 'string' ? JSON.parse(init.body) : undefined;
    calls.push({ url: href, method: init.method || 'GET', body, signal: init.signal });
    for (const [prefix, handler] of routes) {
      if (href.startsWith(prefix)) return handler(href, init, body, calls.length - 1);
    }
    return new Response('not found', { status: 404, statusText: 'Not Found' });
  };
  impl.calls = calls;
  return impl;
}

function manifestOf(deps) {
  return { runtimeDeps: deps };
}

function tempRoot(files = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'secaudit-deps-'));
  for (const [rel, text] of Object.entries(files)) {
    const file = path.join(root, rel.split('/').join(path.sep));
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, text, 'utf8');
  }
  return root;
}

test.afterEach(() => {
  clearDependencyCache();
});

test('querybatch 只给 id 时按唯一 id 补详情，并从 database_specific / CVSS 得到严重度', async () => {
  const details = {
    'GHSA-alpha': { id: 'GHSA-alpha', summary: 'alpha bug', database_specific: { severity: 'HIGH' }, aliases: ['CVE-A'] },
    'CVE-cvss': { id: 'CVE-cvss', summary: 'cvss bug', severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }] },
  };
  const fetchImpl = makeFetch([
    [QUERY, () => responseJson({ results: [
      { vulns: [{ id: 'GHSA-alpha' }, { id: 'CVE-cvss' }, { id: 'GHSA-alpha' }] },
      { vulns: [{ id: 'GHSA-alpha' }] },
      { vulns: [] },
    ] })],
    [DETAIL, (url) => responseJson(details[decodeURIComponent(url.slice(DETAIL.length))])],
  ]);
  const result = await auditDependencies({
    manifest: manifestOf({ alpha: '1.0.0', beta: '2.0.0', gamma: '3.0.0' }),
    root: tempRoot(),
    options: { fetchImpl, depsTimeoutMs: 2000 },
  });
  assert.equal(result.status, 'ok');
  assert.equal(result.source, 'osv');
  assert.equal(result.checked, 3);
  assert.equal(result.advisories.length, 2);
  const detailCalls = fetchImpl.calls.filter((call) => call.url.startsWith(DETAIL)).map((call) => call.url);
  assert.equal(detailCalls.length, 2, '重复的漏洞 id 只补一次详情');
  assert.deepEqual(new Set(detailCalls), new Set([DETAIL + 'GHSA-alpha', DETAIL + 'CVE-cvss']));
  assert.equal(fetchImpl.calls[0].url, QUERY);
  assert.equal(fetchImpl.calls[0].method, 'POST');
  assert.equal(fetchImpl.calls[0].body.queries.length, 3);

  const alpha = result.findings.find((item) => item.id === 'dep-vuln:alpha');
  const beta = result.findings.find((item) => item.id === 'dep-vuln:beta');
  assert.equal(alpha.severity, 'critical');
  assert.equal(alpha.title.includes('2 条已知漏洞'), true);
  assert.equal(alpha.evidence.some((item) => item.text && item.text.includes('CVE-cvss')), true);
  assert.equal(beta.severity, 'high');
  assert.ok(result.notes.some((note) => note.includes('严重度已识别')));

  // 第二轮同样查询不再补详情：使用了进程内缓存。
  const before = fetchImpl.calls.length;
  const second = await auditDependencies({
    manifest: manifestOf({ alpha: '1.0.0', beta: '2.0.0', gamma: '3.0.0' }),
    root: tempRoot(),
    options: { fetchImpl, depsTimeoutMs: 2000 },
  });
  assert.equal(second.status, 'ok');
  assert.equal(fetchImpl.calls.length - before, 1, '缓存命中后只发 querybatch');
});

test('详情部分失败保留批量结果并标 partial；无严重度不谎称已识别', async () => {
  let detailAttempts = 0;
  const fetchImpl = makeFetch([
    [QUERY, () => responseJson({ results: [{ vulns: [{ id: 'GHSA-fail' }, { id: 'GHSA-inline' }] }] })],
    [DETAIL + 'GHSA-fail', () => new Response('oops', { status: 500 })],
    [DETAIL + 'GHSA-inline', () => responseJson({ id: 'GHSA-inline', severity: [{ type: 'CVSS_V4', score: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N' }] })],
  ]);
  const result = await auditDependencies({
    manifest: manifestOf({ alpha: '1.0.0' }),
    root: tempRoot(),
    options: { fetchImpl, depsTimeoutMs: 2000 },
  });
  detailAttempts = fetchImpl.calls.filter((call) => call.url.includes('GHSA-fail')).length;
  assert.equal(detailAttempts, 1);
  assert.equal(result.status, 'partial');
  assert.equal(result.source, 'osv');
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].severity, 'medium');
  assert.ok(result.notes.some((note) => note.includes('详情未取到')));
  assert.ok(result.notes.some((note) => note.includes('严重度')));
});

test('OSV 报错后走 npm bulk；fallback 与 OSV 共用总预算', async () => {
  const okFetch = makeFetch([
    [QUERY, () => new Response('server down', { status: 503, statusText: 'Unavailable' })],
    [NPM, () => responseJson({ alpha: [{ id: 7, title: 'deprecated thing', severity: 'moderate' }] })],
  ]);
  const fallback = await auditDependencies({
    manifest: manifestOf({ alpha: '1.0.0' }),
    root: tempRoot(),
    options: { fetchImpl: okFetch, depsTimeoutMs: 2000 },
  });
  assert.equal(fallback.status, 'ok');
  assert.equal(fallback.source, 'npm');
  assert.equal(fallback.findings.length, 1);
  assert.equal(fallback.findings[0].severity, 'medium');
  assert.equal(okFetch.calls.filter((call) => call.url === NPM).length, 1);
  assert.ok(fallback.notes.some((note) => note.includes('npm advisory')));

  // OSV 立即失败，但 npm fallback 一直挂起：总预算 80ms 后返回 unavailable，而不是 20s。
  const hangingFetch = makeFetch([
    [QUERY, () => new Response('bad gateway', { status: 502 })],
    [NPM, (_url, init) => new Promise((_resolve, reject) => {
      init.signal.addEventListener('abort', () => reject(init.signal.reason || new DOMException('aborted', 'AbortError')), { once: true });
    })],
  ]);
  const started = Date.now();
  const timedOut = await auditDependencies({
    manifest: manifestOf({ alpha: '1.0.0' }),
    root: tempRoot(),
    options: { fetchImpl: hangingFetch, depsTimeoutMs: 80 },
  });
  assert.equal(timedOut.status, 'unavailable');
  assert.equal(timedOut.source, null);
  assert.ok(Date.now() - started < 1500, 'fallback 必须受总预算约束');
  assert.equal(hangingFetch.calls.filter((call) => call.url === NPM).length, 1);
  assert.ok(timedOut.notes.some((note) => note.includes('均未完成') || note.includes('失败')));
});

test('OSV 超时后不再发 npm 请求', async () => {
  const hanging = makeFetch([
    [QUERY, (_url, init) => new Promise((_resolve, reject) => {
      init.signal.addEventListener('abort', () => reject(init.signal.reason || new DOMException('aborted', 'AbortError')), { once: true });
    })],
    [NPM, () => responseJson({})],
  ]);
  const started = Date.now();
  const result = await auditDependencies({
    manifest: manifestOf({ alpha: '1.0.0' }),
    root: tempRoot(),
    options: { fetchImpl: hanging, depsTimeoutMs: 60 },
  });
  assert.equal(result.status, 'unavailable');
  assert.equal(result.findings.length, 0);
  assert.ok(Date.now() - started < 1000);
  assert.equal(hanging.calls.length, 1, '预算已耗尽时不再尝试 fallback');
  assert.ok(result.notes.some((note) => note.includes('超时')));
});

test('外部 AbortSignal 可提前取消，不进入 npm fallback', async () => {
  const root = tempRoot();
  const pre = new AbortController();
  pre.abort();
  let unreachable = 0;
  await assert.rejects(
    auditDependencies({
      manifest: manifestOf({ alpha: '1.0.0' }), root, signal: pre.signal,
      options: { fetchImpl: async () => { unreachable += 1; return responseJson({}); } },
    }),
    (error) => error.name === 'AbortError',
  );
  assert.equal(unreachable, 0);

  const controller = new AbortController();
  const fetchImpl = makeFetch([
    [QUERY, (_url, init) => new Promise((_resolve, reject) => {
      init.signal.addEventListener('abort', () => reject(init.signal.reason || new DOMException('aborted', 'AbortError')), { once: true });
    })],
  ]);
  const pending = auditDependencies({
    manifest: manifestOf({ alpha: '1.0.0' }), root, signal: controller.signal,
    options: { fetchImpl, depsTimeoutMs: 5000 },
  });
  setTimeout(() => controller.abort(new Error('user stopped scan')), 30);
  const started = Date.now();
  await assert.rejects(pending, /user stopped scan/);
  assert.ok(Date.now() - started < 1000);
  assert.equal(fetchImpl.calls.length, 1);
});

test('已安装 package.json 每个依赖只读一次；预给 lockVersions 时不再读 lock 文件', async () => {
  const root = tempRoot({
    'node_modules/foo/package.json': JSON.stringify({ name: 'foo', version: '1.2.3', scripts: { postinstall: 'node install.js', test: 'not a hook' } }),
  });
  const original = fs.readFileSync;
  let fooReads = 0;
  let lockReads = 0;
  fs.readFileSync = function patched(file, ...rest) {
    const name = String(file);
    if (name.endsWith(path.join('node_modules', 'foo', 'package.json'))) fooReads += 1;
    if (name.endsWith('package-lock.json')) lockReads += 1;
    return original.call(this, file, ...rest);
  };
  try {
    const fetchImpl = makeFetch([
      [QUERY, (_url, _init, body) => responseJson({ results: body.queries.map(() => ({})) })],
    ]);
    const result = await auditDependencies({
      manifest: manifestOf({ foo: '^1.0.0' }), root, lock: { installScripts: ['foo'] },
      lockVersions: { foo: '9.9.9' },
      options: { fetchImpl, depsTimeoutMs: 1000 },
    });
    assert.equal(fooReads, 1, '版本和安装脚本共用同一次读取');
    assert.equal(lockReads, 0, '已有 lockVersions 就不该回读 lock 文件');
    assert.equal(fetchImpl.calls[0].body.queries[0].version, '1.2.3', '已安装版本优先于 lock');
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0].ruleId, 'supply.dep-install-script');
    assert.equal(result.checked, 1);
  } finally {
    fs.readFileSync = original;
  }
});

test('只有已解析 lock 对象（无版本表）时仍从 root 读版本；未解析版本计入 partial', async () => {
  const root = tempRoot({
    'package-lock.json': JSON.stringify({ packages: { 'node_modules/foo': { version: '1.5.0' } } }),
  });
  const fetchImpl = makeFetch([
    [QUERY, (_url, _init, body) => responseJson({ results: body.queries.map(() => ({})) })],
  ]);
  const result = await auditDependencies({
    manifest: manifestOf({ foo: '^1.0.0', rangeOnly: 'workspace:*' }), root, lock: { installScripts: ['foo'] },
    options: { fetchImpl, depsTimeoutMs: 1000 },
  });
  assert.equal(result.checked, 1);
  assert.equal(result.unresolved, 1);
  assert.equal(result.status, 'partial');
  assert.equal(result.source, 'osv');
  assert.equal(fetchImpl.calls[0].body.queries[0].version, '1.5.0');
  assert.ok(result.notes.some((note) => note.includes('版本无法确定')));
});

test('advisories 总数不超过 LIMITS.maxAdvisories，并标记截断', async () => {
  const old = LIMITS.maxAdvisories;
  LIMITS.maxAdvisories = 2;
  try {
    const ids = ['GHSA-one', 'GHSA-two', 'GHSA-three'];
    const fetchImpl = makeFetch([
      [QUERY, () => responseJson({ results: ids.map((id) => ({ vulns: [{ id }] })) })],
      [DETAIL, (url) => responseJson({ id: url.slice(DETAIL.length), summary: 'x', database_specific: { severity: 'LOW' } })],
    ]);
    const result = await auditDependencies({
      manifest: manifestOf({ one: '1.0.0', two: '1.0.0', three: '1.0.0' }),
      root: tempRoot(),
      options: { fetchImpl, depsTimeoutMs: 2000 },
    });
    assert.equal(result.status, 'ok');
    assert.equal(result.findings.length, 3);
    assert.equal(result.advisories.length, 2);
    assert.equal(result.advisoriesTruncated, true);
    assert.ok(result.notes.some((note) => note.includes('超过上限')));
  } finally {
    LIMITS.maxAdvisories = old;
  }
});

test('无 runtimeDeps 返回 off；没有任何依赖版本时不发网络请求', async () => {
  const off = await auditDependencies({ manifest: { runtimeDeps: {} }, root: tempRoot(), options: {} });
  assert.equal(off.status, 'off');
  assert.equal(off.checked, 0);
  let calls = 0;
  const none = await auditDependencies({
    manifest: manifestOf({ foo: '^1.0.0' }), root: tempRoot(),
    options: { fetchImpl: async () => { calls += 1; return responseJson({}); }, depsTimeoutMs: 1000 },
  });
  assert.equal(none.status, 'unavailable');
  assert.equal(none.checked, 0);
  assert.equal(calls, 0);
});

test('fetchBuffer 对未知长度响应流式封顶，不把超限内容读完', async () => {
  let cancelled = false;
  let reads = 0;
  const fetchImpl = async () => {
    const body = new ReadableStream({
      pull(controller) {
        reads += 1;
        controller.enqueue(new Uint8Array(32));
        if (reads > 50) controller.close();
      },
      cancel() { cancelled = true; },
    });
    return new Response(body, { status: 200, headers: { 'content-type': 'application/octet-stream' } });
  };
  await assert.rejects(fetchBuffer('http://example.test/blob', { fetchImpl, maxBytes: 80 }), /响应过大/);
  assert.equal(cancelled, true);
  assert.ok(reads < 20, '超限后应立即取消读取');
});

test('fetchBuffer/fetchJson 的超时与外部取消合并，支持注入 fetchImpl', async () => {
  const hanging = async (_url, init) => new Promise((_resolve, reject) => {
    init.signal.addEventListener('abort', () => reject(init.signal.reason || new DOMException('aborted', 'AbortError')), { once: true });
  });
  const start = Date.now();
  await assert.rejects(fetchJson('http://example.test/slow', { fetchImpl: hanging, timeoutMs: 40 }), (error) => {
    assert.equal(error.name, 'TimeoutError');
    return true;
  });
  assert.ok(Date.now() - start < 1000);

  const controller = new AbortController();
  const pending = fetchBuffer('http://example.test/slow', { fetchImpl: hanging, timeoutMs: 5000, signal: controller.signal });
  setTimeout(() => controller.abort(new Error('caller-cancelled')), 20);
  await assert.rejects(pending, /caller-cancelled/);

  const already = new AbortController();
  already.abort(new Error('already-cancelled'));
  let called = 0;
  await assert.rejects(fetchBuffer('http://example.test/nope', {
    fetchImpl: async () => { called += 1; return new Response('{}'); }, signal: already.signal,
  }), /already-cancelled/);
  assert.equal(called, 0);
});
