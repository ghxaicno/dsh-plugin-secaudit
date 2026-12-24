/**
 * 2.2.0 审查台 Host 回归：配置校验、历史分页/服务端对比、真实取消与状态流转、页面安全头。
 */
import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';

const tempHome = fs.mkdtempSync(path.join(os.tmpdir(), 'secaudit-ui-server-'));
process.env.DSH_HOME = tempHome;
after(() => { try { fs.rmSync(tempHome, { recursive: true, force: true }); } catch { /* ignore */ } });

const { DEFAULT_CONFIG, normalizeConfig } = await import('../lib/options.js');
const store = await import('../lib/store.js');
const { registerRoutes, internals, PREFIX } = await import('../lib/server.js');

function makeResponse(resolve) {
  return {
    statusCode: 200,
    headers: {},
    writableEnded: false,
    body: '',
    setHeader(key, value) { this.headers[String(key).toLowerCase()] = String(value); },
    end(chunk) {
      if (chunk !== undefined && chunk !== null) this.body += String(chunk);
      this.writableEnded = true;
      let parsed = null;
      if ((this.headers['content-type'] || '').includes('json') && this.body) {
        try { parsed = JSON.parse(this.body); } catch { parsed = null; }
      }
      resolve({ status: this.statusCode, headers: this.headers, text: this.body, body: parsed });
    },
  };
}

function invoke(route, options = {}) {
  const method = options.method || 'GET';
  const body = options.body;
  return new Promise((resolve, reject) => {
    const req = Readable.from(body === undefined ? [] : [Buffer.from(JSON.stringify(body), 'utf8')]);
    req.method = method;
    req.url = options.url || route.path || '/';
    req.headers = { host: '127.0.0.1:1234', ...(options.headers || {}) };
    req.socket = { remoteAddress: options.remoteAddress || '127.0.0.1' };
    const res = makeResponse(resolve);
    const timer = setTimeout(() => reject(new Error('route timeout')), 3000);
    const originalEnd = res.end.bind(res);
    res.end = (chunk) => { clearTimeout(timer); originalEnd(chunk); };
    Promise.resolve()
      .then(() => route.handler(req, res))
      .catch((error) => { clearTimeout(timer); reject(error); });
  });
}

function setup(options = {}) {
  const routes = new Map();
  const webServer = {
    getOrigin: () => 'http://127.0.0.1:1234',
    register(route) { routes.set(route.path, route); return () => {}; },
  };
  const webCtx = { webServer, effect(fn) { return fn(); } };
  const settings = normalizeConfig({ ...DEFAULT_CONFIG, ...(options.settings || {}) });
  const saved = [];
  const deps = {
    ctx: {},
    settings,
    saveConfig: options.saveConfig || (async (patch) => { saved.push(patch); }),
    runAudit: options.runAudit,
  };
  const result = registerRoutes(webCtx, deps);
  return {
    routes,
    settings,
    result,
    saved,
    call: (suffix, invokeOptions) => invoke(routes.get(PREFIX + suffix), invokeOptions),
  };
}

function seedScan(id, target, generatedAt, verdict = 'ok', decision = 'allowed') {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  store.saveScan({
    schemaVersion: 2, engineVersion: '2.2.0-test', rulesVersion: 'test',
    scanId: id, target, label: target, kind: 'local', generatedAt, durationMs: 5, coverage: 'full',
    verdict: { level: verdict, score: verdict === 'danger' ? 20 : 0, reasons: [] },
    decision: { level: decision, reasons: [], hard: [] },
    counts, findings: [], fiveAnswers: {}, domains: { all: [], unknown: [] },
    origin: { facts: [], findings: [], meta: {} }, supply: {}, notes: [], limitations: [],
  }, { keepScans: 100 });
}

test('config：GET 下发共享范围；POST 越界 400 不落盘，合法值才保存', async () => {
  let savedPatch = null;
  const ctx = setup({ saveConfig: async (patch) => { savedPatch = patch; } });
  const got = await ctx.call('/api/config');
  assert.equal(got.status, 200);
  assert.equal(got.body.limits.workerThreads.min, 1);
  assert.equal(got.body.limits.workerThreads.max, 8);
  assert.equal(got.body.limits.keepScans.max, 2000);
  assert.equal(got.body.defaults.workerThreads, 4);

  for (const body of [
    { workerThreads: 0 },
    { workerThreads: 9 },
    { gateTtlMinutes: 0 },
    { maxFiles: 49 },
    { keepScans: 2001 },
    { workerThreads: '4' },
  ]) {
    const bad = await ctx.call('/api/config', { method: 'POST', body });
    assert.equal(bad.status, 400, JSON.stringify(body));
    assert.equal(bad.body.error, 'bad-config');
    assert.ok(bad.body.message, '应返回具体校验错误，前端可直接显示');
    assert.equal(savedPatch, null, '越界配置不能写入');
  }
  assert.equal(ctx.settings.gateEnabled, true);
  assert.equal(ctx.settings.workerThreads, 4);

  const good = await ctx.call('/api/config', { method: 'POST', body: { workerThreads: 2, keepScans: 50, gateEnabled: false } });
  assert.equal(good.status, 200);
  assert.deepEqual(savedPatch, { gateEnabled: false, keepScans: 50, workerThreads: 2 });
  assert.equal(ctx.settings.workerThreads, 2);
  assert.equal(ctx.settings.keepScans, 50);
  assert.equal(ctx.settings.gateEnabled, false);
});

test('history：/api/scans 支持 offset/total/搜索；/api/previous 按 target 找上一份', async () => {
  const ctx = setup();
  const entries = [
    ['20260101T000001-aaaa', 'pkg-alpha', '2026-01-01T00:00:01.000Z'],
    ['20260101T000002-aaaa', 'pkg-alpha', '2026-01-01T00:00:02.000Z'],
    ['20260101T000003-aaaa', 'pkg-beta', '2026-01-01T00:00:03.000Z'],
    ['20260101T000004-aaaa', 'pkg-alpha', '2026-01-01T00:00:04.000Z'],
    ['20260101T000005-aaaa', 'pkg-beta', '2026-01-01T00:00:05.000Z'],
  ];
  for (const [id, target, time] of entries) seedScan(id, target, time);
  const page1 = await ctx.call('/api/scans', { url: PREFIX + '/api/scans?limit=2&offset=0' });
  assert.equal(page1.status, 200);
  assert.equal(page1.body.total, 5);
  assert.equal(page1.body.limit, 2);
  assert.equal(page1.body.offset, 0);
  assert.deepEqual(page1.body.scans.map((item) => item.id), ['20260101T000005-aaaa', '20260101T000004-aaaa']);

  const page2 = await ctx.call('/api/scans', { url: PREFIX + '/api/scans?limit=2&offset=2' });
  assert.equal(page2.body.total, 5);
  assert.equal(page2.body.offset, 2);
  assert.deepEqual(page2.body.scans.map((item) => item.id), ['20260101T000003-aaaa', '20260101T000002-aaaa']);
  const page3 = await ctx.call('/api/scans', { url: PREFIX + '/api/scans?limit=2&offset=4' });
  assert.deepEqual(page3.body.scans.map((item) => item.id), ['20260101T000001-aaaa']);

  const searched = await ctx.call('/api/scans', { url: PREFIX + '/api/scans?q=alpha&limit=1&offset=1' });
  assert.equal(searched.body.total, 3);
  assert.deepEqual(searched.body.scans.map((item) => item.id), ['20260101T000002-aaaa']);

  const prev = await ctx.call('/api/previous', { url: PREFIX + '/api/previous?target=pkg-alpha&id=20260101T000004-aaaa' });
  assert.equal(prev.status, 200);
  assert.equal(prev.body.scan.scanId, '20260101T000002-aaaa');
  assert.equal(prev.body.scan.target, 'pkg-alpha');

  const none = await ctx.call('/api/previous', { url: PREFIX + '/api/previous?target=pkg-alpha&id=20260101T000001-aaaa' });
  assert.equal(none.status, 200);
  assert.equal(none.body.scan, null);

  const missing = await ctx.call('/api/previous', { url: PREFIX + '/api/previous' });
  assert.equal(missing.status, 400);
});

test('jobs：进度来自回调；取消置 cancelling、abort 并立即释放槽，AbortError 后 cancelled；新任务可用', async () => {
  let active = null;
  let secondResolve = null;
  const ctx = setup({
    runAudit: (target, opts) => {
      active = { target, opts };
      if (target === 'cancel-me') {
        return new Promise((resolve, reject) => {
          opts.signal.addEventListener('abort', () => {
            const error = new Error('aborted');
            error.name = 'AbortError';
            reject(error);
          }, { once: true });
        });
      }
      return new Promise((resolve) => { secondResolve = () => resolve({ scanId: '20260101T000009-quick' }); });
    },
  });
  const started = await ctx.call('/api/scan', { method: 'POST', body: { target: 'cancel-me' } });
  assert.equal(started.status, 200);
  const jobId = started.body.jobId;
  const manager = ctx.result.manager;
  const job = manager.jobs.get(jobId);
  assert.equal(job.state, 'running');
  assert.ok(manager.isRunning());
  assert.ok(active.opts.signal instanceof AbortSignal);
  assert.equal(typeof active.opts.onProgress, 'function');

  active.opts.onProgress({ phase: 'scan', done: 3, total: 10, message: '扫描中 3/10' });
  assert.equal(job.progress, 30);
  assert.equal(job.message, '扫描中 3/10');
  active.opts.onProgress({ phase: 'scan', done: 1, total: 10, message: '不应回退' });
  assert.equal(job.progress, 30);

  const cancelled = await ctx.call('/api/job/cancel', { method: 'POST', body: { id: jobId } });
  assert.equal(cancelled.status, 200);
  assert.equal(cancelled.body.job.state, 'cancelling');
  assert.equal(active.opts.signal.aborted, true);
  assert.equal(manager.isRunning(), null, '取消请求发出后槽应立即可用');
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(job.state, 'cancelled');
  assert.equal(job.message, '已取消');
  assert.equal(job.error, null);
  active.opts.onProgress({ done: 10, total: 10, message: '迟到进度' });
  assert.equal(job.state, 'cancelled', '取消后的迟到进度不能复活任务');

  const next = await ctx.call('/api/scan', { method: 'POST', body: { target: 'quick' } });
  assert.equal(next.status, 200, '取消后应能立即发起新任务');
  const nextJob = manager.jobs.get(next.body.jobId);
  assert.ok(manager.isRunning());
  await new Promise((resolve) => setTimeout(resolve, 0));
  secondResolve();
  await new Promise((resolve) => setTimeout(resolve, 0));
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(nextJob.state, 'done');
  assert.equal(nextJob.progress, 100);
  assert.equal(nextJob.scanId, '20260101T000009-quick');
  assert.equal(manager.isRunning(), null);
});

test('view：CSP 禁止被嵌入，带 X-Frame-Options；旧参数校验 helper 仍兼容', async () => {
  const ctx = setup();
  const got = await ctx.call('/view');
  assert.equal(got.status, 200);
  assert.match(got.headers['content-security-policy'], /frame-ancestors 'none'/);
  assert.equal(got.headers['x-frame-options'], 'DENY');
  assert.equal(internals.pickConfig({ workerThreads: 0 }), undefined);
  assert.deepEqual(internals.pickConfig({ maxFiles: 100 }), { maxFiles: 100 });
});

test('审查台路由：匿名但仅回环，DSH 桌面会话不再返回 401', async () => {
  const ctx = setup();
  for (const route of ctx.routes.values()) {
    assert.equal(route.auth, 'anonymous', '审查台路由应显式匿名，并由自己的回环检查保护');
  }
  const view = await ctx.call('/view');
  assert.equal(view.status, 200);
  const remote = await ctx.call('/api/status', { remoteAddress: '10.0.0.9' });
  assert.equal(remote.status, 403);
  assert.equal(remote.body.error, 'loopback-only');
  assert.equal(internals.isLoopbackAddress('::1'), true);
  assert.equal(internals.isLoopbackAddress('::ffff:127.0.0.1'), true);
  assert.equal(internals.isLoopbackAddress('192.168.1.20'), false);
});
