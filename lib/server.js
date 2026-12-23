/**
 * secaudit 审查台：Host 路由（JSON API + HTML 页面）。
 *
 * 只提供 exact 路由；动态 id 用 query 参数，避免依赖 webServer 的前缀路由。
 */
import crypto from 'node:crypto';

import { ENGINE_VERSION } from './const.js';
import { CONFIG_LIMITS, DEFAULT_CONFIG, normalizeConfig, pickConfig, validateConfigPatch } from './options.js';
import { loadAllowlist, addAllowEntry, removeAllowEntry, DEFAULT_ALLOWLIST_PATH } from './allowlist.js';
import * as store from './store.js';
import { gateStatus } from './gate.js';
import { audit } from './engine.js';
import { renderViewHtml } from './view.js';

export const PREFIX = '/local-secaudit';
const MAX_BODY = 32 * 1024;
const JOB_TTL = 60 * 60 * 1000;
const MAX_PAGE = 2000;

function sendJson(res, status, body) {
  if (res.writableEnded) return;
  res.statusCode = status;
  res.setHeader('content-type', 'application/json; charset=utf-8');
  res.setHeader('cache-control', 'no-store');
  res.end(JSON.stringify(body));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY) { reject(new Error('body-too-large')); req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); }
      catch { reject(new Error('bad-json')); }
    });
    req.on('error', reject);
  });
}

function stripSlash(value) {
  return String(value || '').replace(/\/+$/, '');
}

function makeWebOrigin(webServer, ctx) {
  try {
    const origin = webServer && typeof webServer.getOrigin === 'function' ? webServer.getOrigin() : '';
    if (typeof origin === 'string' && origin) return stripSlash(origin);
  } catch { /* ignore */ }
  try {
    const webApp = ctx && typeof ctx.get === 'function' ? ctx.get('webApp') : undefined;
    if (webApp && typeof webApp.getAdvertisedUrl === 'function') {
      const url = webApp.getAdvertisedUrl();
      if (typeof url === 'string' && url) return stripSlash(url);
    }
  } catch { /* ignore */ }
  return stripSlash(process.env.DSH_WEB_URL || '');
}

function sameOrigin(req, webOrigin) {
  const origin = req.headers.origin;
  if (!origin) return true;
  const allowed = new Set([webOrigin, process.env.DSH_WEB_URL].filter(Boolean).map(stripSlash));
  if (allowed.has(stripSlash(origin))) return true;
  try {
    const parsed = new URL(origin);
    const host = String(req.headers.host || '');
    return (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost') && parsed.host === host;
  } catch {
    return false;
  }
}

function normTarget(value) {
  return String(value == null ? '' : value).trim().toLowerCase().replace(/\\/g, '/');
}

function numeric(value, fallback) {
  const number = Number(value);
  return Number.isFinite(number) ? number : fallback;
}

function positiveInt(value, fallback, max) {
  const number = Math.floor(numeric(value, fallback));
  return Math.min(max, Math.max(0, number));
}

/** 页面查询：把 q/limit/offset 交给 store，保证和保存/索引重建用同一数据源。 */
export function listScansPage(options = {}) {
  const limit = Math.min(MAX_PAGE, Math.max(1, positiveInt(options.limit, 100, MAX_PAGE)));
  const offset = positiveInt(options.offset, 0, Number.MAX_SAFE_INTEGER);
  const q = String(options.q || '').trim();
  const listed = store.listScans({ q, limit, offset });
  return {
    scans: Array.isArray(listed.scans) ? listed.scans : [],
    total: Number.isFinite(Number(listed.total)) ? Number(listed.total) : 0,
    offset,
    limit,
    q,
  };
}

/**
 * 同一目标的上一份扫描。优先用 store.findPreviousScan（会跳过当前记录并按索引
 * 的时间顺序找）；旧 store 没有该函数时按同样的字段做一次只读兼容查找。
 */
export function previousScan(target, currentId) {
  if (typeof store.findPreviousScan === 'function') return store.findPreviousScan(target, currentId);
  const current = currentId ? store.loadScan(currentId) : null;
  const wanted = normTarget(target);
  const currentTime = current ? Date.parse(current.generatedAt || '') : NaN;
  const listed = store.listScans({ limit: MAX_PAGE, offset: 0 });
  const rows = Array.isArray(listed.scans) ? listed.scans : [];
  for (const row of rows) {
    if (!row || String(row.id) === String(currentId || '')) continue;
    if (normTarget(row.target) !== wanted) continue;
    const time = Date.parse(row.time || row.generatedAt || '');
    if (Number.isFinite(currentTime) && Number.isFinite(time) && time >= currentTime) continue;
    const full = store.loadScan(String(row.id));
    if (full) return full;
  }
  return null;
}

/**
 * 审查台一次只跑一个交互任务。取消是真的中止：AbortController 传给 audit，状态
 * running → cancelling → cancelled；取消请求发出后立即释放任务槽，旧任务的收尾
 * 不会清掉新任务的 running。
 */
function makeJobs(deps, webOrigin) {
  const jobs = new Map();
  const controllers = new Map();
  let running = null;

  function prune() {
    const now = Date.now();
    for (const [id, job] of jobs) {
      if (job.state !== 'running' && job.state !== 'cancelling' && now - job.createdAt > JOB_TTL) {
        jobs.delete(id);
        controllers.delete(id);
      }
    }
  }

  function viewUrlFor(scanId) {
    return webOrigin ? webOrigin + PREFIX + '/view#scan=' + scanId : null;
  }

  function applyProgress(job, event) {
    if (!job || job.state === 'done' || job.state === 'error' || job.state === 'cancelled') return;
    const payload = event && typeof event === 'object' ? event : {};
    const done = Number(payload.done);
    const total = Number(payload.total);
    if (Number.isFinite(done) && Number.isFinite(total) && total > 0) {
      const percent = Math.round(Math.max(0, Math.min(1, done / total)) * 100);
      job.progress = Math.min(99, Math.max(Number(job.progress) || 0, percent));
    } else if (Number.isFinite(Number(payload.percent))) {
      job.progress = Math.min(99, Math.max(Number(job.progress) || 0, Math.round(Number(payload.percent))));
    } else if (Number.isFinite(Number(payload.progress))) {
      job.progress = Math.min(99, Math.max(Number(job.progress) || 0, Math.round(Number(payload.progress))));
    }
    if (job.state === 'running') {
      const message = payload.message || payload.phase;
      if (message) job.message = String(message).slice(0, 200);
    }
  }

  async function start(target, args) {
    prune();
    if (running) throw new Error('busy');
    const id = 'job-' + Date.now().toString(36) + '-' + crypto.randomBytes(3).toString('hex');
    const controller = new AbortController();
    const job = {
      id, target, state: 'running', progress: 5, message: '开始扫描', error: null,
      scanId: null, createdAt: Date.now(),
    };
    jobs.set(id, job);
    controllers.set(id, controller);
    running = id;
    const config = deps.settings;
    void (async () => {
      try {
        job.message = '解析目标与源码';
        const result = await (deps.runAudit || audit)(target, {
          ...args,
          config,
          viewUrlFor,
          signal: controller.signal,
          onProgress: (event) => applyProgress(job, event),
        });
        if (result && result.scanId) job.scanId = result.scanId;
        job.progress = 100;
        job.message = '完成';
        job.state = 'done';
      } catch (error) {
        const aborted = controller.signal.aborted
          || (error && (error.name === 'AbortError' || error.code === 'ABORT_ERR'));
        if (aborted) {
          job.state = 'cancelled';
          job.message = '已取消';
          job.error = null;
        } else {
          job.state = 'error';
          job.error = String(error && error.message ? error.message : error).slice(0, 300);
          job.message = '扫描失败';
        }
      } finally {
        controllers.delete(id);
        if (running === id) running = null;
      }
    })();
    return job;
  }

  function cancel(id) {
    const job = jobs.get(String(id || ''));
    if (!job) return null;
    if (job.state === 'done' || job.state === 'error' || job.state === 'cancelled') return job;
    job.state = 'cancelling';
    job.message = '正在取消…';
    // 释放任务槽让用户能立刻发起新的扫描；旧任务的 finally 有 running === id 保护。
    if (running === job.id) running = null;
    const controller = controllers.get(job.id);
    if (controller && !controller.signal.aborted) controller.abort();
    return job;
  }

  return { jobs, start, cancel, viewUrlFor, isRunning: () => running, controllers };
}

/**
 * @param {object} webCtx scoped context（webCtx.webServer / webCtx.effect）
 * @param {object} deps { ctx, settings, saveConfig, runAudit? }
 */
export function registerRoutes(webCtx, deps) {
  const webServer = webCtx.webServer;
  const ctx = deps.ctx;
  const settings = deps.settings;
  const webOrigin = makeWebOrigin(webServer, ctx);
  const manager = makeJobs(deps, webOrigin);

  const register = (suffix, handler) => webCtx.effect(
    () => webServer.register({
      kind: 'exact',
      path: PREFIX + suffix,
      handler: (req, res) => {
        Promise.resolve()
          .then(() => handler(req, res))
          .catch((error) => {
            if (!res.writableEnded) sendJson(res, 500, { ok: false, error: 'internal', message: String(error && error.message ? error.message : error).slice(0, 300) });
          });
      },
    }),
    'secaudit route ' + suffix,
  );

  const configPayload = () => ({
    ok: true,
    config: { ...settings },
    webUrl: webOrigin,
    limits: CONFIG_LIMITS,
    defaults: DEFAULT_CONFIG,
  });

  const configHandler = async (req, res) => {
    if (req.method === 'GET') {
      sendJson(res, 200, configPayload());
      return;
    }
    if (req.method !== 'POST') { sendJson(res, 405, { ok: false, error: 'method-not-allowed' }); return; }
    if (!sameOrigin(req, webOrigin)) { sendJson(res, 403, { ok: false, error: 'cross-origin' }); return; }
    let payload;
    try { payload = await readBody(req); } catch (error) { sendJson(res, 400, { ok: false, error: String(error.message) }); return; }
    const checked = validateConfigPatch(payload);
    if (!checked.ok) {
      sendJson(res, 400, { ok: false, error: 'bad-config', field: checked.field, message: checked.message });
      return;
    }
    const patch = checked.patch;
    if (typeof deps.saveConfig !== 'function') { sendJson(res, 503, { ok: false, error: 'config-editor-unavailable', message: '当前不能保存设置' }); return; }
    try {
      await deps.saveConfig(patch);
      Object.assign(settings, normalizeConfig({ ...settings, ...patch }));
      sendJson(res, 200, configPayload());
    } catch (error) {
      sendJson(res, 500, { ok: false, error: 'config-failed', message: String(error && error.message ? error.message : error).slice(0, 200) });
    }
  };

  register('/config', configHandler);
  register('/api/config', configHandler);

  register('/api/status', (req, res) => {
    let total = 0;
    try { total = store.listScans({ limit: 1, offset: 0 }).total; } catch { /* ignore */ }
    const allowlist = loadAllowlist(DEFAULT_ALLOWLIST_PATH);
    sendJson(res, 200, {
      ok: true,
      version: ENGINE_VERSION,
      webUrl: webOrigin,
      scans: total,
      allowlist: allowlist.entries.length,
      allowlistError: allowlist.error,
      gate: gateStatus(),
    });
  });

  register('/api/scans', (req, res) => {
    const url = new URL(req.url || '/', 'http://localhost');
    const q = (url.searchParams.get('q') || '').trim();
    const page = listScansPage({
      q,
      limit: url.searchParams.get('limit') || undefined,
      offset: url.searchParams.get('offset') || undefined,
    });
    sendJson(res, 200, { ok: true, ...page });
  });

  register('/api/previous', (req, res) => {
    const url = new URL(req.url || '/', 'http://localhost');
    const target = String(url.searchParams.get('target') || '').trim();
    if (!target) { sendJson(res, 400, { ok: false, error: 'target-required' }); return; }
    const scan = previousScan(target, url.searchParams.get('id') || '');
    sendJson(res, 200, { ok: true, scan: scan || null });
  });

  register('/api/scan', async (req, res) => {
    if (req.method === 'GET') {
      const url = new URL(req.url || '/', 'http://localhost');
      const scan = store.loadScan(url.searchParams.get('id') || '');
      if (!scan) { sendJson(res, 404, { ok: false, error: 'not-found' }); return; }
      sendJson(res, 200, { ok: true, scan });
      return;
    }
    if (req.method !== 'POST') { sendJson(res, 405, { ok: false, error: 'method-not-allowed' }); return; }
    if (!sameOrigin(req, webOrigin)) { sendJson(res, 403, { ok: false, error: 'cross-origin' }); return; }
    let payload;
    try { payload = await readBody(req); } catch (error) { sendJson(res, 400, { ok: false, error: String(error.message) }); return; }
    const target = String(payload.target || '').trim();
    if (!target) { sendJson(res, 400, { ok: false, error: 'target-required' }); return; }
    if (manager.isRunning()) {
      sendJson(res, 409, { ok: false, error: 'busy', message: '已有扫描任务在运行，请等它结束或先取消。' });
      return;
    }
    try {
      const job = await manager.start(target, { deep: payload.deep !== false, ref: payload.ref || null });
      sendJson(res, 200, { ok: true, jobId: job.id, job });
    } catch (error) {
      const reason = String(error && error.message ? error.message : error);
      sendJson(res, 409, {
        ok: false,
        error: reason,
        message: reason === 'busy' ? '已有扫描任务在运行，请等它结束或先取消。' : reason,
      });
    }
  });

  register('/api/job', (req, res) => {
    if (req.method !== 'GET') { sendJson(res, 405, { ok: false, error: 'method-not-allowed' }); return; }
    const url = new URL(req.url || '/', 'http://localhost');
    const job = manager.jobs.get(url.searchParams.get('id') || '');
    if (!job) { sendJson(res, 404, { ok: false, error: 'not-found' }); return; }
    sendJson(res, 200, { ok: true, job });
  });

  register('/api/job/cancel', async (req, res) => {
    if (req.method !== 'POST') { sendJson(res, 405, { ok: false, error: 'method-not-allowed' }); return; }
    if (!sameOrigin(req, webOrigin)) { sendJson(res, 403, { ok: false, error: 'cross-origin' }); return; }
    let payload;
    try { payload = await readBody(req); } catch (error) { sendJson(res, 400, { ok: false, error: String(error.message) }); return; }
    const job = manager.cancel(String(payload.id || ''));
    if (!job) { sendJson(res, 404, { ok: false, error: 'not-found' }); return; }
    sendJson(res, 200, { ok: true, job });
  });

  register('/api/allowlist', async (req, res) => {
    if (req.method === 'GET') {
      const file = loadAllowlist(DEFAULT_ALLOWLIST_PATH);
      sendJson(res, 200, { ok: true, path: file.path, entries: file.entries, error: file.error });
      return;
    }
    if (req.method !== 'POST') { sendJson(res, 405, { ok: false, error: 'method-not-allowed' }); return; }
    if (!sameOrigin(req, webOrigin)) { sendJson(res, 403, { ok: false, error: 'cross-origin' }); return; }
    let payload;
    try { payload = await readBody(req); } catch (error) { sendJson(res, 400, { ok: false, error: String(error.message) }); return; }
    try {
      const entries = addAllowEntry(payload, DEFAULT_ALLOWLIST_PATH);
      sendJson(res, 200, { ok: true, entries });
    } catch (error) {
      sendJson(res, 400, { ok: false, error: String(error && error.message ? error.message : error) });
    }
  });

  register('/api/allowlist/delete', async (req, res) => {
    if (req.method !== 'POST') { sendJson(res, 405, { ok: false, error: 'method-not-allowed' }); return; }
    if (!sameOrigin(req, webOrigin)) { sendJson(res, 403, { ok: false, error: 'cross-origin' }); return; }
    let payload;
    try { payload = await readBody(req); } catch (error) { sendJson(res, 400, { ok: false, error: String(error.message) }); return; }
    try {
      const entries = removeAllowEntry(payload.index, DEFAULT_ALLOWLIST_PATH);
      sendJson(res, 200, { ok: true, entries });
    } catch (error) {
      sendJson(res, 400, { ok: false, error: String(error && error.message ? error.message : error) });
    }
  });

  register('/view', (req, res) => {
    if (req.method !== 'GET') { sendJson(res, 405, { ok: false, error: 'method-not-allowed' }); return; }
    const nonce = crypto.randomBytes(18).toString('base64');
    const html = renderViewHtml({ nonce, version: ENGINE_VERSION });
    res.statusCode = 200;
    res.setHeader('content-type', 'text/html; charset=utf-8');
    res.setHeader('cache-control', 'no-store');
    res.setHeader('content-security-policy', "default-src 'none'; style-src 'nonce-" + nonce + "'; script-src 'nonce-" + nonce + "'; connect-src 'self'; img-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
    res.setHeader('x-frame-options', 'DENY');
    res.setHeader('x-content-type-options', 'nosniff');
    res.end(html);
  });

  return { webOrigin, jobs: manager.jobs, manager };
}

export const internals = { pickConfig, sameOrigin, makeWebOrigin, makeJobs, listScansPage, previousScan };
