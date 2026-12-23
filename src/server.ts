/**
 * secaudit 审查台：Host 路由（JSON API + HTML 页面）。
 *
 * 只提供 exact 路由；动态 id 用 query 参数，避免依赖 webServer 的前缀路由。
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { IncomingMessage, ServerResponse } from 'node:http';

import { ENGINE_VERSION } from './const.js';
import { CONFIG_LIMITS, DEFAULT_CONFIG, normalizeConfig, pickConfig, validateConfigPatch } from './options.js';
import type { AuditConfig } from './options.js';
import { loadAllowlist, addAllowEntry, removeAllowEntry, DEFAULT_ALLOWLIST_PATH } from './allowlist.js';
import * as store from './store.js';
import { gateStatus } from './gate.js';
import { audit } from './engine.js';
import { normalizeDomainEntry } from './domains.js';
import { loadGuardConfig, resolveGuardPaths } from './runtime-guard/lib/config.mjs';
import type { GuardConfig, GuardMode } from './runtime-guard/lib/config.mjs';
import type { AuditOptions, AuditResult, ScanResult } from './schema.js';

export const PREFIX = '/local-secaudit';
const MAX_BODY = 32 * 1024;
const JOB_TTL = 60 * 60 * 1000;
const MAX_PAGE = 2000;

/** 审查台页面渲染器仍是手写的 lib/view.js（没有 src/view.ts），server 侧只声明用到的最小契约。 */
interface ViewModule {
  renderViewHtml(options?: { nonce?: string; version?: string }): string;
}

let viewModulePromise: Promise<ViewModule> | null = null;

/**
 * 按编译产物位置延迟加载 lib/view.js；页面模块保持 JS 的事实不需要让整个 server.ts 失去类型检查。
 */
function loadViewModule(): Promise<ViewModule> {
  if (!viewModulePromise) {
    const url = new URL('../lib/view.js', import.meta.url).href;
    viewModulePromise = import(url) as Promise<ViewModule>;
  }
  return viewModulePromise;
}

/** HTTP 路由、宿主 webServer 与 deps 的最小结构契约（避免依赖宿主包的内部类型）。 */
type RouteHandler = (req: IncomingMessage, res: ServerResponse) => void | Promise<void>;

interface WebRoute {
  kind: 'exact';
  path: string;
  auth: 'anonymous';
  handler: RouteHandler;
}

interface WebServerLike {
  getOrigin?(): unknown;
  register(route: WebRoute): unknown;
}

interface WebAppLike {
  getAdvertisedUrl?(): unknown;
}

interface HostContextLike {
  get?(name: string): unknown;
}

interface WebRouteContext {
  webServer: WebServerLike;
  effect(setup: () => unknown, label?: string): unknown;
}

interface ServerDeps {
  ctx?: HostContextLike | null;
  settings: AuditConfig;
  saveConfig?: (patch: Record<string, unknown>) => void | Promise<void>;
  runAudit?: (target: string, options: AuditOptions) => Promise<AuditResult>;
}

/** 审查历史索引行（字段来自 store.listScans 的索引记录）。 */
interface ScanListRow {
  id?: string;
  target?: string;
  label?: string;
  time?: string;
  generatedAt?: string;
  [key: string]: unknown;
}

interface ScanPageQuery {
  q?: unknown;
  limit?: unknown;
  offset?: unknown;
}

/** 运行时护栏状态/事件文件是外部写入的 JSONL，读入后按已知字段使用。 */
interface GuardActor {
  id?: string;
  name?: string;
  kind?: string;
  [key: string]: unknown;
}

interface GuardEvent {
  decision?: string;
  category?: string;
  severity?: string;
  actor?: GuardActor;
  [key: string]: unknown;
}

interface GuardStatus {
  pid?: number;
  stoppedAt?: unknown;
  [key: string]: unknown;
}

interface GuardSummary {
  total: number;
  byDecision: Record<string, number>;
  byCategory: Record<string, number>;
  byActor: Record<string, number>;
  bySeverity: Record<string, number>;
}

interface RuntimeGuardQuery {
  limit?: unknown;
  actor?: unknown;
  level?: unknown;
  decision?: unknown;
}

interface GuardPublicConfig {
  enabled: boolean;
  mode: GuardMode;
  askTimeoutSeconds: number;
  trustedPlugins: string[];
  trustedDomains: string[];
}

interface GuardSettingsSuccess {
  ok: true;
  config: GuardPublicConfig;
  configPath: string;
  needsRestart: true;
  message?: string;
}

interface GuardSettingsFailure {
  ok: false;
  status: number;
  error: string;
  message: string;
}

type GuardSettingsResult = GuardSettingsSuccess | GuardSettingsFailure;

type JobState = 'running' | 'cancelling' | 'done' | 'error' | 'cancelled';

interface ScanJob {
  id: string;
  target: string;
  state: JobState;
  progress: number;
  message: string;
  error: string | null;
  scanId: string | null;
  createdAt: number;
}

interface StartArgs {
  deep: boolean;
  ref: string | null;
}

function errorText(error: unknown): string {
  if (error && typeof error === 'object') {
    const message = (error as { message?: unknown }).message;
    if (message) return String(message);
  }
  return String(error);
}

function errorCode(error: unknown): string | undefined {
  if (error && typeof error === 'object') {
    const code = (error as { code?: unknown }).code;
    if (typeof code === 'string') return code;
  }
  return undefined;
}

function isAbortError(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false;
  const value = error as { name?: unknown; code?: unknown };
  return value.name === 'AbortError' || value.code === 'ABORT_ERR';
}

/** JSON 边界：把解析结果收窄为普通对象；数组、null、原始值都按空对象处理。 */
function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  if (res.writableEnded) return;
  res.statusCode = status;
  res.setHeader('content-type', 'application/json; charset=utf-8');
  res.setHeader('cache-control', 'no-store');
  res.end(JSON.stringify(body));
}

function readBody(req: IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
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

function stripSlash(value: unknown): string {
  return String(value || '').replace(/\/+$/, '');
}

/** 审查台只在本机回环上可用；不把 DSH 的登录态当成访问控制。 */
export function isLoopbackAddress(address: unknown): boolean {
  const value = String(address || '').trim().toLowerCase();
  return value === '::1' || value.startsWith('127.') || value === '::ffff:127.0.0.1' || value.startsWith('::ffff:127.');
}

function makeWebOrigin(webServer: WebServerLike | null | undefined, ctx: HostContextLike | null | undefined): string {
  try {
    const getOrigin = webServer && webServer.getOrigin;
    if (typeof getOrigin === 'function') {
      const origin = getOrigin.call(webServer);
      if (typeof origin === 'string' && origin) return stripSlash(origin);
    }
  } catch { /* ignore */ }
  try {
    const get = ctx && ctx.get;
    if (ctx && typeof get === 'function') {
      const webApp = get.call(ctx, 'webApp') as WebAppLike | null | undefined;
      const getAdvertisedUrl = webApp && webApp.getAdvertisedUrl;
      if (webApp && typeof getAdvertisedUrl === 'function') {
        const url = getAdvertisedUrl.call(webApp);
        if (typeof url === 'string' && url) return stripSlash(url);
      }
    }
  } catch { /* ignore */ }
  return stripSlash(process.env.DSH_WEB_URL || '');
}

function sameOrigin(req: IncomingMessage, webOrigin: string): boolean {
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

function normTarget(value: unknown): string {
  return String(value == null ? '' : value).trim().toLowerCase().replace(/\\/g, '/');
}

function numeric(value: unknown, fallback: number): number {
  const number = Number(value);
  return Number.isFinite(number) ? number : fallback;
}

function positiveInt(value: unknown, fallback: number, max: number): number {
  const number = Math.floor(numeric(value, fallback));
  return Math.min(max, Math.max(0, number));
}

/** 页面查询：把 q/limit/offset 交给 store，保证和保存/索引重建用同一数据源。 */
export function listScansPage(options: ScanPageQuery = {}) {
  const limit = Math.min(MAX_PAGE, Math.max(1, positiveInt(options.limit, 100, MAX_PAGE)));
  const offset = positiveInt(options.offset, 0, Number.MAX_SAFE_INTEGER);
  const q = String(options.q || '').trim();
  const listed = store.listScans({ q, limit, offset });
  const scans: ScanListRow[] = Array.isArray(listed.scans) ? listed.scans : [];
  return {
    scans,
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
export function previousScan(target: unknown, currentId: unknown): ScanResult | null {
  if (typeof store.findPreviousScan === 'function') return store.findPreviousScan(target, currentId) as ScanResult | null;
  const current: ScanResult | null = currentId ? store.loadScan(currentId) : null;
  const wanted = normTarget(target);
  const currentTime = current ? Date.parse(current.generatedAt || '') : NaN;
  const listed = store.listScans({ limit: MAX_PAGE, offset: 0 });
  const rows: ScanListRow[] = Array.isArray(listed.scans) ? listed.scans : [];
  for (const row of rows) {
    if (!row || String(row.id) === String(currentId || '')) continue;
    if (normTarget(row.target) !== wanted) continue;
    const time = Date.parse(row.time || row.generatedAt || '');
    if (Number.isFinite(currentTime) && Number.isFinite(time) && time >= currentTime) continue;
    const full: ScanResult | null = store.loadScan(String(row.id));
    if (full) return full;
  }
  return null;
}

/**
 * 读取独立的运行时护栏日志（只读；护栏由 DSH 宿主级 preload 写入同一 secaudit 数据目录）。
 * 没有状态文件表示当前 DSH 不是用带护栏启动器启动的，不伪造“已保护”。
 */
export function readRuntimeGuardState(options: RuntimeGuardQuery = {}) {
  const dir = path.join(store.dataRoot(), 'runtime-guard');
  const limit = Math.min(500, Math.max(1, positiveInt(options.limit, 200, 500)));
  let status: GuardStatus | null = null;
  let events: GuardEvent[] = [];
  let error: string | null = null;
  try {
    status = JSON.parse(fs.readFileSync(path.join(dir, 'status.json'), 'utf8').replace(/^\uFEFF/, '')) as GuardStatus;
  } catch (readError) {
    if (readError && errorCode(readError) !== 'ENOENT') error = errorText(readError).slice(0, 160);
  }
  try {
    const text = fs.readFileSync(path.join(dir, 'events.jsonl'), 'utf8');
    for (const line of text.split(/\r?\n/)) {
      if (!line.trim()) continue;
      try { events.push(JSON.parse(line) as GuardEvent); } catch { /* 跳过坏行，不阻断页面 */ }
    }
  } catch (readError) {
    if (errorCode(readError) !== 'ENOENT' && !error) error = errorText(readError).slice(0, 160);
  }
  const summary: GuardSummary = { total: events.length, byDecision: {}, byCategory: {}, byActor: {}, bySeverity: {} };
  const bump = (bucket: Record<string, number>, key: string): void => { bucket[key] = (bucket[key] || 0) + 1; };
  for (const event of events) {
    bump(summary.byDecision, event.decision || 'recorded');
    bump(summary.byCategory, event.category || 'unknown');
    bump(summary.bySeverity, event.severity || 'info');
    const actor = event.actor && event.actor.name ? event.actor.name + ' [' + (event.actor.kind || '?') + ']' : 'unknown';
    bump(summary.byActor, actor);
  }
  const actorFilter = String(options.actor || '').trim();
  const levelFilter = String(options.level || '').trim();
  const decisionFilter = String(options.decision || '').trim();
  const matches = (event: GuardEvent): boolean => {
    if (actorFilter && !(event.actor && (event.actor.name === actorFilter || event.actor.id === actorFilter))) return false;
    const severity = event.severity || '';
    if (levelFilter === 'high' && !['high', 'critical'].includes(severity)) return false;
    if (levelFilter === 'medium' && severity !== 'medium') return false;
    if (levelFilter === 'low' && !['low', 'info'].includes(severity)) return false;
    if (decisionFilter && event.decision !== decisionFilter) return false;
    return true;
  };
  const filtered = events.filter(matches);
  let active = false;
  if (status && typeof status.pid === 'number' && Number.isInteger(status.pid) && !status.stoppedAt) {
    const pid = status.pid;
    try { process.kill(pid, 0); active = true; } catch (killError) { active = errorCode(killError) === 'EPERM'; }
  }
  return {
    ok: true,
    installed: Boolean(status),
    active,
    status,
    events: filtered.slice(-limit),
    total: events.length,
    matched: filtered.length,
    filters: { actor: actorFilter, level: levelFilter, decision: decisionFilter },
    summary,
    dir,
    error,
  };
}

function guardPublicConfig(config: GuardConfig): GuardPublicConfig {
  return {
    enabled: config.enabled !== false,
    mode: config.mode === 'ask' ? 'ask' : config.mode === 'off' ? 'off' : 'observe',
    askTimeoutSeconds: Number.isInteger(config.askTimeoutSeconds) ? config.askTimeoutSeconds : 30,
    trustedPlugins: Array.isArray(config.trustedPlugins) ? [...config.trustedPlugins] : [],
    trustedDomains: Array.isArray(config.trustedDomains) ? [...config.trustedDomains] : [],
  };
}

function guardListInput(value: unknown): string[] {
  if (Array.isArray(value)) return value.map((item: unknown) => String(item == null ? '' : item));
  if (typeof value === 'string') return value.split(/[\n,，]+/);
  return [];
}

/** 运行时护栏设置：读写独立 config.json；如果当前 DSH 正在运行，保存后要重启才生效。 */
export function readRuntimeGuardSettings(): Omit<GuardSettingsSuccess, 'message'> {
  const { config, paths } = loadGuardConfig(process.env);
  return { ok: true, config: guardPublicConfig(config), configPath: paths.configPath, needsRestart: true };
}

export function saveRuntimeGuardSettings(input: unknown): GuardSettingsResult {
  const body = asRecord(input);
  const has = (key: string): boolean => Object.prototype.hasOwnProperty.call(body, key);
  const patch: Record<string, unknown> = {};
  const bad = (message: string): GuardSettingsFailure => ({ ok: false, status: 400, error: 'bad-guard-config', message });
  if (has('enabled')) {
    const enabled = body.enabled;
    if (typeof enabled !== 'boolean') return bad('enabled 必须是布尔值');
    patch.enabled = enabled;
  }
  if (has('mode')) {
    const mode = body.mode;
    if (mode !== 'observe' && mode !== 'ask' && mode !== 'off') return bad('mode 只能是 observe、ask 或 off');
    patch.mode = mode;
  }
  if (has('askTimeoutSeconds')) {
    const value = Number(body.askTimeoutSeconds);
    if (!Number.isInteger(value) || value < 3 || value > 300) return bad('askTimeoutSeconds 必须是 3–300 的整数');
    patch.askTimeoutSeconds = value;
  }
  if (has('trustedPlugins')) {
    const list = guardListInput(body.trustedPlugins).map((item) => item.trim()).filter(Boolean);
    if (list.length > 100) return bad('可信插件最多 100 个');
    for (const item of list) {
      if (item.length > 214 || !/^[A-Za-z0-9@][A-Za-z0-9@._~/-]*$/.test(item)) return bad('插件名格式无效：' + item.slice(0, 80));
    }
    patch.trustedPlugins = [...new Set(list)];
  }
  if (has('trustedDomains')) {
    const raw = guardListInput(body.trustedDomains).map((item) => item.trim()).filter(Boolean);
    if (raw.length > 100) return bad('可信域名最多 100 个');
    const list: string[] = [];
    for (const item of raw) {
      const normalized = normalizeDomainEntry(item);
      if (!normalized) return bad('域名格式无效：' + item.slice(0, 80));
      list.push(normalized);
    }
    patch.trustedDomains = [...new Set(list)];
  }
  const paths = resolveGuardPaths(process.env);
  let existing: Record<string, unknown> = {};
  if (fs.existsSync(paths.configPath)) {
    try {
      const parsed: unknown = JSON.parse(fs.readFileSync(paths.configPath, 'utf8').replace(/^\uFEFF/, ''));
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return { ok: false, status: 500, error: 'guard-config-invalid', message: '护栏配置文件不是对象，未改动' };
      existing = parsed as Record<string, unknown>;
    } catch {
      return { ok: false, status: 500, error: 'guard-config-invalid', message: '护栏配置文件不是有效 JSON，未改动' };
    }
  }
  const next = { ...existing, ...patch };
  try {
    fs.mkdirSync(path.dirname(paths.configPath), { recursive: true });
    fs.writeFileSync(paths.configPath, JSON.stringify(next, null, 2) + '\n', 'utf8');
  } catch (error) {
    return { ok: false, status: 500, error: 'guard-config-write', message: errorText(error).slice(0, 160) };
  }
  const { config } = loadGuardConfig(process.env);
  return { ok: true, config: guardPublicConfig(config), configPath: paths.configPath, needsRestart: true, message: '已保存；重启 DSH 后生效' };
}

/**
 * 审查台一次只跑一个交互任务。取消是真的中止：AbortController 传给 audit，状态
 * running → cancelling → cancelled；取消请求发出后立即释放任务槽，旧任务的收尾
 * 不会清掉新任务的 running。
 */
function makeJobs(deps: ServerDeps, webOrigin: string) {
  const jobs = new Map<string, ScanJob>();
  const controllers = new Map<string, AbortController>();
  let running: string | null = null;

  function prune() {
    const now = Date.now();
    for (const [id, job] of jobs) {
      if (job.state !== 'running' && job.state !== 'cancelling' && now - job.createdAt > JOB_TTL) {
        jobs.delete(id);
        controllers.delete(id);
      }
    }
  }

  function viewUrlFor(scanId: string): string | null {
    return webOrigin ? webOrigin + PREFIX + '/view#scan=' + scanId : null;
  }

  function applyProgress(job: ScanJob, event: unknown): void {
    if (!job || job.state === 'done' || job.state === 'error' || job.state === 'cancelled') return;
    const payload: Record<string, unknown> = event && typeof event === 'object' ? event as Record<string, unknown> : {};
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

  async function start(target: string, args: StartArgs): Promise<ScanJob> {
    prune();
    if (running) throw new Error('busy');
    const id = 'job-' + Date.now().toString(36) + '-' + crypto.randomBytes(3).toString('hex');
    const controller = new AbortController();
    const job: ScanJob = {
      id, target, state: 'running', progress: 5, message: '开始扫描', error: null,
      scanId: null, createdAt: Date.now(),
    };
    jobs.set(id, job);
    controllers.set(id, controller);
    running = id;
    const config: Record<string, unknown> = { ...deps.settings };
    void (async () => {
      try {
        job.message = '解析目标与源码';
        const runAudit = deps.runAudit || audit;
        const result = await runAudit(target, {
          ...args,
          config,
          // AuditOptions 把 viewUrlFor 标成返回 string，但 engine 在无 webOrigin 时实际按可空 URL 使用。
          viewUrlFor: viewUrlFor as NonNullable<AuditOptions['viewUrlFor']>,
          signal: controller.signal,
          onProgress: (event) => applyProgress(job, event),
        });
        if (result && result.scanId) job.scanId = result.scanId;
        job.progress = 100;
        job.message = '完成';
        job.state = 'done';
      } catch (error) {
        const aborted = controller.signal.aborted || isAbortError(error);
        if (aborted) {
          job.state = 'cancelled';
          job.message = '已取消';
          job.error = null;
        } else {
          job.state = 'error';
          job.error = errorText(error).slice(0, 300);
          job.message = '扫描失败';
        }
      } finally {
        controllers.delete(id);
        if (running === id) running = null;
      }
    })();
    return job;
  }

  function cancel(id: unknown): ScanJob | null {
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
 * @param webCtx scoped context（webCtx.webServer / webCtx.effect）
 * @param deps { ctx, settings, saveConfig, runAudit? }
 */
export function registerRoutes(webCtx: WebRouteContext, deps: ServerDeps) {
  const webServer = webCtx.webServer;
  const ctx = deps.ctx;
  const settings = deps.settings;
  const webOrigin = makeWebOrigin(webServer, ctx);
  const manager = makeJobs(deps, webOrigin);

  const register = (suffix: string, handler: RouteHandler) => webCtx.effect(
    () => webServer.register({
      kind: 'exact',
      path: PREFIX + suffix,
      // 旧版本审查台直接从浏览器打开；DSH 0.3 的默认 required 会返回 401。
      // 仅放行回环来源；写操作仍由 sameOrigin 检查保护。
      auth: 'anonymous',
      handler: (req, res) => {
        if (!req.socket || !isLoopbackAddress(req.socket.remoteAddress)) {
          sendJson(res, 403, { ok: false, error: 'loopback-only' });
          return;
        }
        Promise.resolve()
          .then(() => handler(req, res))
          .catch((error: unknown) => {
            if (!res.writableEnded) sendJson(res, 500, { ok: false, error: 'internal', message: errorText(error).slice(0, 300) });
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

  const configHandler: RouteHandler = async (req, res) => {
    if (req.method === 'GET') {
      sendJson(res, 200, configPayload());
      return;
    }
    if (req.method !== 'POST') { sendJson(res, 405, { ok: false, error: 'method-not-allowed' }); return; }
    if (!sameOrigin(req, webOrigin)) { sendJson(res, 403, { ok: false, error: 'cross-origin' }); return; }
    let payload: unknown;
    try { payload = await readBody(req); } catch (error) { sendJson(res, 400, { ok: false, error: errorText(error) }); return; }
    const checked = validateConfigPatch(payload);
    if (!checked.ok) {
      sendJson(res, 400, { ok: false, error: 'bad-config', field: checked.field, message: checked.message });
      return;
    }
    const patch = checked.patch;
    const saveConfig = deps.saveConfig;
    if (typeof saveConfig !== 'function') { sendJson(res, 503, { ok: false, error: 'config-editor-unavailable', message: '当前不能保存设置' }); return; }
    try {
      await saveConfig(patch);
      Object.assign(settings, normalizeConfig({ ...settings, ...patch }));
      sendJson(res, 200, configPayload());
    } catch (error) {
      sendJson(res, 500, { ok: false, error: 'config-failed', message: errorText(error).slice(0, 200) });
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

  register('/api/runtime-guard', (req, res) => {
    if (req.method !== 'GET') { sendJson(res, 405, { ok: false, error: 'method-not-allowed' }); return; }
    const url = new URL(req.url || '/', 'http://localhost');
    sendJson(res, 200, readRuntimeGuardState({
      limit: url.searchParams.get('limit') || 200,
      actor: url.searchParams.get('actor') || '',
      level: url.searchParams.get('level') || '',
      decision: url.searchParams.get('decision') || '',
    }));
  });

  register('/api/runtime-guard/config', async (req, res) => {
    if (req.method === 'GET') { sendJson(res, 200, readRuntimeGuardSettings()); return; }
    if (req.method !== 'POST') { sendJson(res, 405, { ok: false, error: 'method-not-allowed' }); return; }
    if (!sameOrigin(req, webOrigin)) { sendJson(res, 403, { ok: false, error: 'cross-origin' }); return; }
    let body: unknown;
    try { body = await readBody(req); } catch { sendJson(res, 400, { ok: false, error: 'bad-json' }); return; }
    const saved = saveRuntimeGuardSettings(body);
    sendJson(res, saved.ok ? 200 : saved.status, saved);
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
      const scan: ScanResult | null = store.loadScan(url.searchParams.get('id') || '');
      if (!scan) { sendJson(res, 404, { ok: false, error: 'not-found' }); return; }
      sendJson(res, 200, { ok: true, scan });
      return;
    }
    if (req.method !== 'POST') { sendJson(res, 405, { ok: false, error: 'method-not-allowed' }); return; }
    if (!sameOrigin(req, webOrigin)) { sendJson(res, 403, { ok: false, error: 'cross-origin' }); return; }
    let payload: unknown;
    try { payload = await readBody(req); } catch (error) { sendJson(res, 400, { ok: false, error: errorText(error) }); return; }
    const body = asRecord(payload);
    const target = String(body.target || '').trim();
    if (!target) { sendJson(res, 400, { ok: false, error: 'target-required' }); return; }
    if (manager.isRunning()) {
      sendJson(res, 409, { ok: false, error: 'busy', message: '已有扫描任务在运行，请等它结束或先取消。' });
      return;
    }
    try {
      const job = await manager.start(target, { deep: body.deep !== false, ref: body.ref ? String(body.ref) : null });
      sendJson(res, 200, { ok: true, jobId: job.id, job });
    } catch (error) {
      const reason = errorText(error);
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
    let payload: unknown;
    try { payload = await readBody(req); } catch (error) { sendJson(res, 400, { ok: false, error: errorText(error) }); return; }
    const job = manager.cancel(String(asRecord(payload).id || ''));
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
    let payload: unknown;
    try { payload = await readBody(req); } catch (error) { sendJson(res, 400, { ok: false, error: errorText(error) }); return; }
    try {
      const entries = addAllowEntry(payload, DEFAULT_ALLOWLIST_PATH);
      sendJson(res, 200, { ok: true, entries });
    } catch (error) {
      sendJson(res, 400, { ok: false, error: errorText(error) });
    }
  });

  register('/api/allowlist/delete', async (req, res) => {
    if (req.method !== 'POST') { sendJson(res, 405, { ok: false, error: 'method-not-allowed' }); return; }
    if (!sameOrigin(req, webOrigin)) { sendJson(res, 403, { ok: false, error: 'cross-origin' }); return; }
    let payload: unknown;
    try { payload = await readBody(req); } catch (error) { sendJson(res, 400, { ok: false, error: errorText(error) }); return; }
    try {
      const entries = removeAllowEntry(asRecord(payload).index, DEFAULT_ALLOWLIST_PATH);
      sendJson(res, 200, { ok: true, entries });
    } catch (error) {
      sendJson(res, 400, { ok: false, error: errorText(error) });
    }
  });

  register('/view', async (req, res) => {
    if (req.method !== 'GET') { sendJson(res, 405, { ok: false, error: 'method-not-allowed' }); return; }
    const nonce = crypto.randomBytes(18).toString('base64');
    const { renderViewHtml } = await loadViewModule();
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

export const internals = { pickConfig, sameOrigin, makeWebOrigin, makeJobs, listScansPage, previousScan, readRuntimeGuardState, isLoopbackAddress, readRuntimeGuardSettings, saveRuntimeGuardSettings };
