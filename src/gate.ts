/**
 * 安装闸门：把一次“完整源码扫描”的结论绑定到不可变目标上，用一次作废。
 *
 * 边界：只拦 plugin_manager 的工具调用；拦不到 GUI 市场按钮、CLI 和真正下载后的解包。
 * 安全约定：校验/持久化失败一律拦截（fail-closed），显式 SECAUDIT_GATE=off 才关闭。
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { atomicWriteJson, readJsonSafe } from './util.js';
import { withFileLock } from './file-lock.js';
import { digestDirectory, isContentHash } from './content-digest.js';
import { identityFromScan, identityFromInstallTarget, isSelfTarget, keyFromSpec, keyFromInstallTarget } from './identity.js';
import type { TargetSpec } from './target.js';

const INSTALL_ACTIONS = new Set(['install_bundle', 'installBundle', 'install', 'add', 'update']);
const PASS_VERSION = 2;
const ALLOWED_DECISIONS = new Set(['allowed', 'allowed-by-allowlist', 'warn']);
const LOCK_OPTIONS = { timeoutMs: 3000, staleMs: 120000, pollMs: 20 };

/** identityFromScan()/identityFromInstallTarget() 的返回值里闸门消费到的字段（其余可忽略）。 */
interface ScanIdentity {
  kind?: string;
  pinned?: boolean;
  key?: string | null;
  reason?: string | null;
  raw?: unknown;
  version?: unknown;
  pkg?: string;
  registry?: string | null;
  integrity?: string | null;
  tarball?: string | null;
  repo?: string | null;
  ref?: string | null;
  commit?: string | null;
  subdir?: string | null;
  dir?: string;
}

/** 票里保存的制品摘要；字段随目标种类变化。校验时按 kind 逐项比对。 */
interface GateArtifact {
  pkg?: string;
  version?: unknown;
  registry?: string | null;
  integrity?: string | null;
  tarball?: string | null;
  repo?: string | null;
  commit?: string | null;
  ref?: string | null;
  subdir?: string;
  path?: string;
}

/** gate.json 里一条 v2 通行证（读取时经过 validPassShape 校验）。 */
interface GatePass {
  version: number;
  key: string;
  kind?: string;
  target?: string;
  decision?: string;
  coverage?: string;
  contentHash: string;
  artifact?: GateArtifact;
  scanId?: string | null;
  issuedAt?: number;
  expiresAt: number | string;
}

interface GatePassFile {
  version?: number;
  passes?: unknown[];
}

/** recordPass() 写入磁盘的票：每个字段都由本模块自己填满。 */
interface StoredGatePass extends GatePass {
  target: string;
  decision: string;
  coverage: string;
  artifact: GateArtifact;
  scanId: string | null;
  issuedAt: number;
  expiresAt: number;
}

export interface IssuedPass {
  version: number;
  target: string;
  decision: string;
  expiresAt: string;
  ttlMinutes: number;
  scanId: string | null;
}

export interface RevokeResult {
  revoked: boolean;
  key: string | null;
  count?: number;
}

/** 扫描结论里闸门需要的字段。 */
export interface GateScanInfo {
  contentHash?: unknown;
  gaps?: unknown[];
  gapCount?: unknown;
  truncated?: unknown;
}

export interface RecordPassInput {
  spec?: TargetSpec | null;
  /** 原样转交给 identityFromScan 判定实际制品；闸门本身不读来路元数据。 */
  origin?: unknown;
  scan?: GateScanInfo | null;
  decision?: unknown;
  coverage?: string;
  ttlMinutes?: unknown;
  scanId?: unknown;
}

export interface RevokePassInput {
  key?: unknown;
  spec?: TargetSpec | null;
  origin?: unknown;
  reason?: unknown;
}

export type RevokeInput = string | RevokePassInput | TargetSpec | null | undefined;

interface VerifyResult {
  ok: boolean;
  reason?: string;
  detail?: string;
}

interface IssueReasonInput {
  scan?: GateScanInfo | null;
  decision?: unknown;
  coverage?: string;
  identity?: ScanIdentity | null;
}

interface GateOutcome {
  allow: boolean;
  reason?: string;
  detail?: string | null;
}

interface PluginManagerExecution {
  name?: unknown;
  arguments?: unknown;
}

function dataRoot(): string {
  return path.join(process.env.DSH_HOME || path.join(os.homedir(), '.dsh'), 'secaudit');
}

function passFile(): string {
  return path.join(dataRoot(), 'gate.json');
}

function passLockFile(): string {
  return passFile() + '.lock';
}

function auditFile(): string {
  return path.join(dataRoot(), 'audit.log.jsonl');
}

function errorMessage(error: unknown): string {
  return String(error && (error as { message?: unknown }).message ? (error as { message: unknown }).message : error);
}

function appendAudit(entry: Record<string, unknown>): void {
  try {
    const file = auditFile();
    fs.mkdirSync(path.dirname(file), { recursive: true });
    try {
      if (fs.statSync(file).size > 1024 * 1024) fs.renameSync(file, file + '.1');
    } catch { /* 新文件 */ }
    fs.appendFileSync(file, JSON.stringify({ time: new Date().toISOString(), ...entry }) + '\n', 'utf8');
  } catch { /* 审计日志失败不改变放行/拦截结果 */ }
}

function withPassLock<T>(fn: () => T): T {
  return withFileLock(passLockFile(), fn, LOCK_OPTIONS);
}

function validPassShape(item: unknown): item is GatePass {
  if (!item || typeof item !== 'object') return false;
  const pass = item as Partial<GatePass>;
  return pass.version === PASS_VERSION && typeof pass.key === 'string' && Boolean(pass.key)
    && Number.isFinite(Number(pass.expiresAt)) && isContentHash(pass.contentHash);
}

/** 只读已签发且未过期的 v2 票；旧 gate.json 没有 version:2 的条目一律无效。 */
function loadPasses(now: number = Date.now()): GatePass[] {
  const raw = readJsonSafe<GatePassFile | null>(passFile());
  if (!raw || !Array.isArray(raw.passes)) return [];
  return raw.passes.filter((item): item is GatePass => validPassShape(item) && Number(item.expiresAt) > now);
}

function savePasses(passes: GatePass[]): void {
  fs.mkdirSync(path.dirname(passFile()), { recursive: true });
  atomicWriteJson(passFile(), { version: PASS_VERSION, passes });
}

function decisionLevel(decision: unknown): string {
  if (typeof decision === 'string') return decision;
  if (decision && typeof decision === 'object') {
    const level = (decision as { level?: unknown }).level;
    if (typeof level === 'string') return level;
  }
  return '';
}

function hasGaps(scan: GateScanInfo | null | undefined): boolean {
  return Boolean(scan && ((Array.isArray(scan.gaps) && scan.gaps.length) || Number(scan.gapCount) > 0 || scan.truncated === true));
}

function artifactFor(identity: ScanIdentity): GateArtifact {
  if (identity.kind === 'npm') {
    return {
      pkg: identity.pkg,
      version: identity.version,
      registry: identity.registry,
      integrity: identity.integrity || null,
      tarball: identity.tarball || null,
    };
  }
  if (identity.kind === 'github') {
    return { repo: identity.repo, commit: identity.commit, ref: identity.ref || null, subdir: identity.subdir || '' };
  }
  if (identity.kind === 'local') return { path: identity.dir };
  return {};
}

function issueReason({ scan, decision, coverage, identity }: IssueReasonInput): string | null {
  if (!ALLOWED_DECISIONS.has(decisionLevel(decision))) return 'decision-not-allowed';
  if (coverage !== 'full' || hasGaps(scan)) return 'coverage-not-full';
  if (!identity || !identity.pinned || !identity.key) return identity && identity.reason ? identity.reason : 'identity-not-pinned';
  if (!scan || !isContentHash(scan.contentHash)) return 'content-hash-missing';
  if (identity.kind === 'npm') {
    if (!identity.version) return 'npm-version-unresolved';
    if (!identity.integrity) return 'npm-integrity-missing';
  }
  if (identity.kind === 'github' && !identity.commit) return 'github-commit-missing';
  return null;
}

function revokeKeyUnlocked(key: string, { reason = 'revoked', target = null }: { reason?: unknown; target?: unknown } = {}): RevokeResult {
  if (!key) return { revoked: false, key: null };
  const passes = loadPasses();
  const remaining = passes.filter((item) => item.key !== key);
  const removed = passes.length - remaining.length;
  if (removed > 0) savePasses(remaining);
  appendAudit({ action: 'revoke', key, target, reason, revoked: removed });
  return { revoked: removed > 0, key, count: removed };
}

/**
 * 扫描结论落定后调用：可签发时写入绑定精确制品的票；blocked / needs-approval /
 * partial / 有 gaps / 失败都会撤销同 key 旧票。持久化失败会抛错，调用方不得视为已签票。
 */
export function recordPass({
  spec = null,
  origin = null,
  scan = null,
  decision = null,
  coverage = 'full',
  ttlMinutes = 10,
  scanId = null,
}: RecordPassInput = {}): IssuedPass | null {
  const identity: ScanIdentity = identityFromScan(spec, origin);
  const reason = issueReason({ scan, decision, coverage, identity });
  const target = spec && spec.label ? spec.label : null;
  if (reason) {
    const keyToRevoke = identity ? identity.key : null;
    if (keyToRevoke) {
      try {
        withPassLock(() => revokeKeyUnlocked(keyToRevoke, { reason, target }));
      } catch (error) {
        // 撤票失败抛出：让调用方知道旧票可能仍存在，不能当作安全状态。
        throw error;
      }
    }
    return null;
  }

  const passKey = identity && identity.key ? identity.key : null;
  if (!passKey) return null;
  if (!scan || typeof scan.contentHash !== 'string') return null;
  const contentHash = scan.contentHash;

  const ttl = Math.min(60, Math.max(1, Number(ttlMinutes) || 10));
  const now = Date.now();
  const rawTarget = typeof identity.raw === 'string' && identity.raw ? identity.raw : '';
  const record: StoredGatePass = {
    version: PASS_VERSION,
    key: passKey,
    kind: identity.kind,
    target: target || rawTarget || passKey,
    decision: decisionLevel(decision),
    coverage: 'full',
    contentHash,
    artifact: artifactFor(identity),
    scanId: scanId == null ? null : String(scanId),
    issuedAt: now,
    expiresAt: now + ttl * 60000,
  };
  withPassLock(() => {
    const passes = loadPasses(now).filter((item) => item.key !== record.key);
    passes.push(record);
    savePasses(passes);
  });
  appendAudit({ action: 'issue', key: record.key, target: record.target, decision: record.decision, ttlMinutes: ttl, scanId: record.scanId });
  return {
    version: PASS_VERSION,
    target: record.target,
    decision: record.decision,
    expiresAt: new Date(record.expiresAt).toISOString(),
    ttlMinutes: ttl,
    scanId: record.scanId,
  };
}

/**
 * 撤销票。支持 revokePass({spec, origin, reason})、revokePass(spec, origin) 或 revokePass('key')。
 * 撤票写盘失败会抛错，调用方不能忽略。
 */
export function revokePass(input: RevokeInput = {}, maybeOrigin: unknown = null): RevokeResult {
  let key: string | null = null;
  let reason = 'revoked';
  let target: string | null = null;
  if (typeof input === 'string') {
    key = input;
  } else if (input && typeof input === 'object' && 'kind' in input && typeof (input as { kind?: unknown }).kind === 'string') {
    // revokePass(spec, origin) 兼容写法
    const spec = input as TargetSpec;
    const identity = identityFromScan(spec, maybeOrigin);
    key = identity.key || null;
    target = spec.label || null;
  } else if (input && typeof input === 'object') {
    const options = input as RevokePassInput;
    if (options.key) key = String(options.key);
    else {
      const identity = identityFromScan(options.spec || null, options.origin ?? null);
      key = identity.key || null;
      target = options.spec && options.spec.label ? options.spec.label : null;
    }
    if (options.reason) reason = String(options.reason);
  }
  if (!key) return { revoked: false, key: null, count: 0 };
  const passKey = key;
  return withPassLock(() => revokeKeyUnlocked(passKey, { reason, target }));
}

function verifyPass(pass: GatePass, identity: ScanIdentity, target: unknown): VerifyResult {
  if (!validPassShape(pass)) return { ok: false, reason: 'invalid-pass' };
  if (pass.kind !== identity.kind) return { ok: false, reason: 'kind-mismatch' };
  if (identity.kind === 'local') {
    const current = digestDirectory(identity.dir as string, { maxFiles: 20000 });
    if (!current.complete || !current.hash) {
      return { ok: false, reason: 'content-unverifiable', detail: (current.gaps[0] && current.gaps[0].kind) || 'incomplete' };
    }
    if (current.hash !== pass.contentHash) return { ok: false, reason: 'content-changed' };
    return { ok: true };
  }
  if (identity.kind === 'npm') {
    const artifact = pass.artifact || {};
    if (artifact.pkg !== identity.pkg || artifact.version !== identity.version || artifact.registry !== identity.registry
      || !artifact.integrity || typeof artifact.integrity !== 'string') {
      return { ok: false, reason: 'artifact-mismatch' };
    }
    return { ok: true };
  }
  if (identity.kind === 'github') {
    const artifact = pass.artifact || {};
    if (artifact.repo !== identity.repo || artifact.commit !== identity.commit || (artifact.subdir || '') !== (identity.subdir || '')) {
      return { ok: false, reason: 'artifact-mismatch' };
    }
    return { ok: true };
  }
  return { ok: false, reason: 'unsupported-identity' };
}

function blockMessage(target: unknown, reason: unknown): string {
  const where = target ? '目标 ' + target + ' ' : '';
  if (reason === 'no-pass') {
    return '[secaudit 安装闸门] ' + where + '没有有效的审查通行证。先运行 secaudit_scan 审查；blocked 时先让主人确认或加 allowlist。通行证只对同一精确目标、用一次作废。';
  }
  if (reason === 'content-changed') {
    return '[secaudit 安装闸门] ' + where + '在审查后发生了变化（完整内容摘要不一致），请重新扫描再安装。';
  }
  if (reason === 'content-unverifiable') {
    return '[secaudit 安装闸门] ' + where + '当前无法完成内容摘要校验（读失败或超出预算），已按失败关闭拦截。请检查目录权限/体积后重新扫描。';
  }
  if (reason === 'artifact-mismatch' || reason === 'kind-mismatch' || reason === 'invalid-pass') {
    return '[secaudit 安装闸门] ' + where + '的通行证与本次安装的精确制品不一致或已失效，请重新扫描后再安装。';
  }
  if (reason === 'npm-version-required' || reason === 'github-commit-required' || reason === 'identity-not-pinned') {
    return '[secaudit 安装闸门] ' + where + '无法确定精确制品（npm 需 name@精确版本，GitHub 需完整 commit），不能用 latest/分支名对应旧票。请指定精确版本/commit 后重扫。';
  }
  if (reason === 'registry-invalid' || reason === 'npm-registry-invalid') {
    return '[secaudit 安装闸门] ' + where + '的 registry 无法识别，不能匹配审查通行证。';
  }
  return '[secaudit 安装闸门] ' + where + '未通过通行证校验（' + reason + '）。请重新扫描后再安装。';
}

/** ToolGuard：只处理 plugin_manager 的安装类 action。 */
export function gateCheck(execution: unknown): string | undefined {
  if (process.env.SECAUDIT_GATE === 'off') return undefined;
  if (!execution || typeof execution !== 'object') return undefined;
  const call = execution as PluginManagerExecution;
  if (call.name !== 'plugin_manager') return undefined;
  const rawArgs = call.arguments;
  const args: Record<string, unknown> = rawArgs && typeof rawArgs === 'object' ? rawArgs as Record<string, unknown> : {};
  const action = String(args.action || '');
  if (!INSTALL_ACTIONS.has(action)) return undefined;
  const target = String(args.target || args.package || args.source || '');
  if (!target) return undefined;

  let self = false;
  try {
    self = isSelfTarget(target);
  } catch (error) {
    const detail = errorMessage(error).slice(0, 160);
    appendAudit({ action: 'block', key: null, target, reason: 'self-check-error', detail });
    return '[secaudit 安装闸门] 无法确认目标身份（' + detail + '），已按失败关闭拦截。';
  }
  if (self) return undefined;

  let identity: ScanIdentity;
  try {
    identity = identityFromInstallTarget(target, { registry: args.registry });
  } catch (error) {
    identity = { pinned: false, key: null, reason: 'identity-error' };
  }
  if (!identity.pinned || !identity.key) {
    appendAudit({ action: 'block', key: null, target, reason: identity.reason || 'unpinned' });
    return blockMessage(target, identity.reason || 'identity-not-pinned');
  }
  const identityKey = identity.key;

  try {
    const outcome: GateOutcome = withPassLock(() => {
      const passes = loadPasses();
      const pass = passes.find((item) => item.key === identityKey);
      if (!pass) return { allow: false, reason: 'no-pass' };
      const checked = verifyPass(pass, identity, target);
      if (!checked.ok) return { allow: false, reason: checked.reason, detail: checked.detail || null };
      const remaining = passes.filter((item) => item.key !== identityKey);
      // 先持久化“消费掉”再放行；写失败会抛出到外层，按失败关闭处理。
      savePasses(remaining);
      appendAudit({ action: 'allow', key: identityKey, target, decision: pass.decision, scanId: pass.scanId || null });
      return { allow: true };
    });
    if (!outcome.allow) {
      appendAudit({ action: 'block', key: identityKey, target, reason: outcome.reason, detail: outcome.detail || undefined });
      return blockMessage(target, outcome.reason);
    }
    return undefined;
  } catch (error) {
    const detail = errorMessage(error).slice(0, 160);
    appendAudit({ action: 'block', key: identityKey, target, reason: 'gate-error', detail });
    return '[secaudit 安装闸门] 无法完成通行证校验/消费（' + detail + '），已按失败关闭拦截。修复 ~/.dsh/secaudit 的权限或锁后重扫；确需绕过可显式设置 SECAUDIT_GATE=off。';
  }
}

export function gateStatus(): { enabled: boolean; passes: number; nextExpiry: string | null } {
  const passes = loadPasses();
  return {
    enabled: process.env.SECAUDIT_GATE !== 'off',
    passes: passes.length,
    nextExpiry: passes.length ? new Date(Math.min(...passes.map((item) => Number(item.expiresAt)))).toISOString() : null,
  };
}

/** 兼容旧调用：现在返回完整内容摘要，不再是元数据 quickHash。 */
export function quickHashOf(dir: unknown): string | null {
  try { return digestDirectory(dir).hash; } catch { return null; }
}

/** 测试用：清空通行证。 */
export function clearGatePasses(): void {
  try {
    withPassLock(() => savePasses([]));
  } catch { /* ignore */ }
}

export { keyFromSpec, keyFromInstallTarget };
