/**
 * 人工 allowlist（工具只读；审查台人工操作才写）。
 *
 * 匹配格式保持 2.1 兼容：npm:name@version、github:owner/repo@commit-or-ref、local:<绝对路径>。
 * 可绑定 sha256（完整内容树）/ sha512（tarball）；硬阻断默认不可覆盖。
 * acceptHard 的 7 天上限从固定 addedAt 计算，绝不随评估时间滚动。
 */
import os from 'node:os';
import path from 'node:path';

import { HARD_RULE_IDS } from './const.js';
import { atomicWriteJson, readJsonSafe } from './util.js';
import { withFileLock } from './file-lock.js';
import type { Finding } from './schema.js';

export const DEFAULT_ALLOWLIST_PATH = path.join(os.homedir(), '.dsh', 'secaudit', 'allow.json');
const HARD_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
const LOCK_OPTIONS = { timeoutMs: 3000, staleMs: 30000, pollMs: 20 };

/** allow.json 里的一条人工放行记录；未知扩展字段在更新时原样保留。 */
export interface AllowEntry {
  match: string;
  reason?: string;
  addedAt?: string;
  expiresAt?: string;
  sha256?: string;
  sha512?: string;
  acceptHard?: boolean;
  [key: string]: unknown;
}

export interface AllowlistFile {
  path: string;
  entries: AllowEntry[];
  error: string | null;
}

/** 放行键生成所需的 target/来路信息（只声明实际读取的字段）。 */
export interface AllowlistSpec {
  kind?: string;
  pkg?: string;
  version?: string | null;
  repo?: string;
  ref?: string | null;
  dir?: string;
}

export interface AllowlistOriginMeta {
  version?: string | null;
  commit?: string | null;
  ref?: string | null;
}

export interface AllowlistOrigin {
  meta?: AllowlistOriginMeta | null;
}

export interface AllowlistFingerprint {
  sha256?: string;
  sha512?: string;
}

export interface AllowlistSourceLike {
  integrity?: { actual?: string | null } | null;
}

export interface AllowlistScanLike {
  contentHash?: string | null;
}

export interface EvaluateAllowlistInput {
  allowlist?: { entries?: readonly AllowEntry[] | null } | null;
  spec: AllowlistSpec;
  origin?: AllowlistOrigin | null;
  scan?: AllowlistScanLike | null;
  findings?: readonly Finding[] | null;
  fingerprint?: AllowlistFingerprint | null;
  now?: number;
}

export interface AllowlistEvaluation {
  matched: boolean;
  invalidExpiry?: boolean;
  expired?: boolean;
  hashMismatch?: boolean;
  error?: string;
  entry?: AllowEntry;
  weak?: boolean;
  weakHash?: boolean;
  weakExpiry?: boolean;
  hard?: string[];
  acceptHard?: boolean;
  hardOverridden?: boolean;
  acceptHardRejectReason?: string | null;
  reason?: string;
  expiresAt?: string | null;
}

export type ParsedDateField =
  | { state: 'missing'; time: null }
  | { state: 'invalid'; time: null }
  | { state: 'valid'; time: number };

function normKey(value: unknown): string {
  return String(value == null ? '' : value).trim().replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();
}

function normHash(value: unknown): string {
  return String(value == null ? '' : value).trim();
}

function isEntry(entry: unknown): entry is AllowEntry {
  if (!entry || typeof entry !== 'object') return false;
  const match = (entry as { match?: unknown }).match;
  return typeof match === 'string' && match.trim() !== '';
}

function parseDateField(value: unknown): ParsedDateField {
  if (value === undefined || value === null || value === '') return { state: 'missing', time: null };
  const time = value instanceof Date ? value.getTime() : Date.parse(String(value));
  if (!Number.isFinite(time)) return { state: 'invalid', time: null };
  return { state: 'valid', time };
}

function withAllowLock<T>(file: string, fn: () => T): T {
  return withFileLock(String(file) + '.lock', fn, LOCK_OPTIONS);
}

function writeAllowlistUnlocked(entries: AllowEntry[], file: string): AllowEntry[] {
  atomicWriteJson(file, { entries });
  return entries;
}

export function loadAllowlist(file: string = DEFAULT_ALLOWLIST_PATH): AllowlistFile {
  const raw = readJsonSafe<unknown>(file);
  if (raw == null) return { path: file, entries: [], error: null };
  if (typeof raw !== 'object' || !raw || !Array.isArray((raw as { entries?: unknown }).entries)) {
    return { path: file, entries: [], error: 'entries 不是数组' };
  }
  return { path: file, entries: (raw as { entries: unknown[] }).entries.filter(isEntry), error: null };
}

export function saveAllowlist(entries: AllowEntry[], file: string = DEFAULT_ALLOWLIST_PATH): AllowEntry[] {
  return withAllowLock(file, () => writeAllowlistUnlocked(entries, file));
}

export function targetKeys(spec: AllowlistSpec, origin?: AllowlistOrigin | null): string[] {
  const keys: string[] = [];
  if (spec.kind === 'npm') keys.push('npm:' + spec.pkg + '@' + (origin && origin.meta && origin.meta.version || spec.version || 'latest'));
  else if (spec.kind === 'github') keys.push('github:' + spec.repo + '@' + ((origin && origin.meta && (origin.meta.commit || origin.meta.ref)) || spec.ref || 'HEAD'));
  else if (spec.kind === 'local') keys.push('local:' + spec.dir);
  return keys.map(normKey);
}

export function fingerprintFor({ source, scan }: { source?: AllowlistSourceLike | null; scan?: AllowlistScanLike | null }): AllowlistFingerprint | null {
  const fingerprint: AllowlistFingerprint = {};
  if (scan && scan.contentHash) fingerprint.sha256 = scan.contentHash;
  if (source && source.integrity && source.integrity.actual) fingerprint.sha512 = source.integrity.actual;
  return Object.keys(fingerprint).length ? fingerprint : null;
}

export function evaluateAllowlist({ allowlist, spec, origin, scan, findings, fingerprint, now = Date.now() }: EvaluateAllowlistInput): AllowlistEvaluation {
  if (!allowlist || !Array.isArray(allowlist.entries) || !allowlist.entries.length) return { matched: false };
  const entries: readonly AllowEntry[] = allowlist.entries;
  const keys = new Set(targetKeys(spec, origin));
  const entry = entries.find((candidate) => keys.has(normKey(candidate.match)));
  if (!entry) return { matched: false };

  const expiresField = parseDateField(entry.expiresAt);
  if (expiresField.state === 'invalid') return { matched: false, invalidExpiry: true, error: 'expiresAt 不是合法时间' };
  if (expiresField.state === 'valid' && expiresField.time <= now) return { matched: false, expired: true };

  const hashBound = Boolean(entry.sha512 || entry.sha256);
  if (hashBound) {
    if (!fingerprint) return { matched: false, hashMismatch: true };
    if (entry.sha512 && normHash(entry.sha512) !== normHash(fingerprint.sha512)) return { matched: false, hashMismatch: true };
    if (entry.sha256 && normHash(entry.sha256) !== normHash(fingerprint.sha256)) return { matched: false, hashMismatch: true };
  }

  const hard: string[] = [];
  for (const finding of findings || []) {
    if (HARD_RULE_IDS.has(finding.ruleId)) hard.push(finding.title + (finding.file ? '（' + finding.file + '）' : ''));
  }

  const reason = typeof entry.reason === 'string' ? entry.reason.trim().slice(0, 300) : '';
  const acceptHard = entry.acceptHard === true;
  const expiryMissing = expiresField.state === 'missing';
  let hardOverridden = false;
  let acceptHardRejectReason: string | null = null;
  let effectiveExpires: number | null = expiresField.time;

  if (hard.length) {
    const addedField = parseDateField(entry.addedAt);
    if (!acceptHard) acceptHardRejectReason = null;
    else if (!hashBound) acceptHardRejectReason = 'acceptHard 必须同时绑定 sha256 或 sha512';
    else if (expiryMissing) acceptHardRejectReason = 'acceptHard 必须设置 expiresAt';
    else if (!reason) acceptHardRejectReason = 'acceptHard 必须写 reason';
    else if (addedField.state !== 'valid') acceptHardRejectReason = 'acceptHard 缺少有效的 addedAt，无法计算 7 天上限';
    else {
      const fixedCap = addedField.time + HARD_MAX_AGE_MS;
      effectiveExpires = Math.min(expiresField.time!, fixedCap);
      if (effectiveExpires <= now) {
        acceptHardRejectReason = 'acceptHard 已超过自 addedAt 起的 7 天上限';
      } else {
        hardOverridden = true;
      }
    }
  }

  return {
    matched: true,
    entry,
    weak: !hashBound || expiryMissing,
    weakHash: !hashBound,
    weakExpiry: expiryMissing,
    hard: [...new Set(hard)],
    acceptHard,
    hardOverridden,
    acceptHardRejectReason,
    reason,
    expiresAt: effectiveExpires === null ? null : new Date(effectiveExpires).toISOString(),
  };
}

/** 审查台人工新增：校验字段后写入。更新同 match 条目时保留最初的 addedAt。 */
export function addAllowEntry(input: unknown, file: string = DEFAULT_ALLOWLIST_PATH): AllowEntry[] {
  const payload: Record<string, unknown> = input && typeof input === 'object' ? input as Record<string, unknown> : {};
  const match = String(payload.match || '').trim();
  if (!match) throw new Error('match 必填（npm:name@version / github:owner/repo@ref / local:/path）');

  return withAllowLock(file, () => {
    const entries: AllowEntry[] = loadAllowlist(file).entries.map((entry) => ({ ...entry }));
    const index = entries.findIndex((item) => normKey(item.match) === normKey(match));
    const existing: AllowEntry | null = index >= 0 ? entries[index] : null;
    const now = Date.now();
    const existingAdded: ParsedDateField = existing ? parseDateField(existing.addedAt) : { state: 'missing', time: null };
    // 更新不能刷新 acceptHard 的 7 天计时；只有原本无有效 addedAt 的条目才补上当前时间。
    const addedTime = existingAdded.state === 'valid' ? existingAdded.time : now;

    const next: AllowEntry = existing ? { ...existing } : { match: '' };
    next.match = match;
    if ('reason' in payload) next.reason = String(payload.reason || '').trim().slice(0, 300);
    else if (typeof next.reason !== 'string') next.reason = '';
    next.addedAt = new Date(addedTime).toISOString();

    const has = (key: string): boolean => Object.prototype.hasOwnProperty.call(payload, key);
    for (const key of ['sha256', 'sha512'] as const) {
      if (!has(key)) continue;
      const value = normHash(payload[key]);
      if (value) next[key] = value;
      else delete next[key];
    }
    if (has('expiresAt')) {
      if (payload.expiresAt === null || payload.expiresAt === undefined || payload.expiresAt === '') delete next.expiresAt;
      else {
        const parsed = parseDateField(payload.expiresAt);
        if (parsed.state !== 'valid') throw new Error('expiresAt 必须是可解析的 ISO 时间');
        next.expiresAt = new Date(parsed.time).toISOString();
      }
    }
    if (has('acceptHard')) {
      if (payload.acceptHard === true) next.acceptHard = true;
      else delete next.acceptHard;
    }

    // 写盘前拒绝无法生效的硬覆盖，并要求把 7 天上限固化到 expiresAt。
    if (next.acceptHard === true) {
      const expiry = parseDateField(next.expiresAt);
      const fixedCap = addedTime + HARD_MAX_AGE_MS;
      if (!next.sha256 && !next.sha512) throw new Error('acceptHard 必须同时绑定 sha256 或 sha512');
      if (expiry.state === 'missing') throw new Error('acceptHard 必须设置 expiresAt');
      if (expiry.state === 'invalid') throw new Error('expiresAt 必须是可解析的 ISO 时间');
      if (!String(next.reason || '').trim()) throw new Error('acceptHard 必须写 reason');
      next.expiresAt = new Date(Math.min(expiry.time, fixedCap)).toISOString();
      if (Date.parse(next.expiresAt) <= now) throw new Error('acceptHard 的到期时间必须晚于当前时间（且不超过 addedAt 起 7 天）');
    }

    if (index >= 0) entries[index] = next;
    else entries.push(next);
    writeAllowlistUnlocked(entries, file);
    return entries;
  });
}

export function removeAllowEntry(index: unknown, file: string = DEFAULT_ALLOWLIST_PATH): AllowEntry[] {
  return withAllowLock(file, () => {
    const entries: AllowEntry[] = loadAllowlist(file).entries.map((entry) => ({ ...entry }));
    const position = Number(index);
    if (Number.isInteger(position) && position >= 0 && position < entries.length) entries.splice(position, 1);
    writeAllowlistUnlocked(entries, file);
    return entries;
  });
}

export const internals = { parseDateField, HARD_MAX_AGE_MS };
