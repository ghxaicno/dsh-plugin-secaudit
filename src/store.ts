/**
 * 扫描历史存储：scans/<id>.json + scans/index.jsonl + 报告文件。
 *
 * 所有读改写都在一把短文件锁里完成；索引行始终从存活的扫描 JSON 自愈，
 * 淘汰按 generatedAt（索引 time）从旧到新，并硬保留刚保存的 currentId。
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { LIMITS } from './const.js';
import { atomicWrite, atomicWriteJson, readJsonSafe } from './util.js';
import { withFileLock } from './file-lock.js';
import type { ScanResult } from './schema.js';

const LOCK_OPTIONS = { timeoutMs: 4000, staleMs: 120000, pollMs: 20 };

/** 索引行：从完整扫描结果里摘出的列表字段。 */
export interface ScanIndexRecord {
  id: string;
  target?: string;
  label?: string;
  kind?: string;
  time?: string;
  verdict?: string | null;
  decision?: string | null;
  score?: number | null;
  durationMs?: number;
  counts?: Record<string, number>;
  coverage?: string;
  fileCount?: number | null;
  [key: string]: unknown;
}

export interface ScanListQuery {
  q?: unknown;
  limit?: unknown;
  offset?: unknown;
}

export interface ScanListPage {
  scans: ScanIndexRecord[];
  total: number;
}

export function dataRoot() {
  return path.join(process.env.DSH_HOME || path.join(os.homedir(), '.dsh'), 'secaudit');
}

export function scansDir() {
  const dir = path.join(dataRoot(), 'scans');
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

export function reportsDir() {
  const dir = path.join(os.homedir(), 'secaudit-reports');
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function indexFile() {
  return path.join(scansDir(), 'index.jsonl');
}

function lockFile() {
  return path.join(scansDir(), '.index.lock');
}

function withScanLock<T>(fn: () => T): T {
  return withFileLock(lockFile(), fn, LOCK_OPTIONS);
}

function safeId(id: unknown): string | null {
  return /^[A-Za-z0-9-]{6,64}$/.test(String(id || '')) ? String(id) : null;
}

function indexRecord(result: ScanResult): ScanIndexRecord {
  const scan = result.scan as { fileCount?: number | null } | null | undefined;
  return {
    id: result.scanId,
    target: result.target,
    label: result.label,
    kind: result.kind,
    time: result.generatedAt,
    verdict: (result.verdict && result.verdict.level) as string | null | undefined,
    decision: (result.decision && result.decision.level) as string | null | undefined,
    score: (result.verdict && result.verdict.score) as number | null | undefined,
    durationMs: result.durationMs,
    counts: result.counts,
    coverage: result.coverage,
    fileCount: scan ? scan.fileCount : null,
  };
}

function sortedDesc(records: readonly ScanIndexRecord[]): ScanIndexRecord[] {
  return [...records].sort((a, b) => {
    const time = String(b.time || '').localeCompare(String(a.time || ''));
    if (time) return time;
    return String(b.id || '').localeCompare(String(a.id || ''));
  });
}

function sortedAsc(records: readonly ScanIndexRecord[]): ScanIndexRecord[] {
  return [...records].sort((a, b) => {
    const ta = Date.parse(a.time ?? '');
    const tb = Date.parse(b.time ?? '');
    const na = Number.isFinite(ta) ? ta : 0;
    const nb = Number.isFinite(tb) ? tb : 0;
    if (na !== nb) return na - nb;
    return String(a.id || '').localeCompare(String(b.id || ''));
  });
}

function scanFileNames(dir: string): string[] {
  try {
    return fs.readdirSync(dir).filter((name) => name.endsWith('.json'));
  } catch {
    return [];
  }
}

function writeIndexFile(records: ScanIndexRecord[]): ScanIndexRecord[] {
  const text = sortedDesc(records).map((item) => JSON.stringify(item)).join('\n') + (records.length ? '\n' : '');
  atomicWrite(indexFile(), text);
  return records;
}

function rebuildIndexUnlocked(): ScanIndexRecord[] {
  const dir = scansDir();
  const records: ScanIndexRecord[] = [];
  for (const name of scanFileNames(dir)) {
    const id = name.slice(0, -5);
    if (safeId(id) !== id) continue;
    const data = readJsonSafe<unknown>(path.join(dir, name));
    if (data && typeof data === 'object' && safeId((data as { scanId?: unknown }).scanId) === id) {
      records.push(indexRecord(data as ScanResult));
    }
  }
  return writeIndexFile(records);
}

/** 逐行 JSON.parse；坏行与非对象行留给 ensureIndexUnlocked 的一致性检查处理。 */
function readIndexUnlocked(): unknown[] {
  const text = fs.readFileSync(indexFile(), 'utf8');
  return text.split('\n').filter(Boolean).map((line) => {
    try { return JSON.parse(line) as unknown; } catch { return null; }
  }).filter((item) => Boolean(item));
}

/**
 * 读索引；若缺失、损坏、与 scans/*.json 的 id 集合不一致或有重复行，就从 JSON 重建。
 * 必须在锁内调用。
 */
function ensureIndexUnlocked(): { records: ScanIndexRecord[]; rebuilt: boolean } {
  const dir = scansDir();
  const files = scanFileNames(dir);
  const fileIds = new Set(files.map((name) => name.slice(0, -5)).filter((id) => safeId(id) === id));
  let raw: unknown[] | null = null;
  try { raw = readIndexUnlocked(); } catch { raw = null; }
  if (!raw) return { records: rebuildIndexUnlocked(), rebuilt: true };
  // 原逻辑对每一行取 item && item.id；非对象行没有 id，会让一致性检查失败并触发重建。
  const ids: unknown[] = raw.map((item) => (item && typeof item === 'object' ? (item as { id?: unknown }).id : undefined));
  const unique = new Set(ids);
  const consistent = ids.every((id) => typeof id === 'string' && fileIds.has(id))
    && unique.size === ids.length
    && fileIds.size === unique.size;
  if (!consistent) return { records: rebuildIndexUnlocked(), rebuilt: true };
  // 一致性检查已保证每行都是带字符串 id 的对象；其余字段按索引行约定读取。
  return { records: sortedDesc(raw as ScanIndexRecord[]), rebuilt: false };
}

export function rebuildIndex(): ScanIndexRecord[] {
  return withScanLock(() => rebuildIndexUnlocked());
}

/**
 * @param options q 过滤、limit/offset 分页
 * @returns scans 为 q 过滤、时间倒序后的当前页
 */
export function listScans(options: ScanListQuery = {}): ScanListPage {
  const requested = Math.floor(Number(options.limit));
  const limit = Number.isFinite(requested) && requested > 0 ? Math.min(requested, 2000) : 50;
  const rawOffset = Math.floor(Number(options.offset));
  const offset = Number.isFinite(rawOffset) && rawOffset > 0 ? rawOffset : 0;
  const query = String(options.q || '').trim().toLowerCase();
  return withScanLock(() => {
    let { records } = ensureIndexUnlocked();
    if (query) records = records.filter((item) => String(item.target || '').toLowerCase().includes(query) || String(item.label || '').toLowerCase().includes(query));
    records = sortedDesc(records);
    return { scans: records.slice(offset, offset + limit), total: records.length };
  });
}

/**
 * 找同 target 的上一条扫描（完整对象）。
 * - currentId 给出：取该扫描在历史序列里的前一条；若当前已不在索引，则按 generatedAt 找更早的。
 * - currentId 为空：返回该 target 最新一条。
 */
export function findPreviousScan(target: unknown, currentId: unknown = null): ScanResult | null {
  const normTarget = (value: unknown): string => String(value == null ? '' : value).trim().toLowerCase().replace(/\\/g, '/');
  const wanted = normTarget(target);
  if (!wanted) return null;
  return withScanLock(() => {
    const { records } = ensureIndexUnlocked();
    const sameTarget = sortedDesc(records.filter((item) => normTarget(item.target) === wanted));
    if (!sameTarget.length) return null;
    let candidates: ScanIndexRecord[];
    if (currentId) {
      const position = sameTarget.findIndex((item) => item.id === currentId);
      if (position >= 0) candidates = sameTarget.slice(position + 1);
      else {
        const current = loadScan(currentId);
        if (!current) return null;
        const currentTime = String(current.generatedAt || '');
        candidates = sameTarget.filter((item) => String(item.time || '') < currentTime);
      }
    } else {
      candidates = sameTarget;
    }
    for (const item of candidates) {
      const scan = loadScan(item.id);
      if (scan) return scan;
    }
    return null;
  });
}

function pruneScansUnlocked(keep: unknown, currentId: string | null): string | null {
  const max = Number(keep) > 0 ? Math.min(Math.floor(Number(keep)), 2000) : LIMITS.maxScans;
  const dir = scansDir();
  const { records } = ensureIndexUnlocked();
  const keepIds = new Set<string>();
  if (currentId && records.some((item) => item.id === currentId)) keepIds.add(currentId);
  for (const item of sortedDesc(records)) {
    if (keepIds.size >= max) break;
    if (item.id === currentId) continue;
    keepIds.add(item.id);
  }
  // 扫描 JSON 里存在、但没进索引的 id 也已由 ensureIndexUnlocked 重建纳入；这里按 records 删。
  for (const item of records) {
    if (keepIds.has(item.id)) continue;
    try { fs.rmSync(path.join(dir, item.id + '.json'), { force: true }); } catch { /* 删不掉就保留在索引，下次自愈 */ keepIds.add(item.id); }
  }
  const remaining = records.filter((item) => keepIds.has(item.id));
  writeIndexFile(remaining);
  return currentId;
}

export function pruneScans(keep: unknown, currentId: string | null = null): string | null {
  return withScanLock(() => pruneScansUnlocked(keep, currentId));
}

/**
 * 保存新扫描。返回 id；索引不重复追加，keep 个按 generatedAt 淘汰且 currentId 必留。
 */
export function saveScan(result: ScanResult, options: { keepScans?: unknown } = {}): string {
  const id = safeId(result && result.scanId);
  if (!id) throw new Error('扫描历史 id 非法');
  const dir = scansDir();
  const clone: ScanResult = { ...result };
  delete (clone as { markdown?: unknown }).markdown;
  return withScanLock(() => {
    atomicWriteJson(path.join(dir, id + '.json'), clone);
    const { records } = ensureIndexUnlocked();
    const next = records.filter((item) => item.id !== id);
    next.push(indexRecord(result));
    writeIndexFile(next);
    pruneScansUnlocked(options.keepScans, id);
    return id;
  });
}

/**
 * 局部更新已存扫描（engine 在签票/报告落盘后补写 gate、notes 等），不新增索引行。
 * @returns 更新后的扫描对象；扫描不存在时抛错
 */
export function updateScan(id: unknown, patch: Record<string, unknown> = {}): ScanResult {
  const clean = safeId(id);
  if (!clean) throw new Error('扫描历史 id 非法');
  const dir = scansDir();
  const file = path.join(dir, clean + '.json');
  return withScanLock(() => {
    const current = readJsonSafe<ScanResult | null>(file, null);
    if (!current || typeof current !== 'object') throw new Error('扫描历史不存在：' + clean);
    const next: ScanResult = { ...current, ...patch, scanId: clean };
    delete (next as { markdown?: unknown }).markdown;
    atomicWriteJson(file, next);
    let { records } = ensureIndexUnlocked();
    records = records.filter((item) => item.id !== clean);
    records.push(indexRecord(next));
    writeIndexFile(records);
    return next;
  });
}

export function loadScan(id: unknown): ScanResult | null {
  const clean = safeId(id);
  if (!clean) return null;
  return readJsonSafe<ScanResult | null>(path.join(scansDir(), clean + '.json'), null);
}

export function writeReportFile(markdown: string, name: unknown, now: Date = new Date()): string {
  const dir = reportsDir();
  const safe = String(name || 'target').replace(/[\\/:*?"<>\|\s]+/g, '_').slice(0, 80) || 'target';
  const stamp = now.toISOString().replace(/[:.]/g, '-');
  const file = path.join(dir, safe + '-' + stamp + '.md');
  atomicWrite(file, markdown);
  return file;
}

export const internals = { sortedDesc, sortedAsc, ensureIndexUnlocked };
