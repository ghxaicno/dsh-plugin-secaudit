/**
 * 护栏事件落盘：JSONL + 小规模轮转；只用预加载前保存的原始 fs 方法，避免再次触发钩子。
 * 源文件是这个 .mts；由 `pnpm run build` 编译到 lib/runtime-guard/lib/store.mjs。
 */
import path from 'node:path';

import type { GuardConfig } from './config.mjs';

export interface EventStoreMeta {
  version?: string | null;
  startedAt?: string | null;
  profileDir?: string | null;
  actorSummary?: unknown;
}

export interface EventStore {
  append(event: Record<string, unknown>): void;
  writeStatus(extra?: Record<string, unknown>): void;
  paths: { logPath: string; statusPath: string };
}

export function createEventStore({ paths, config, originalFs, meta = {} }: {
  paths: { eventLogPath: string; statusPath: string };
  config: Pick<GuardConfig, 'mode' | 'logMaxBytes' | 'logKeep'>;
  originalFs: typeof import('node:fs');
  meta?: EventStoreMeta;
}): EventStore {
  // 必须抓函数引用，而不是原 fs 对象：钩子安装后会替换对象上的同名方法。
  const mkdirSync = originalFs.mkdirSync.bind(originalFs);
  const statSync = originalFs.statSync.bind(originalFs);
  const renameSync = originalFs.renameSync.bind(originalFs);
  const writeFileSync = originalFs.writeFileSync.bind(originalFs);
  let seq = 0;
  let size = 0;
  let ready = false;
  const logPath = paths.eventLogPath;
  const statusPath = paths.statusPath;

  function ensureDir(): void {
    try { mkdirSync(path.dirname(logPath), { recursive: true }); } catch { /* ignore */ }
    try { mkdirSync(path.dirname(statusPath), { recursive: true }); } catch { /* ignore */ }
  }

  try {
    ensureDir();
    size = statSync(logPath).size;
    ready = true;
  } catch {
    ready = true;
  }

  function rotateIfNeeded(): void {
    if (size <= config.logMaxBytes) return;
    const keep = Math.max(1, config.logKeep || 3);
    try {
      for (let index = keep - 1; index >= 1; index -= 1) {
        const from = logPath + '.' + index;
        const to = logPath + '.' + (index + 1);
        try { renameSync(from, to); } catch { /* older file may not exist */ }
      }
      try { renameSync(logPath, logPath + '.1'); } catch { /* ignore */ }
      size = 0;
    } catch { /* 日志轮转失败不影响主流程 */ }
  }

  function append(event: Record<string, unknown>): void {
    if (!ready) return;
    try {
      rotateIfNeeded();
      const record = { seq: ++seq, time: new Date().toISOString(), pid: process.pid, ...event };
      const line = JSON.stringify(record) + '\n';
      // 不用 fs.appendFileSync：Node 的 appendFileSync 会调用已被挂钩的 fs.writeFileSync。
      writeFileSync(logPath, line, { encoding: 'utf8', flag: 'a' });
      size += Buffer.byteLength(line);
    } catch { /* 日志失败不能破坏 DSH */ }
  }

  function writeStatus(extra: Record<string, unknown> = {}): void {
    try {
      ensureDir();
      const status = {
        version: meta.version || null,
        mode: config.mode,
        pid: process.pid,
        startedAt: meta.startedAt || null,
        updatedAt: new Date().toISOString(),
        profileDir: meta.profileDir || null,
        actorSummary: meta.actorSummary || null,
        eventLogPath: logPath,
        ...extra,
      };
      writeFileSync(statusPath, JSON.stringify(status, null, 2), 'utf8');
    } catch { /* ignore */ }
  }

  return { append, writeStatus, paths: { logPath, statusPath } };
}
