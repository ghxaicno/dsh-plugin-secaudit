/**
 * 预加载引导：读配置 -> 建立插件索引 -> 安装钩子 -> 写状态文件。
 * 任何失败都不能阻止 DSH 启动；错误由 preload 写入 bootstrap-error.log。
 */
import fs from 'node:fs';
import path from 'node:path';
import * as childProcess from 'node:child_process';

import { GUARD_VERSION, loadGuardConfig } from './config.mjs';
import { buildPluginIndex } from './attribution.mjs';
import { createEventStore } from './store.mjs';
import { createAsker } from './ask.mjs';
import { installHooks } from './hooks.mjs';

const BOOTED = Symbol.for('secaudit.runtimeGuard.booted');

function inferRuntimeDir(argv = process.argv) {
  for (const arg of argv) {
    if (typeof arg === 'string' && /app\.asar[\\/]dsh$/i.test(arg)) return arg;
  }
  return '';
}

function actorSummary(index) {
  const rows = [];
  for (const actor of index.actors.values()) {
    rows.push({ id: actor.id, kind: actor.kind, trusted: actor.trusted === true, trustedByConfig: actor.trustedByConfig === true });
  }
  return rows;
}

function testAsker(value) {
  const decision = String(value || '').toLowerCase();
  if (decision === 'allow') return () => ({ allowed: true, decision: 'allowed' });
  if (decision === 'timeout') return () => ({ allowed: false, decision: 'timeout' });
  return () => ({ allowed: false, decision: 'denied' });
}

export function shouldActivate(env = process.env, argv = process.argv) {
  if (env.SECAUDIT_GUARD_TEST === '1' || env.SECAUDIT_GUARD_FORCE === '1') return true;
  if (env.ELECTRON_RUN_AS_NODE !== '1') return false;
  return argv.some((arg) => typeof arg === 'string' && /dsh-desktop-host[\\/]lib[\\/]index\.js/i.test(arg));
}

export function installRuntimeGuard({ env = process.env, argv = process.argv } = {}) {
  if (globalThis[BOOTED]) return globalThis[BOOTED];
  const { config, paths } = loadGuardConfig(env);
  const runtimeDir = paths.runtimeDir || inferRuntimeDir(argv);
  if (!config.enabled || config.mode === 'off') {
    const skipped = { installed: false, reason: 'disabled', config, paths, runtimeDir };
    globalThis[BOOTED] = skipped;
    return skipped;
  }
  const originalSpawnSync = childProcess.spawnSync;
  const index = buildPluginIndex({ profileDir: paths.profileDir, runtimeDir, config, originalFs: fs });
  index.home = paths.home;
  index.dshHome = paths.dshHome;
  index.profileDir = paths.profileDir;
  index.runtimeDir = runtimeDir;

  let asker = null;
  if (config.mode === 'ask') {
    if (env.SECAUDIT_GUARD_TEST === '1' && env.SECAUDIT_GUARD_TEST_ASK) asker = testAsker(env.SECAUDIT_GUARD_TEST_ASK);
    else asker = createAsker({ config, originalSpawnSync, env });
  }
  const startedAt = new Date().toISOString();
  const meta = {
    version: GUARD_VERSION,
    startedAt,
    profileDir: paths.profileDir,
    actorSummary: actorSummary(index),
  };
  const store = createEventStore({ paths, config, originalFs: fs, meta });
  let hooks = null;
  let statusTimer = null;
  let lastStatusWrite = 0;
  const liveStatus = (extra = {}) => store.writeStatus({
    eventLogPath: paths.eventLogPath,
    runtimeDir,
    profileDir: paths.profileDir,
    actors: actorSummary(index),
    events: hooks ? hooks.state.events : 0,
    asked: hooks ? hooks.state.asked : 0,
    bootstrapError: null,
    ...extra,
  });
  // 状态文件不必每条事件都写；500ms 内合并一次，足够页面近实时显示。
  function scheduleStatus() {
    if (statusTimer) return;
    const delay = Math.max(0, 500 - (Date.now() - lastStatusWrite));
    statusTimer = setTimeout(() => {
      statusTimer = null;
      lastStatusWrite = Date.now();
      try { liveStatus(); } catch { /* ignore */ }
    }, delay);
    if (typeof statusTimer.unref === 'function') statusTimer.unref();
  }
  hooks = installHooks({ config, index, store, asker, onEvent: scheduleStatus });
  lastStatusWrite = Date.now();
  liveStatus();
  process.once('exit', () => {
    if (statusTimer) clearTimeout(statusTimer);
    try {
      liveStatus({ stoppedAt: new Date().toISOString(), events: hooks.state.events, asked: hooks.state.asked });
    } catch { /* ignore */ }
  });
  const result = { installed: true, config, paths, index, store, hooks, runtimeDir };
  globalThis[BOOTED] = result;
  return result;
}
