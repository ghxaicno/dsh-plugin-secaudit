/**
 * 运行时护栏的 Node API 钩子。
 *
 * 只做三件事：记录（全部风险事件）、高危时询问（模式 ask）、用户拒绝/超时后让调用失败。
 * 不是安全边界；原生模块、WASM、Worker、子进程、直接 syscall 和部分动态执行无法保证覆盖。
 */
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import childProcess from 'node:child_process';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import vm from 'node:vm';
import { syncBuiltinESMExports } from 'node:module';

import { attributeStack } from './attribution.mjs';
import { classifyFsRead, classifyFsWrite, classifyNetwork, isExemptActor, normalizeCommand, pathFromArg, sanitizeText } from './policy.mjs';

const INSTALLED = Symbol.for('secaudit.runtimeGuard.installed');

function deniedError(event) {
  const error = new Error('[secaudit 运行时护栏] 已拒绝 ' + (event.action || event.api || '操作') + '（' + (event.actor && event.actor.name || '未知来源') + '）');
  error.code = 'ESECAUDIT_GUARD_DENIED';
  return error;
}

function isWriteFlag(flags) {
  if (flags == null) return false;
  if (typeof flags === 'number') return (flags & (fs.constants.O_WRONLY | fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_TRUNC | fs.constants.O_APPEND)) !== 0;
  const text = String(flags);
  return /[wa+]/.test(text) && text !== 'rs' && text !== 'sr';
}

function extractHostAndPort(args) {
  const first = args && args[0];
  let host = '';
  let port = '';
  let protocol = '';
  if (typeof first === 'string' || first instanceof URL) {
    try {
      const parsed = new URL(String(first));
      host = parsed.hostname;
      port = parsed.port;
      protocol = parsed.protocol;
    } catch { /* ignore */ }
    const options = args[1] && typeof args[1] === 'object' && !Array.isArray(args[1]) ? args[1] : null;
    if (options && (options.hostname || options.host)) {
      host = options.hostname || String(options.host).split(':')[0];
      if (options.port) port = String(options.port);
    }
    return { host, port, protocol };
  }
  if (!first || typeof first !== 'object') return { host, port, protocol };
  const options = first;
  host = options.hostname || options.host || '';
  if (String(host).startsWith('[') && String(host).includes(']')) host = String(host).slice(1, String(host).indexOf(']'));
  else if (String(host).includes(':') && !String(host).includes('::')) host = String(host).split(':')[0];
  port = options.port != null ? String(options.port) : '';
  protocol = options.protocol || '';
  return { host: String(host || ''), port, protocol };
}

function extractConnectHost(args, defaultHost = 'localhost') {
  const first = args && args[0];
  if (typeof first === 'number') {
    return { host: typeof args[1] === 'string' ? args[1] : defaultHost, port: String(first) };
  }
  if (first && typeof first === 'object') {
    return { host: String(first.host || first.hostname || defaultHost), port: first.port != null ? String(first.port) : '' };
  }
  return { host: defaultHost, port: '' };
}

function extractFetchHost(args) {
  const input = args && args[0];
  let text = '';
  if (typeof input === 'string') text = input;
  else if (input instanceof URL) text = input.href;
  else if (input && typeof input === 'object' && typeof input.url === 'string') text = input.url;
  if (!text) return { host: '', port: '', protocol: '' };
  try {
    const parsed = new URL(text);
    return { host: parsed.hostname, port: parsed.port, protocol: parsed.protocol };
  } catch {
    return { host: '', port: '', protocol: '' };
  }
}

export function installHooks({ config, index, store, asker = null, onEvent = null }) {
  if (globalThis[INSTALLED]) return globalThis[INSTALLED];
  const installedFns = new Set();
  const original = {
    fs: {
      readFileSync: fs.readFileSync, readFile: fs.readFile, createReadStream: fs.createReadStream,
      writeFileSync: fs.writeFileSync, writeFile: fs.writeFile,
      appendFileSync: fs.appendFileSync, appendFile: fs.appendFile,
      createWriteStream: fs.createWriteStream,
      openSync: fs.openSync, open: fs.open,
      renameSync: fs.renameSync, rename: fs.rename,
      unlinkSync: fs.unlinkSync, unlink: fs.unlink,
      rmSync: fs.rmSync, rm: fs.rm,
      copyFileSync: fs.copyFileSync, copyFile: fs.copyFile,
    },
    fsp: {
      readFile: fsp.readFile, open: fsp.open,
      writeFile: fsp.writeFile, appendFile: fsp.appendFile,
      rename: fsp.rename, unlink: fsp.unlink, rm: fsp.rm, copyFile: fsp.copyFile,
    },
    childProcess: {
      exec: childProcess.exec, execSync: childProcess.execSync,
      execFile: childProcess.execFile, execFileSync: childProcess.execFileSync,
      spawn: childProcess.spawn, spawnSync: childProcess.spawnSync, fork: childProcess.fork,
    },
    http: { request: http.request, get: http.get },
    https: { request: https.request, get: https.get },
    net: { connect: net.connect, createConnection: net.createConnection },
    tls: { connect: tls.connect },
    vm: {
      runInThisContext: vm.runInThisContext, runInNewContext: vm.runInNewContext,
      runInContext: vm.runInContext,
    },
    fetch: globalThis.fetch,
    spawnSync: childProcess.spawnSync,
  };

  const state = { mode: config.mode, events: 0, asked: 0 };
  const attributor = {
    attribute() {
      const stack = new Error().stack || '';
      return attributeStack(stack, index);
    },
  };

  function actorRootOf(actor) {
    return actor && actor.root ? actor.root : null;
  }

  function performDecision(meta, attr) {
    const attribution = attr || attributor.attribute();
    const actor = attribution.actor;
    if (isExemptActor(actor, config)) return { allowed: true, exempt: true, actor };
    const event = {
      actor: { id: actor.id, name: actor.name, kind: actor.kind, trusted: actor.trusted === true, trustedByConfig: actor.trustedByConfig === true },
      source: safeSource(attribution.source, actor),
      category: meta.category,
      rule: meta.rule,
      severity: meta.severity,
      action: meta.action,
      api: meta.api,
      target: sanitizeText(meta.target || '', 420),
      extra: meta.extra || undefined,
    };
    let allowed = true;
    let decision = 'recorded';
    let detail;
    if (state.mode === 'ask' && meta.severity === 'high') {
      state.asked += 1;
      let result;
      try { result = asker ? asker(event) : { allowed: false, decision: 'error', detail: 'no-asker' }; } catch (error) {
        result = { allowed: false, decision: 'error', detail: String(error && error.message ? error.message : error).slice(0, 120) };
      }
      allowed = result.allowed === true;
      decision = result.decision || (allowed ? 'allowed' : 'denied');
      detail = result.detail;
    }
    store.append({ ...event, decision, ...(detail ? { detail } : {}) });
    state.events += 1;
    if (typeof onEvent === 'function') {
      try { onEvent({ event, events: state.events, asked: state.asked }); } catch { /* 状态刷新失败不影响主流程 */ }
    }
    return { allowed, event, actor };
  }

  function safeSource(source, actor) {
    if (!source || !source.file) return null;
    const file = String(source.file);
    const root = actorRootOf(actor);
    let relative = file;
    const normalizedFile = file.replace(/\\/g, '/').toLowerCase();
    const normalizedRoot = root ? root.replace(/\\/g, '/').toLowerCase() : '';
    if (root && normalizedFile.startsWith(normalizedRoot + '/')) {
      relative = file.slice(root.length + 1).replace(/\\/g, '/');
    }
    return { file: sanitizeText(relative, 260), line: Number(source.line) || null };
  }

  function readDecision(api, abs, attr) {
    const info = classifyFsRead(abs, { home: index.home, dshHome: index.dshHome });
    if (!info) return { allowed: true };
    if (info.category === 'dsh-data-read') {
      const attribution = attr || attributor.attribute();
      if (isExemptActor(attribution.actor, config)) return { allowed: true, exempt: true, actor: attribution.actor };
      const refined = classifyFsRead(abs, {
        home: index.home, dshHome: index.dshHome,
        actor: attribution.actor, actorRoot: actorRootOf(attribution.actor),
      });
      return performDecision({ ...refined, api, target: abs }, attribution);
    }
    return performDecision({ ...info, api, target: abs }, attr);
  }

  function writeDecision(api, abs, attr) {
    if (!abs) return { allowed: true };
    const attribution = attr || attributor.attribute();
    if (isExemptActor(attribution.actor, config)) return { allowed: true, exempt: true };
    const info = classifyFsWrite(abs, {
      home: index.home, dshHome: index.dshHome,
      actorRoot: actorRootOf(attribution.actor),
      actor: attribution.actor,
    });
    if (!info) return { allowed: true };
    return performDecision({ ...info, api, target: abs }, attribution);
  }

  function swap(target, key, factory) {
    const current = target[key];
    if (typeof current !== 'function' || installedFns.has(current)) return;
    const originalFn = current;
    const wrapped = factory(originalFn);
    installedFns.add(wrapped);
    target[key] = wrapped;
  }

  function invokeSync(api, abs, originalFn, thisArg, args, kind) {
    const decision = kind === 'read' ? readDecision(api, abs) : writeDecision(api, abs);
    if (!decision.allowed) throw deniedError(decision.event);
    return originalFn.apply(thisArg, args);
  }

  function invokeCallback(api, abs, originalFn, thisArg, args, kind) {
    const decision = kind === 'read' ? readDecision(api, abs) : writeDecision(api, abs);
    if (decision.allowed) return originalFn.apply(thisArg, args);
    const callback = [...args].reverse().find((item) => typeof item === 'function');
    const error = deniedError(decision.event);
    if (callback) {
      process.nextTick(() => callback(error));
      return undefined;
    }
    throw error;
  }

  function invokePromise(api, abs, originalFn, thisArg, args, kind) {
    const decision = kind === 'read' ? readDecision(api, abs) : writeDecision(api, abs);
    if (!decision.allowed) return Promise.reject(deniedError(decision.event));
    try { return originalFn.apply(thisArg, args); } catch (error) { return Promise.reject(error); }
  }

  // ---- fs 读敏感路径 ----
  for (const name of ['readFileSync', 'createReadStream']) {
    swap(fs, name, (orig) => function guardedFsRead(...args) {
      const abs = pathFromArg(args[0]);
      if (abs) return invokeSync('fs.' + name, abs, orig, this, args, 'read');
      return orig.apply(this, args);
    });
  }
  for (const name of ['readFile']) {
    swap(fs, name, (orig) => function guardedFsRead(...args) {
      const abs = pathFromArg(args[0]);
      if (abs) return invokeCallback('fs.' + name, abs, orig, this, args, 'read');
      return orig.apply(this, args);
    });
  }
  for (const name of ['openSync', 'open']) {
    const callback = name === 'open';
    swap(fs, name, (orig) => function guardedFsOpen(...args) {
      const abs = pathFromArg(args[0]);
      if (!abs) return orig.apply(this, args);
      const write = isWriteFlag(args[1]);
      if (write) return callback ? invokeCallback('fs.' + name, abs, orig, this, args, 'write') : invokeSync('fs.' + name, abs, orig, this, args, 'write');
      return callback ? invokeCallback('fs.' + name, abs, orig, this, args, 'read') : invokeSync('fs.' + name, abs, orig, this, args, 'read');
    });
  }
  for (const name of ['writeFileSync', 'appendFileSync', 'createWriteStream', 'renameSync', 'unlinkSync', 'rmSync', 'copyFileSync']) {
    swap(fs, name, (orig) => function guardedFsWrite(...args) {
      const pathIndex = name === 'copyFileSync' || name === 'renameSync' ? (name === 'copyFileSync' ? 1 : 1) : 0;
      const abs = pathFromArg(args[pathIndex]);
      if (abs) return invokeSync('fs.' + name, abs, orig, this, args, 'write');
      return orig.apply(this, args);
    });
  }
  for (const name of ['writeFile', 'appendFile', 'rename', 'unlink', 'rm', 'copyFile']) {
    swap(fs, name, (orig) => function guardedFsWrite(...args) {
      const pathIndex = name === 'copyFile' ? 1 : name === 'rename' ? 1 : 0;
      const abs = pathFromArg(args[pathIndex]);
      if (abs) return invokeCallback('fs.' + name, abs, orig, this, args, 'write');
      return orig.apply(this, args);
    });
  }
  // fs.promises
  for (const name of ['readFile', 'open']) {
    swap(fsp, name, (orig) => function guardedFspRead(...args) {
      const abs = pathFromArg(args[0]);
      if (!abs) return orig.apply(this, args);
      if (name === 'open') {
        const info = classifyFsRead(abs, { home: index.home, dshHome: index.dshHome });
        if (!isWriteFlag(args[1]) && !info) return orig.apply(this, args);
        return isWriteFlag(args[1]) ? invokePromise('fs.promises.' + name, abs, orig, this, args, 'write') : invokePromise('fs.promises.' + name, abs, orig, this, args, 'read');
      }
      return invokePromise('fs.promises.' + name, abs, orig, this, args, 'read');
    });
  }
  for (const name of ['writeFile', 'appendFile', 'rename', 'unlink', 'rm', 'copyFile']) {
    swap(fsp, name, (orig) => function guardedFspWrite(...args) {
      const pathIndex = name === 'copyFile' || name === 'rename' ? 1 : 0;
      const abs = pathFromArg(args[pathIndex]);
      if (abs) return invokePromise('fs.promises.' + name, abs, orig, this, args, 'write');
      return orig.apply(this, args);
    });
  }

  // ---- 子进程 ----
  for (const name of ['exec', 'execSync', 'execFile', 'execFileSync', 'spawn', 'spawnSync', 'fork']) {
    swap(childProcess, name, (orig) => function guardedChildProcess(...args) {
      const command = name === 'exec' || name === 'execSync' ? args[0] : args[0];
      const argv = Array.isArray(args[1]) ? args[1] : [];
      const info = {
        category: 'child-process', rule: 'child-process', severity: 'high',
        action: '启动子进程', target: normalizeCommand(command, argv), api: 'child_process.' + name,
      };
      const decision = performDecision(info);
      if (!decision.allowed) throw deniedError(decision.event);
      return orig.apply(this, args);
    });
  }

  // ---- 网络 ----
  function guardNetwork(api, target, allowCall, denyCall) {
    const choice = classifyNetwork(target.host, config.trustedDomains || []);
    const info = {
      ...choice, api, target: (target.host || '(unknown)') + (target.port ? ':' + target.port : ''),
      extra: { protocol: target.protocol || undefined, host: target.host || undefined, port: target.port || undefined },
    };
    const decision = performDecision(info);
    if (!decision.allowed) return denyCall(deniedError(decision.event));
    return allowCall();
  }
  if (typeof original.fetch === 'function') {
    globalThis.fetch = function guardedFetch(...args) {
      const target = extractFetchHost(args);
      return guardNetwork('fetch', target,
        () => original.fetch.apply(this, args),
        (error) => Promise.reject(error));
    };
  }
  for (const [mod, modName] of [[http, 'http'], [https, 'https']]) {
    for (const name of ['request', 'get']) {
      swap(mod, name, (orig) => function guardedHttp(...args) {
        const target = extractHostAndPort(args);
        return guardNetwork(modName + '.' + name, target,
          () => orig.apply(this, args),
          (error) => { throw error; });
      });
    }
  }
  for (const name of ['connect', 'createConnection']) {
    swap(net, name, (orig) => function guardedNet(...args) {
      const target = extractConnectHost(args, 'localhost');
      return guardNetwork('net.' + name, target, () => orig.apply(this, args), (error) => { throw error; });
    });
  }
  swap(tls, 'connect', (orig) => function guardedTls(...args) {
    const target = extractConnectHost(args, 'localhost');
    return guardNetwork('tls.connect', target, () => orig.apply(this, args), (error) => { throw error; });
  });

  // ---- vm 动态执行 ----
  for (const name of ['runInThisContext', 'runInNewContext', 'runInContext']) {
    swap(vm, name, (orig) => function guardedVm(...args) {
      const code = String(args[0] == null ? '' : args[0]);
      const decision = performDecision({
        category: 'dynamic-code', rule: 'dynamic-code', severity: 'high', action: '动态执行代码',
        api: 'vm.' + name, target: '[代码长度 ' + code.length + ']',
      });
      if (!decision.allowed) throw deniedError(decision.event);
      return orig.apply(this, args);
    });
  }

  // ESM 的具名导入在模块链接时取快照；改完 CJS 导出后同步一次，之后加载的插件
  // `import { readFileSync } from 'node:fs'` 才会拿到带护栏的函数。
  syncBuiltinESMExports();

  globalThis[INSTALLED] = { state, original };
  return globalThis[INSTALLED];
}
