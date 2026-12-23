/**
 * NODE_OPTIONS=--import 的预加载入口。
 * 只有在 DSH desktop host 的 Node 模式中才激活；其他 Node/Electron 进程只导入后立即跳过。
 */
import fs from 'node:fs';
import path from 'node:path';

let bootstrap;
try {
  bootstrap = await import('./lib/bootstrap.mjs');
} catch (error) {
  process.stderr.write('[secaudit-runtime-guard] preload import failed: ' + String(error && error.stack ? error.stack : error) + '\n');
}

if (bootstrap && bootstrap.shouldActivate(process.env, process.argv)) {
  try {
    bootstrap.installRuntimeGuard();
  } catch (error) {
    try {
      const config = await import('./lib/config.mjs');
      const paths = config.resolveGuardPaths(process.env);
      fs.mkdirSync(path.dirname(paths.logPath || paths.eventLogPath), { recursive: true });
      fs.appendFileSync(path.join(path.dirname(paths.eventLogPath), 'bootstrap-error.log'), new Date().toISOString() + ' ' + String(error && error.stack ? error.stack : error) + '\n', 'utf8');
    } catch { /* ignore */ }
    process.stderr.write('[secaudit-runtime-guard] bootstrap failed: ' + String(error && error.message ? error.message : error) + '\n');
  }
}
