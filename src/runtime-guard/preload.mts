/**
 * NODE_OPTIONS=--import 的预加载入口。
 * 只有在 DSH desktop host 的 Node 模式中才激活；其他 Node/Electron 进程只导入后立即跳过。
 * 源文件是这个 .mts；由 `pnpm run build` 编译到 lib/runtime-guard/preload.mjs。
 */
import fs from 'node:fs';
import path from 'node:path';

function errorStack(error: unknown): string {
  return String(error && (error as { stack?: unknown }).stack ? (error as { stack: unknown }).stack : error);
}

let bootstrap: typeof import('./lib/bootstrap.mjs') | undefined;
try {
  bootstrap = await import('./lib/bootstrap.mjs');
} catch (error) {
  process.stderr.write('[secaudit-runtime-guard] preload import failed: ' + errorStack(error) + '\n');
}

if (bootstrap && bootstrap.shouldActivate(process.env, process.argv)) {
  try {
    bootstrap.installRuntimeGuard();
  } catch (error) {
    try {
      const config = await import('./lib/config.mjs');
      const paths = config.resolveGuardPaths(process.env);
      fs.mkdirSync(path.dirname(paths.eventLogPath), { recursive: true });
      fs.appendFileSync(path.join(path.dirname(paths.eventLogPath), 'bootstrap-error.log'), new Date().toISOString() + ' ' + errorStack(error) + '\n', 'utf8');
    } catch { /* ignore */ }
    process.stderr.write('[secaudit-runtime-guard] bootstrap failed: ' + String(error && (error as { message?: unknown }).message ? (error as { message: unknown }).message : error) + '\n');
  }
}
