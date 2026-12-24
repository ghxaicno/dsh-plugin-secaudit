/**
 * 询问模式的原生确认框。只在 Windows 上可用；用户没点、点否或弹窗失败都拒绝。
 * 为了让询问本身不被护栏递归拦截，必须传入安装钩子前保存的 spawnSync。
 * 源文件是这个 .mts；由 `pnpm run build` 编译到 lib/runtime-guard/lib/ask.mjs。
 */
const PROMPT_SCRIPT = [
  'Add-Type -AssemblyName System.Windows.Forms | Out-Null',
  "$r=[System.Windows.Forms.MessageBox]::Show($env:SECAUDIT_GUARD_PROMPT,'secaudit 运行时护栏',[System.Windows.Forms.MessageBoxButtons]::YesNo,[System.Windows.Forms.MessageBoxIcon]::Warning,[System.Windows.Forms.MessageBoxDefaultButton]::Button2)",
  'if($r -eq [System.Windows.Forms.DialogResult]::Yes){exit 0}else{exit 1}',
].join('; ');

export type AskDecision = 'allowed' | 'denied' | 'timeout' | 'error';

export interface AskResult {
  allowed: boolean;
  decision: AskDecision;
  detail?: string;
}

export interface AskEvent {
  actor?: { name?: unknown } | null;
  target?: unknown;
  action?: unknown;
  api?: unknown;
  timeoutSeconds?: number;
}

export type OriginalSpawnSync = (
  command: string,
  args: readonly string[],
  options: Record<string, unknown>,
) => { status?: number | null; error?: (Error & { code?: string }) | null } | undefined;

export interface AskConfig {
  askTimeoutSeconds?: unknown;
}

function errorText(error: unknown, max: number): string {
  const value = error && (error as { message?: unknown }).message ? (error as { message: unknown }).message : error;
  return String(value).slice(0, max);
}

function promptText(event: AskEvent): string {
  const who = event.actor && event.actor.name ? String(event.actor.name) : '未知来源';
  const target = String(event.target || '').slice(0, 400);
  return [
    '插件：' + who,
    '操作：' + String(event.action || event.api || '未知操作'),
    '目标：' + target,
    '',
    '允许本次操作吗？',
    '点是 = 仅本次允许；点否，或 ' + Math.round(event.timeoutSeconds || 30) + ' 秒内未选择，都会拒绝。',
  ].join('\n');
}

export function createAsker({ config, originalSpawnSync, platform = process.platform, env = process.env }: {
  config: AskConfig;
  originalSpawnSync: OriginalSpawnSync;
  platform?: string;
  env?: NodeJS.ProcessEnv;
}): (event: AskEvent) => AskResult {
  const timeoutMs = Math.max(3, Number(config.askTimeoutSeconds) || 30) * 1000;
  return function ask(event: AskEvent): AskResult {
    if (platform !== 'win32') return { allowed: false, decision: 'error', detail: 'non-windows-no-dialog' };
    const text = promptText({ ...event, timeoutSeconds: timeoutMs / 1000 });
    let result;
    try {
      result = originalSpawnSync('powershell.exe', [
        '-NoProfile', '-NonInteractive', '-STA', '-WindowStyle', 'Hidden', '-Command', PROMPT_SCRIPT,
      ], {
        env: { ...env, SECAUDIT_GUARD_PROMPT: text },
        encoding: 'utf8',
        timeout: timeoutMs,
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (error) {
      return { allowed: false, decision: 'error', detail: errorText(error, 160) };
    }
    if (result && result.error && result.error.code === 'ETIMEDOUT') return { allowed: false, decision: 'timeout' };
    if (result && result.status === 0) return { allowed: true, decision: 'allowed' };
    if (result && result.status === 1) return { allowed: false, decision: 'denied' };
    return { allowed: false, decision: 'error', detail: 'prompt-failed' };
  };
}
