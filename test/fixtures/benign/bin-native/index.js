import { execFileSync } from 'node:child_process';

/** 调用随包分发的本地辅助程序（只读硬件信息）。 */
export function hardwareInfo() {
  return execFileSync('./bin/tool.exe', ['--json'], { encoding: 'utf8' });
}
