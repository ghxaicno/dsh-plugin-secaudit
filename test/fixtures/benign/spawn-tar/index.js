import { spawnSync } from 'node:child_process';

/**
 * 把 staging 目录打成 tar.gz：程序名和参数都是固定数组，路径来自调用方。
 */
export function packArchive(out, staging) {
  const args = ['-czf', out, '-C', staging, 'package'];
  const result = spawnSync('tar', args, { encoding: 'utf8' });
  if (result.status !== 0) throw new Error(result.stderr || 'tar failed');
  return result.status;
}
