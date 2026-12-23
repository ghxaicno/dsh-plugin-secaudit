import { execFile } from 'node:child_process';

/**
 * 读取仓库状态：可执行文件写死为 git，参数是固定白名单。
 */
export function gitStatus(dir) {
  return new Promise((resolve, reject) => {
    const args = ['-C', dir, 'status', '--porcelain'];
    execFile('git', args, { cwd: dir }, (error, stdout) => {
      if (error) reject(error);
      else resolve(stdout);
    });
  });
}
