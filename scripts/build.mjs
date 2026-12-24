/**
 * 编译 src 目录下的 TypeScript 源（.ts、.mts）到 lib 下对应路径。
 * 运行前需要在 package 目录安装 devDependencies（typescript 和 @types/node）。
 */
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const tsc = path.join(root, 'node_modules', 'typescript', 'bin', 'tsc');
if (!fs.existsSync(tsc)) {
  console.error('找不到 TypeScript：请先在 package 目录运行 pnpm install（需要 devDependencies typescript）。');
  process.exit(1);
}
const result = spawnSync(process.execPath, [tsc, '-p', path.join(root, 'tsconfig.json')], { cwd: root, stdio: 'inherit' });
process.exit(result.status == null ? 1 : result.status);
