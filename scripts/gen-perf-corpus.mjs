/**
 * 生成性能测试语料：默认 3000 个文件、合计约 30 MB。
 * 用法：node scripts/gen-perf-corpus.mjs [files] [kb]
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const files = Math.max(10, Number(process.argv[2]) || 3000);
const kb = Math.max(1, Number(process.argv[3]) || 10);
const root = path.join(os.tmpdir(), 'secaudit-perf-' + Date.now());
fs.mkdirSync(root, { recursive: true });
const payload = 'const value = Math.round(Math.random() * 1000);\n'.repeat(Math.ceil(kb * 1024 / 48)).slice(0, kb * 1024);
for (let index = 0; index < files; index += 1) {
  const dir = path.join(root, 'src', 'd' + (index % 50));
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'f' + index + '.js'), '// file ' + index + '\n' + payload, 'utf8');
}
console.log(root);
