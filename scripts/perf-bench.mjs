/**
 * 性能/最坏情况基准（2.2.0）。
 * 用法：node scripts/perf-bench.mjs [--quick] [--json]
 * 所有临时语料和 DSH_HOME 都在系统临时目录，跑完即清理，不写真实扫描历史。
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';

import { scanFile } from '../lib/scan.js';
import { collectMatches } from '../lib/match.js';
import { analyzeDoc } from '../lib/doc.js';
import { walkAsync } from '../lib/walk.js';
import { scanFiles } from '../lib/workers.js';
import { audit } from '../lib/engine.js';
import { combineFindings } from '../lib/combine.js';

const ARGS = new Set(process.argv.slice(2));
const QUICK = ARGS.has('--quick');
const JSON_OUT = ARGS.has('--json');
const tempRoots = [];
const realHome = process.env.DSH_HOME;

function tempDir(prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempRoots.push(dir);
  return dir;
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  return Math.round(sorted[Math.floor(sorted.length / 2)] * 10) / 10;
}

async function measure(fn, runs = 3) {
  const values = [];
  let last;
  for (let i = 0; i < runs; i += 1) {
    const start = performance.now();
    last = await fn();
    values.push(performance.now() - start);
  }
  return { ms: median(values), last };
}

function writeFile(root, rel, text) {
  const file = path.join(root, rel);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text, 'utf8');
}

function scanText(name, text) {
  const root = tempDir('secaudit-perf-one-');
  writeFile(root, name, text);
  try {
    return scanFile(root, { rel: name, size: Buffer.byteLength(text) });
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

async function main() {
  const results = [];
  const started = performance.now();

  // 1. 低熵长串：旧实现候选逐个切前缀 + 全行正则，84 KB 可放大到秒级。
  {
    const text = 'const s = "' + 'Aaaaaaaaaaaaaaaaaaa1 '.repeat(4000) + '";\n';
    const measured = await measure(() => scanText('a.js', text), 3);
    results.push({ case: 'entropy-84k', ms: measured.ms, target: '<100ms', size: text.length });
  }

  // 2. 1 MB 文档尾部 600 个 URL：旧 lineAt 每次从文件头数换行。
  {
    const links = Array.from({ length: 600 }, (_, i) => 'https://h' + i + '.example.org/path').join('\n');
    const text = '# doc\n' + 'x'.repeat(1_000_000) + '\n' + links + '\n';
    const measured = await measure(() => analyzeDoc(text, 'doc.md', {}, { kinds: ['doc'] }), 3);
    results.push({ case: 'line-index-eof', ms: measured.ms, target: '<150ms', domains: measured.last.domains.length });
  }

  // 3. 规则预编译/按上下文分组：旧实现每次调用都 new RegExp。
  {
    const measured = await measure(() => {
      let count = 0;
      for (let i = 0; i < 10000; i += 1) count += collectMatches('item' + String(i).padStart(5, '0'), ['string']).length;
      return count;
    }, 3);
    results.push({ case: 'collect-matches-10k', ms: measured.ms, target: '<20ms' });
  }

  // 4. 高重复 URL：旧实现同一字符串在 token 和 analysis.strings 各抽一次、域名数组无上限。
  {
    const lines = Array.from({ length: 10000 }, (_, i) => 'fetch("https://h' + i + '.example.com/a");').join('\n');
    const root = tempDir('secaudit-perf-domains-');
    writeFile(root, 'a.js', lines);
    writeFile(root, 'package.json', JSON.stringify({ name: 'perf-domains', version: '1.0.0' }));
    const scan = scanFile(root, { rel: 'a.js', size: Buffer.byteLength(lines) });
    const combined = await measure(() => combineFindings({ files: [scan] }), 3);
    const home = tempDir('secaudit-perf-home-');
    process.env.DSH_HOME = home;
    const auditStart = performance.now();
    const result = await audit(root, { config: { auditDeps: false, workerThreads: 1, keepScans: 10 }, writeReport: false });
    const auditMs = Math.round((performance.now() - auditStart) * 10) / 10;
    const scanDir = path.join(home, 'secaudit', 'scans');
    const scanFileJson = fs.readdirSync(scanDir).filter((name) => /^\d{8}T/.test(name) && name.endsWith('.json'))[0];
    const jsonBytes = scanFileJson ? fs.statSync(path.join(scanDir, scanFileJson)).size : 0;
    process.env.DSH_HOME = realHome;
    results.push({
      case: 'domains-10k', scanMs: Math.round((performance.now() - auditStart) * 10) / 10,
      combineMs: combined.ms, auditMs, domains: scan.domains.length, jsonBytes,
      target: 'combine <150ms; JSON ≤1MB; unique domain records',
    });
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(root, { recursive: true, force: true });
  }

  if (!QUICK) {
    // 5. 3000×10 KB 吞吐：单线程 vs 四线程。
    {
      const root = tempDir('secaudit-perf-throughput-');
      const payload = 'const value = Math.round(Math.random() * 1000);\n'.repeat(220).slice(0, 10 * 1024);
      for (let i = 0; i < 3000; i += 1) {
        const dir = path.join(root, 'src', 'd' + (i % 50));
        fs.mkdirSync(dir, { recursive: true });
        fs.writeFileSync(path.join(dir, 'f' + i + '.js'), '// file ' + i + '\n' + payload);
      }
      const walkStarted = performance.now();
      const walked = await walkAsync(root, { maxFiles: 6000 });
      const walkMs = Math.round((performance.now() - walkStarted) * 10) / 10;
      const single = await measure(() => scanFiles({ root, files: walked.files, options: {}, threads: 1 }), 1);
      const quad = await measure(() => scanFiles({ root, files: walked.files, options: {}, threads: 4 }), 1);
      results.push({
        case: 'throughput-3000x10k', files: walked.files.length, walkMs,
        scan1Ms: single.ms, scan4Ms: quad.ms, speedup: Math.round((single.ms / quad.ms) * 100) / 100,
        target: '4 threads ≥1.5× single; scan4 ≤1.8s target',
      });
      fs.rmSync(root, { recursive: true, force: true });
    }
  }

  const report = { generatedAt: new Date().toISOString(), node: process.version, quick: QUICK, totalMs: Math.round(performance.now() - started), results };
  if (JSON_OUT) console.log(JSON.stringify(report, null, 2));
  else {
    for (const item of results) {
      const pairs = Object.entries(item).filter(([key]) => key !== 'case').map(([key, value]) => key + '=' + value).join('  ');
      console.log(item.case + '  ' + pairs);
    }
    console.log('total=' + report.totalMs + 'ms');
  }
}

try {
  await main();
} finally {
  if (realHome === undefined) delete process.env.DSH_HOME;
  else process.env.DSH_HOME = realHome;
  for (const dir of tempRoots) {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* ignore */ }
  }
}
