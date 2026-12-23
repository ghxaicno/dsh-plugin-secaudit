/**
 * 误报基准 harness：对良性/恶意语料跑 secaudit，输出可复现的基准 JSON，并可按 labels 断言。
 *
 * 用法：
 *   node scripts/fp-bench.mjs [--root <pkg>] [--labels test/corpus/labels.json]
 *                             [--out <json>] [--check] [--json] [--only <id>]
 *
 * 隔离：运行前把 DSH_HOME 指到临时目录，扫描历史/通行证不会写真实 ~/.dsh/secaudit；
 * 统一 auditDeps:false、workerThreads:2、writeReport:false。
 *
 * labels 目标支持模板：\${DSH_PROFILE_DIR}、\${WORKSPACE}、\${PKG}、~。
 * 目标缺失时不静默跳过：告警、标记 skipped，--check 下按失败处理。
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
export const PKG_DIR = path.resolve(SCRIPT_DIR, '..');
export const DEFAULT_LABELS = path.join(PKG_DIR, 'test', 'corpus', 'labels.json');

const KINDS = new Set(['benign', 'malicious']);
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const VALUE_FLAGS = new Set(['--root', '--labels', '--out', '--only']);
const BOOLEAN_FLAGS = new Set(['--check', '--json']);
const SCAN_OPTIONS = {
  config: { auditDeps: false, workerThreads: 2, showInjectionText: false },
  writeReport: false,
};

export function usage() {
  return [
    '用法：node scripts/fp-bench.mjs [选项]',
    '',
    '  --root <pkg>     使用哪个 package 的 lib/engine.js，默认当前 package',
    '  --labels <file>  labels 文件，默认 test/corpus/labels.json（相对 harness 所在 package）',
    '  --out <file>     把完整基准 JSON 写到文件',
    '  --check          按 labels 断言；不满足 exit 1',
    '  --json           只把基准 JSON 打到 stdout（告警仍走 stderr）',
    '  --only <id>      只跑一个目标（labels 里的 id）',
    '  --help           显示本帮助',
  ].join('\n');
}

/** 解析命令行；未知参数/缺值直接抛错，避免静默跑错语料。 */
export function parseArgs(argv = []) {
  const options = { root: PKG_DIR, labels: DEFAULT_LABELS, out: null, check: false, json: false, only: null, help: false };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = String(argv[index]);
    if (arg === '--help' || arg === '-h') { options.help = true; continue; }
    if (BOOLEAN_FLAGS.has(arg)) {
      options[arg.slice(2)] = true;
      continue;
    }
    if (!VALUE_FLAGS.has(arg)) throw new Error('未知参数：' + arg);
    const value = argv[index + 1];
    if (value === undefined || String(value).startsWith('--')) throw new Error(arg + ' 缺少参数值');
    index += 1;
    if (arg === '--root') options.root = path.resolve(String(value));
    else if (arg === '--labels') options.labels = path.resolve(String(value));
    else if (arg === '--out') options.out = path.resolve(String(value));
    else options.only = String(value);
  }
  return options;
}

/** 模板变量取值；测试可注入 env。 */
export function benchEnvironment(env = process.env) {
  const home = env.DSH_HOME || path.join(os.homedir(), '.dsh');
  return {
    profileDir: env.DSH_PROFILE_DIR || path.join(home, 'profiles', env.DSH_PROFILE || 'desktop'),
    workspace: env.DSH_WORKSPACE || env.WORKSPACE || process.cwd(),
    pkgDir: env.FP_BENCH_PKG_DIR || PKG_DIR,
    home: os.homedir(),
  };
}

/** 展开 labels 里的 \${DSH_PROFILE_DIR}、\${WORKSPACE}、\${PKG}、~ 模板。 */
export function expandTemplates(value, env = benchEnvironment()) {
  let text = String(value == null ? '' : value);
  text = text
    .replace(/\$\{DSH_PROFILE_DIR\}/g, env.profileDir)
    .replace(/\$\{WORKSPACE\}/g, env.workspace)
    .replace(/\$\{PKG\}/g, env.pkgDir);
  if (/^~(?=$|[\\/])/.test(text)) text = path.join(env.home, text.slice(1));
  return text;
}

/** 把 label 的 target 变成实际传给 audit 的字符串：展开模板，./ 开头的相对路径按 labels 文件目录解析。 */
export function resolveLabelTarget(entry, labelsDir, env = benchEnvironment()) {
  let target = expandTemplates(entry.target, env);
  if (!path.isAbsolute(target) && /^\.{1,2}[\\/]/.test(target)) target = path.resolve(labelsDir, target);
  return target;
}

function asArray(value) {
  if (Array.isArray(value)) return value.map((item) => String(item).trim()).filter(Boolean);
  if (typeof value === 'string' && value.trim()) return [value.trim()];
  return [];
}

function expectNumber(value, fallback) {
  if (value === undefined || value === null) return fallback;
  const number = Number(value);
  if (!Number.isFinite(number)) return fallback;
  return number;
}

/** 校验并归一化 labels 内容（供 loadLabels 与单测使用）。 */
export function normalizeLabels(data) {
  if (!data || typeof data !== 'object') throw new Error('labels 必须是对象');
  if (!Array.isArray(data.targets) || !data.targets.length) throw new Error('labels.targets 必须是非空数组');
  const seen = new Set();
  const targets = data.targets.map((entry, index) => {
    const where = 'labels.targets[' + index + ']';
    if (!entry || typeof entry !== 'object') throw new Error(where + ' 不是对象');
    const id = String(entry.id == null ? '' : entry.id).trim();
    if (!id) throw new Error(where + ' 缺少 id');
    if (!/^[A-Za-z0-9._-]+$/.test(id)) throw new Error(where + ' 的 id 只能含字母/数字/._-：' + id);
    if (seen.has(id)) throw new Error('重复的 id：' + id);
    seen.add(id);
    const kind = String(entry.kind || '');
    if (!KINDS.has(kind)) throw new Error(where + ' 的 kind 只能是 benign / malicious：' + kind);
    const target = String(entry.target == null ? '' : entry.target).trim();
    if (!target) throw new Error(where + ' 缺少 target');
    const rawExpect = entry.expect && typeof entry.expect === 'object' ? entry.expect : {};
    const expect = {
      decision: asArray(rawExpect.decision).length ? asArray(rawExpect.decision) : [kind === 'malicious' ? 'blocked' : 'allowed'],
      ruleIds: asArray(rawExpect.ruleIds),
      maxScore: rawExpect.maxScore === undefined || rawExpect.maxScore === null ? null : expectNumber(rawExpect.maxScore, null),
    };
    if (kind === 'malicious' && !expect.ruleIds.length) throw new Error(where + ' 是恶意目标，expect.ruleIds 不能为空');
    if (kind === 'benign') {
      expect.maxCritical = expectNumber(rawExpect.maxCritical, 0);
      expect.maxHigh = expectNumber(rawExpect.maxHigh, 0);
    }
    return { id, kind, target, expect, note: String(entry.note || '') };
  });
  return {
    version: expectNumber(data.version, 0),
    notes: String(data.notes || ''),
    targets,
  };
}

export function loadLabels(file) {
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (error) {
    throw new Error('读不到 labels 文件：' + file + '（' + String(error && error.message ? error.message : error) + '）');
  }
  let data;
  try {
    data = JSON.parse(text);
  } catch (error) {
    throw new Error('labels 不是合法 JSON：' + file + '（' + String(error && error.message ? error.message : error) + '）');
  }
  return normalizeLabels(data);
}

function looksLikePath(target) {
  return path.isAbsolute(target) || /^file:\/\//i.test(target);
}

async function loadEngine(root) {
  const dir = path.resolve(root);
  const engineFile = path.join(dir, 'lib', 'engine.js');
  if (!fs.existsSync(engineFile)) throw new Error('--root 下找不到 lib/engine.js：' + engineFile);
  const module = await import(pathToFileURL(engineFile).href);
  if (typeof module.audit !== 'function') throw new Error('lib/engine.js 没有导出 audit()：' + engineFile);
  return module.audit;
}

function enginePackageVersion(root) {
  try {
    return JSON.parse(fs.readFileSync(path.join(path.resolve(root), 'package.json'), 'utf8')).version || null;
  } catch {
    return null;
  }
}

function ambientAllowlistEntryCount() {
  try {
    const data = JSON.parse(fs.readFileSync(path.join(os.homedir(), '.dsh', 'secaudit', 'allow.json'), 'utf8'));
    return data && Array.isArray(data.entries) ? data.entries.length : 0;
  } catch {
    return 0;
  }
}

/** 注入/密钥/远程执行类规则：报告 JSON 不保留标题与证据原文，避免基准文件本身变成载荷。 */
const SENSITIVE_RULES = /^(?:secret\.|inject\.|prompt\.|egress\.|dsh\.(?:patch-js|override-security|disable-security|tamper-gate)|exec\.(?:remote-pipe|powershell-encoded|persistence)|supply\.hook-)/;

function evidenceOf(finding) {
  return (finding.evidence || []).slice(0, 2).map((item) => String(item && item.text != null ? item.text : item).slice(0, 160));
}

/** 把 audit() 结果压成基准记录（只保留汇总 + 非 info 条目）。 */
function recordFromResult(entry, target, result, durationMs) {
  const counts = result.counts || {};
  const findings = (result.findings || [])
    .filter((finding) => finding.severity !== 'info')
    .map((finding) => {
      const sensitive = SENSITIVE_RULES.test(String(finding.ruleId || ''));
      return {
        ruleId: finding.ruleId,
        severity: finding.severity,
        confidence: finding.confidence,
        file: finding.file || '',
        line: Number(finding.line) || 0,
        count: Number(finding.count) || 1,
        title: sensitive ? '[已隐藏：' + finding.ruleId + ']' : finding.title || '',
        evidence: sensitive ? [] : evidenceOf(finding),
      };
    });
  return {
    id: entry.id,
    kind: entry.kind,
    target,
    status: 'ok',
    verdict: result.verdict ? result.verdict.level : null,
    score: result.verdict ? result.verdict.score : null,
    decision: result.decision ? result.decision.level : null,
    critical: counts.critical || 0,
    high: counts.high || 0,
    medium: counts.medium || 0,
    low: counts.low || 0,
    info: counts.info || 0,
    coverage: result.coverage || null,
    fileCount: result.scan ? result.scan.fileCount : null,
    durationMs,
    allowlist: Boolean(result.allowlist && result.allowlist.matched),
    findings,
    ruleIds: [...new Set((result.findings || []).map((finding) => finding.ruleId))],
  };
}

function missingOrFailedRecord(entry, target, status, message) {
  return {
    id: entry.id,
    kind: entry.kind,
    target,
    status,
    verdict: null,
    score: null,
    decision: null,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    coverage: null,
    fileCount: null,
    durationMs: 0,
    allowlist: false,
    findings: [],
    ruleIds: [],
    error: message,
  };
}

async function runOne(entry, resolvedTarget, audit) {
  if (looksLikePath(resolvedTarget) && !fs.existsSync(resolvedTarget)) {
    return { record: missingOrFailedRecord(entry, resolvedTarget, 'skipped', '目标不存在'), warning: '目标缺失，已跳过：' + entry.id + ' -> ' + resolvedTarget };
  }
  const started = Date.now();
  try {
    const result = await audit(resolvedTarget, { ...SCAN_OPTIONS, config: { ...SCAN_OPTIONS.config } });
    return { record: recordFromResult(entry, resolvedTarget, result, Date.now() - started) };
  } catch (error) {
    const message = String(error && error.message ? error.message : error).slice(0, 300);
    const skipped = /不存在|无法识别|找不到|缺少 target|not found|ENOENT/i.test(message);
    return {
      record: missingOrFailedRecord(entry, resolvedTarget, skipped ? 'skipped' : 'error', message),
      warning: (skipped ? '目标缺失，已跳过：' : '扫描失败：') + entry.id + ' -> ' + resolvedTarget + '（' + message + '）',
    };
  }
}

/** 按 labels 断言一轮基准结果；返回 {ok, failures}。 */
export function checkResults(entries, records) {
  const byId = new Map(records.map((record) => [record.id, record]));
  const failures = [];
  for (const entry of entries) {
    const record = byId.get(entry.id);
    const push = (reason) => failures.push({ id: entry.id, kind: entry.kind, reason });
    if (!record) { push('没有产生基准记录'); continue; }
    if (record.status === 'skipped') { push('目标缺失，未验证：' + record.target); continue; }
    if (record.status !== 'ok') { push('扫描失败：' + (record.error || '未知错误')); continue; }
    const expect = entry.expect;
    if (!expect.decision.includes(record.decision)) {
      push('decision=' + record.decision + '，期望 ' + expect.decision.join('/'));
    }
    if (entry.kind === 'malicious') {
      const present = new Set(record.ruleIds);
      const missing = expect.ruleIds.filter((ruleId) => !present.has(ruleId));
      if (missing.length) push('缺少预期规则命中：' + missing.join(', '));
    } else {
      if (record.critical > expect.maxCritical) push('critical=' + record.critical + '，上限 ' + expect.maxCritical);
      if (record.high > expect.maxHigh) push('high=' + record.high + '，上限 ' + expect.maxHigh);
      if (expect.maxScore !== null && Number(record.score) > expect.maxScore) push('score=' + record.score + '，上限 ' + expect.maxScore);
    }
  }
  return { ok: failures.length === 0, failures };
}

function emptyTotals() {
  return { targets: 0, ran: 0, skipped: 0, errors: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0, durationMs: 0 };
}

function addTotals(totals, record) {
  totals.targets += 1;
  if (record.status === 'ok') totals.ran += 1;
  else if (record.status === 'skipped') totals.skipped += 1;
  else totals.errors += 1;
  for (const severity of SEVERITIES) totals[severity] += record[severity] || 0;
  totals.durationMs += record.durationMs || 0;
}

/**
 * 跑一轮基准。
 * @param {{root?: string, labels?: string, only?: string|null}} input
 * @param {{audit?: Function, labelsData?: object, env?: object, onResult?: Function, onWarning?: Function}} [deps]
 * @returns {Promise<object>}
 */
export async function runBench(input = {}, deps = {}) {
  const root = path.resolve(input.root || PKG_DIR);
  const labelsFile = path.resolve(input.labels || DEFAULT_LABELS);
  const labels = deps.labelsData ? normalizeLabels(deps.labelsData) : loadLabels(labelsFile);
  const env = deps.env || benchEnvironment();
  const labelsDir = path.dirname(labelsFile);
  const onResult = typeof deps.onResult === 'function' ? deps.onResult : null;
  const onWarning = typeof deps.onWarning === 'function' ? deps.onWarning : null;
  const warn = (message) => { if (onWarning) onWarning(message); };
  const warnings = [];

  let entries = labels.targets;
  if (input.only) {
    entries = entries.filter((entry) => entry.id === input.only);
    if (!entries.length) throw new Error('--only 没有匹配的目标：' + input.only + '（可用 id：' + labels.targets.map((entry) => entry.id).join(', ') + '）');
  }

  let tempHome = null;
  const previousHome = process.env.DSH_HOME;
  let audit = deps.audit;
  if (typeof audit !== 'function') {
    tempHome = fs.mkdtempSync(path.join(os.tmpdir(), 'secaudit-fp-bench-'));
    process.env.DSH_HOME = tempHome;
    audit = await loadEngine(root);
    const allowlistCount = ambientAllowlistEntryCount();
    if (allowlistCount > 0) {
      const message = '本机 ~/.dsh/secaudit/allow.json 有 ' + allowlistCount + ' 条真实 allowlist，可能影响 decision；基准应尽量在空 allowlist 环境跑';
      warnings.push(message);
      warn(message);
    }
  }

  const records = [];
  const started = Date.now();
  try {
    for (const entry of entries) {
      const resolvedTarget = resolveLabelTarget(entry, labelsDir, env);
      const { record, warning } = await runOne(entry, resolvedTarget, audit);
      records.push(record);
      if (warning) {
        warnings.push(warning);
        warn(warning);
      }
      if (onResult) onResult(record);
    }
  } finally {
    if (tempHome) {
      if (previousHome === undefined) delete process.env.DSH_HOME;
      else process.env.DSH_HOME = previousHome;
      try { fs.rmSync(tempHome, { recursive: true, force: true }); } catch { /* 临时目录清不掉不影响结果 */ }
    }
  }

  const totals = emptyTotals();
  for (const record of records) addTotals(totals, record);
  const check = checkResults(entries, records);
  const outFile = input.out ? path.resolve(input.out) : null;
  const report = {
    schemaVersion: 1,
    generatedAt: new Date().toISOString(),
    engineRoot: root,
    engineVersion: enginePackageVersion(root),
    labels: {
      file: labelsFile,
      version: labels.version,
      total: entries.length,
      benign: entries.filter((entry) => entry.kind === 'benign').length,
      malicious: entries.filter((entry) => entry.kind === 'malicious').length,
    },
    options: { check: Boolean(input.check), only: input.only || null },
    environment: {
      node: process.version,
      platform: process.platform,
      isolatedHome: Boolean(tempHome),
      profileDir: env.profileDir,
      workspace: env.workspace,
    },
    targets: records,
    totals,
    warnings: [...new Set(warnings)],
    check: { requested: Boolean(input.check), ok: check.ok, failures: check.failures },
    durationMs: Date.now() - started,
  };
  if (outFile) {
    fs.mkdirSync(path.dirname(outFile), { recursive: true });
    fs.writeFileSync(outFile, JSON.stringify({ ...report, outFile }, null, 2) + '\n', 'utf8');
    report.outFile = outFile;
  }
  return report;
}

function formatScore(score) {
  return score === null || score === undefined ? '-' : Number(score).toFixed(1);
}

function printRecord(record) {
  if (record.status !== 'ok') {
    console.log('[' + record.kind + '] ' + record.id + '  ' + record.status + '  ' + (record.error || record.target));
    return;
  }
  console.log('[' + record.kind + '] ' + record.id + '  verdict=' + record.verdict + ' score=' + formatScore(record.score)
    + ' decision=' + record.decision + '  c/h/m=' + record.critical + '/' + record.high + '/' + record.medium
    + '  files=' + record.fileCount + '  ' + record.durationMs + 'ms');
  for (const finding of record.findings) {
    const where = finding.file ? finding.file + ':' + finding.line : '-';
    console.log('    ' + String(finding.severity).padEnd(8) + finding.ruleId + '  ' + where + '  confidence=' + finding.confidence
      + (finding.title ? '  ' + finding.title : ''));
  }
}

function printSummary(report) {
  console.log('');
  console.log('engine：' + (report.engineVersion || '?') + ' @ ' + report.engineRoot);
  console.log('labels：' + report.labels.file + '（' + report.labels.total + ' 个目标：良性 ' + report.labels.benign + ' / 恶意 ' + report.labels.malicious + '）');
  const totals = report.totals;
  console.log('totals：目标 ' + totals.targets + '，已跑 ' + totals.ran + '，跳过 ' + totals.skipped + '，错误 ' + totals.errors
    + '；critical=' + totals.critical + ' high=' + totals.high + ' medium=' + totals.medium + ' low=' + totals.low
    + '；总耗时 ' + (totals.durationMs / 1000).toFixed(1) + 's');
  if (report.check.requested) {
    if (report.check.ok) console.log('check：OK（' + report.labels.total + ' 项断言全部通过）');
    else {
      console.log('check：FAILED（' + report.check.failures.length + ' 项）');
      for (const failure of report.check.failures) console.log('  - ' + failure.id + ' [' + failure.kind + '] ' + failure.reason);
    }
  } else {
    console.log('check：未启用（加 --check 按 labels 断言）');
  }
}

async function main() {
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (error) {
    console.error('参数错误：' + error.message);
    console.error(usage());
    process.exit(2);
  }
  if (options.help) {
    console.log(usage());
    return;
  }
  let report;
  try {
    report = await runBench(options, {
      onResult: (record) => { if (!options.json) printRecord(record); },
      onWarning: (message) => { console.error('警告：' + message); },
    });
  } catch (error) {
    console.error('fp-bench 失败：' + String(error && error.message ? error.message : error));
    process.exit(2);
  }

  if (options.json) console.log(JSON.stringify(report, null, 2));
  else printSummary(report);
  if (report.check.requested && !report.check.ok) process.exit(1);
  if (report.totals.errors > 0) process.exit(1);
}

const invokedDirectly = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (invokedDirectly) {
  main().catch((error) => {
    console.error('fp-bench 崩溃：' + String(error && error.stack ? error.stack : error));
    process.exit(2);
  });
}
