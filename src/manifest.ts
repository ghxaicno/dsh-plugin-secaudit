/**
 * package.json 与供应链检查。
 */
import { LIFECYCLE_HOOKS, RISKY_DEP_SPEC } from './const.js';
import { metaSignal } from './match.js';
import { lineOf, trimEvidence } from './util.js';
import type { ContextFlags, Severity, Signal, SignalMeta } from './schema.js';

function hookRisk(command: unknown): Severity {
  const cmd = String(command || '');
  if (/(?:curl|wget|iwr|irm|Invoke-WebRequest)[^\n|]{0,200}\|\s*(?:ba|z)?sh|Invoke-Expression/i.test(cmd)) return 'critical';
  if (/https?:\/\//i.test(cmd) && /(?:curl|wget|iwr|irm|Invoke-WebRequest|node\s+-e|powershell)/i.test(cmd)) return 'critical';
  if (/(?:powershell|cmd\s*\/c|bash\s+-c|sh\s+-c|node\s+-e|python\s+-c)/i.test(cmd)) return 'high';
  return 'medium';
}

const META: Record<string, SignalMeta> = {
  manifestInvalid: { family: 'supply', severity: 'medium', confidence: 'high', kind: 'config' },
  hook: { family: 'supply', confidence: 'high', kind: 'config' },
  bin: { family: 'supply', severity: 'medium', confidence: 'high', kind: 'config' },
  riskyDeps: { family: 'supply', severity: 'high', confidence: 'high', kind: 'config' },
  deprecated: { family: 'supply', severity: 'high', confidence: 'high', kind: 'config' },
  engines: { family: 'supply', severity: 'low', confidence: 'high', kind: 'config' },
};

/** JSON.parse 之后、校验之前读取的 package.json 字段；全部按未知值处理。 */
interface ManifestJson {
  name?: unknown;
  version?: unknown;
  license?: unknown;
  repository?: unknown;
  homepage?: unknown;
  scripts?: unknown;
  bin?: unknown;
  dependencies?: unknown;
  optionalDependencies?: unknown;
  devDependencies?: unknown;
  deprecated?: unknown;
  engines?: unknown;
  dsh?: unknown;
}

/** 发出去的清单摘要（scan.ts / report 消费）。 */
export interface ManifestInfo {
  name: string | null;
  version: string | null;
  license: string | null;
  repository: string;
  homepage: string;
  scripts: Record<string, string>;
  bins: string[];
  dependencies: number;
  devDependencies: number;
  runtimeDeps: Record<string, unknown>;
  dsh: unknown;
  engines: unknown;
  hasLockfile: boolean;
  gitRemote: string | null;
  [key: string]: unknown;
}

export interface ManifestAnalysis {
  manifest: ManifestInfo | null;
  signals: Signal[];
  notes: string[];
}

export function analyzeManifest(text: unknown, file: string, flags: ContextFlags): ManifestAnalysis {
  const signals: Signal[] = [];
  const notes: string[] = [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(String(text || '').replace(/^\uFEFF/, ''));
  } catch {
    signals.push(metaSignal('supply.manifest-invalid', file, 0, 'package.json 不是合法 JSON，安装行为不可预期', flags, META.manifestInvalid));
    return { manifest: null, signals, notes };
  }
  if (!parsed || typeof parsed !== 'object') {
    signals.push(metaSignal('supply.manifest-invalid', file, 0, 'package.json 不是对象', flags, META.manifestInvalid));
    return { manifest: null, signals, notes };
  }
  const pkg = parsed as ManifestJson;

  const scripts: Record<string, string> = {};
  const scriptMap = (pkg.scripts || {}) as Record<string, unknown>;
  for (const hook of LIFECYCLE_HOOKS) {
    if (scriptMap[hook]) scripts[hook] = String(scriptMap[hook]);
  }
  for (const [hook, command] of Object.entries(scripts)) {
    const severity = hookRisk(command);
    signals.push(metaSignal('supply.hook-' + hook, file, lineOf(text, '"' + hook + '"'), hook + ': ' + trimEvidence(command, 160), flags, {
      family: 'supply',
      severity,
      confidence: 'high',
      kind: 'config',
    }));
  }

  const bins: Record<string, unknown> = typeof pkg.bin === 'string'
    ? { [pkg.name ? String(pkg.name) : 'bin']: pkg.bin }
    : (pkg.bin || {}) as Record<string, unknown>;
  if (Object.keys(bins).length) {
    signals.push(metaSignal('supply.bin', file, lineOf(text, '"bin"'), Object.keys(bins).join(', '), flags, META.bin));
  }

  const dependencies = (pkg.dependencies || {}) as Record<string, unknown>;
  const optionalDependencies = (pkg.optionalDependencies || {}) as Record<string, unknown>;
  const devDependencies = (pkg.devDependencies || {}) as Record<string, unknown>;
  const runtimeDeps = { ...dependencies, ...optionalDependencies };
  const allDeps = { ...runtimeDeps, ...devDependencies };
  const risky: string[] = [];
  for (const [name, spec] of Object.entries(allDeps)) {
    if (RISKY_DEP_SPEC.test(String(spec))) risky.push(name + ': ' + String(spec));
  }
  if (risky.length) {
    signals.push(metaSignal('supply.risky-deps', file, 0, risky.slice(0, 8).join('; '), flags, {
      family: 'supply',
      severity: /(?:git\+|git:|github:|https?:)/i.test(risky.join(' ')) ? 'high' : 'medium',
      confidence: 'high',
      kind: 'config',
    }));
  }

  if (pkg.deprecated) {
    signals.push(metaSignal('supply.deprecated', file, lineOf(text, '"deprecated"'), String(pkg.deprecated).slice(0, 160), flags, META.deprecated));
  }
  const engines = pkg.engines as { node?: unknown } | null | undefined;
  if (engines && engines.node && /\b(?:0|1|2|3|4|5|6|7|8|9|10|11|12|13|14|15|16|17|18)\b/.test(String(engines.node))) {
    signals.push(metaSignal('supply.engines', file, lineOf(text, '"engines"'), 'node ' + String(engines.node).slice(0, 60), flags, META.engines));
  }
  if (pkg.dsh) notes.push('这是 DSH 插件清单：' + String(JSON.stringify(pkg.dsh)).slice(0, 160));

  const repository = (typeof pkg.repository === 'string'
    ? pkg.repository
    : (pkg.repository as { url?: unknown } | null | undefined)?.url || '') as string;
  const manifest: ManifestInfo = {
    name: (pkg.name || null) as string | null,
    version: (pkg.version || null) as string | null,
    license: (pkg.license || null) as string | null,
    repository,
    homepage: (pkg.homepage || '') as string,
    scripts,
    bins: Object.keys(bins),
    dependencies: Object.keys(dependencies).length,
    devDependencies: Object.keys(devDependencies).length,
    runtimeDeps,
    dsh: pkg.dsh || null,
    engines: pkg.engines || null,
    hasLockfile: false,
    gitRemote: null,
  };
  return { manifest, signals, notes };
}
