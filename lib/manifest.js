/**
 * package.json 与供应链检查。
 */
import { LIFECYCLE_HOOKS, RISKY_DEP_SPEC } from './const.js';
import { metaSignal } from './match.js';
import { lineOf, trimEvidence } from './util.js';
function hookRisk(command) {
    const cmd = String(command || '');
    if (/(?:curl|wget|iwr|irm|Invoke-WebRequest)[^\n|]{0,200}\|\s*(?:ba|z)?sh|Invoke-Expression/i.test(cmd))
        return 'critical';
    if (/https?:\/\//i.test(cmd) && /(?:curl|wget|iwr|irm|Invoke-WebRequest|node\s+-e|powershell)/i.test(cmd))
        return 'critical';
    if (/(?:powershell|cmd\s*\/c|bash\s+-c|sh\s+-c|node\s+-e|python\s+-c)/i.test(cmd))
        return 'high';
    return 'medium';
}
const META = {
    manifestInvalid: { family: 'supply', severity: 'medium', confidence: 'high', kind: 'config' },
    hook: { family: 'supply', confidence: 'high', kind: 'config' },
    bin: { family: 'supply', severity: 'medium', confidence: 'high', kind: 'config' },
    riskyDeps: { family: 'supply', severity: 'high', confidence: 'high', kind: 'config' },
    deprecated: { family: 'supply', severity: 'high', confidence: 'high', kind: 'config' },
    engines: { family: 'supply', severity: 'low', confidence: 'high', kind: 'config' },
};
export function analyzeManifest(text, file, flags) {
    const signals = [];
    const notes = [];
    let parsed;
    try {
        parsed = JSON.parse(String(text || '').replace(/^\uFEFF/, ''));
    }
    catch {
        signals.push(metaSignal('supply.manifest-invalid', file, 0, 'package.json 不是合法 JSON，安装行为不可预期', flags, META.manifestInvalid));
        return { manifest: null, signals, notes };
    }
    if (!parsed || typeof parsed !== 'object') {
        signals.push(metaSignal('supply.manifest-invalid', file, 0, 'package.json 不是对象', flags, META.manifestInvalid));
        return { manifest: null, signals, notes };
    }
    const pkg = parsed;
    const scripts = {};
    const scriptMap = (pkg.scripts || {});
    for (const hook of LIFECYCLE_HOOKS) {
        if (scriptMap[hook])
            scripts[hook] = String(scriptMap[hook]);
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
    const bins = typeof pkg.bin === 'string'
        ? { [pkg.name ? String(pkg.name) : 'bin']: pkg.bin }
        : (pkg.bin || {});
    if (Object.keys(bins).length) {
        signals.push(metaSignal('supply.bin', file, lineOf(text, '"bin"'), Object.keys(bins).join(', '), flags, META.bin));
    }
    const dependencies = (pkg.dependencies || {});
    const optionalDependencies = (pkg.optionalDependencies || {});
    const devDependencies = (pkg.devDependencies || {});
    const runtimeDeps = { ...dependencies, ...optionalDependencies };
    const allDeps = { ...runtimeDeps, ...devDependencies };
    const risky = [];
    for (const [name, spec] of Object.entries(allDeps)) {
        if (RISKY_DEP_SPEC.test(String(spec)))
            risky.push(name + ': ' + String(spec));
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
    const engines = pkg.engines;
    if (engines && engines.node && /\b(?:0|1|2|3|4|5|6|7|8|9|10|11|12|13|14|15|16|17|18)\b/.test(String(engines.node))) {
        signals.push(metaSignal('supply.engines', file, lineOf(text, '"engines"'), 'node ' + String(engines.node).slice(0, 60), flags, META.engines));
    }
    if (pkg.dsh)
        notes.push('这是 DSH 插件清单：' + String(JSON.stringify(pkg.dsh)).slice(0, 160));
    const repository = (typeof pkg.repository === 'string'
        ? pkg.repository
        : pkg.repository?.url || '');
    const manifest = {
        name: (pkg.name || null),
        version: (pkg.version || null),
        license: (pkg.license || null),
        repository,
        homepage: (pkg.homepage || ''),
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
