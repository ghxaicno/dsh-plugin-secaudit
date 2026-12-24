/**
 * 运行时护栏配置与路径。
 * 这里只依赖 Node 内置模块，并且必须在任何钩子安装前调用。
 * 源文件是这个 .mts；由 `pnpm run build` 编译到 lib/runtime-guard/lib/config.mjs。
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
export const GUARD_VERSION = '0.1.0';
const HERE = path.dirname(fileURLToPath(import.meta.url));
export const GUARD_ROOT = path.resolve(HERE, '..');
const VALID_MODES = new Set(['off', 'observe', 'ask']);
export const DEFAULT_CONFIG = Object.freeze({
    enabled: true,
    mode: 'observe',
    askTimeoutSeconds: 30,
    trustedPlugins: [],
    trustedDomains: [],
    exemptOfficial: true,
    exemptLocal: true,
    logMaxBytes: 2 * 1024 * 1024,
    logKeep: 3,
});
function intIn(value, min, max, fallback) {
    const number = Number(value);
    if (!Number.isFinite(number))
        return fallback;
    return Math.min(max, Math.max(min, Math.round(number)));
}
function stringList(value) {
    if (Array.isArray(value))
        return value.map((item) => String(item || '').trim()).filter(Boolean);
    if (typeof value === 'string')
        return value.split(',').map((item) => item.trim()).filter(Boolean);
    return [];
}
function readJson(file) {
    try {
        return JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, ''));
    }
    catch {
        return null;
    }
}
export function resolveGuardPaths(env = process.env) {
    const home = env.SECAUDIT_GUARD_HOME || os.homedir();
    const dshHome = env.DSH_HOME || path.join(os.homedir(), '.dsh');
    const dataDir = path.join(dshHome, 'secaudit', 'runtime-guard');
    return {
        home,
        dshHome,
        dataDir,
        configPath: env.SECAUDIT_GUARD_CONFIG || path.join(dataDir, 'config.json'),
        eventLogPath: path.join(dataDir, 'events.jsonl'),
        statusPath: path.join(dataDir, 'status.json'),
        profileDir: env.SECAUDIT_GUARD_PROFILE_DIR || env.DSH_PROFILE_DIR || path.join(dshHome, 'profiles', env.DSH_PROFILE || 'desktop'),
        runtimeDir: env.SECAUDIT_GUARD_RUNTIME_DIR || env.DSH_INSTALL_DIR || '',
    };
}
export function loadGuardConfig(env = process.env) {
    const paths = resolveGuardPaths(env);
    const file = readJson(paths.configPath);
    const raw = file && typeof file === 'object' && !Array.isArray(file) ? file : {};
    const config = {
        ...DEFAULT_CONFIG,
        ...raw,
        mode: raw.mode != null && VALID_MODES.has(raw.mode) ? raw.mode : DEFAULT_CONFIG.mode,
        enabled: raw.enabled !== false,
        askTimeoutSeconds: intIn(raw.askTimeoutSeconds, 3, 300, DEFAULT_CONFIG.askTimeoutSeconds),
        logMaxBytes: intIn(raw.logMaxBytes, 64 * 1024, 64 * 1024 * 1024, DEFAULT_CONFIG.logMaxBytes),
        logKeep: intIn(raw.logKeep, 1, 20, DEFAULT_CONFIG.logKeep),
        trustedPlugins: stringList(raw.trustedPlugins),
        trustedDomains: stringList(raw.trustedDomains),
        exemptOfficial: raw.exemptOfficial !== false,
        exemptLocal: raw.exemptLocal !== false,
    };
    // 旧启动器曾用环境变量临时覆盖模式；仍保留兼容。
    if (typeof env.SECAUDIT_GUARD_MODE === 'string' && VALID_MODES.has(env.SECAUDIT_GUARD_MODE))
        config.mode = env.SECAUDIT_GUARD_MODE;
    if (env.SECAUDIT_GUARD_DISABLE === '1')
        config.enabled = false;
    const logOverride = env.SECAUDIT_GUARD_LOG;
    if (logOverride)
        paths.eventLogPath = path.resolve(logOverride);
    const statusOverride = env.SECAUDIT_GUARD_STATUS;
    if (statusOverride)
        paths.statusPath = path.resolve(statusOverride);
    return { config, paths, configFile: file ? paths.configPath : null };
}
