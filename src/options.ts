/**
 * 配置与调用参数归一化。
 *
 * 范围、默认值只在这里定义：Host Schema、options 归一化、HTTP 校验、审查台设置页
 * 和设置面板客户端都读取同一份 CONFIG_LIMITS / DEFAULT_CONFIG。
 */
import { LIMITS } from './const.js';

export const CONFIG_LIMITS = Object.freeze({
  gateTtlMinutes: Object.freeze({ min: 1, max: 60, default: 10 }),
  maxFiles: Object.freeze({ min: 50, max: LIMITS.maxFilesCap, default: LIMITS.maxFiles }),
  keepScans: Object.freeze({ min: 10, max: 2000, default: LIMITS.maxScans }),
  workerThreads: Object.freeze({ min: 1, max: 8, default: 4 }),
  allowDomains: Object.freeze({ maxLength: 800, default: '' }),
});

const BOOL_KEYS = ['gateEnabled', 'auditDeps', 'showInjectionText'];
const INT_KEYS = ['gateTtlMinutes', 'maxFiles', 'keepScans', 'workerThreads'];

export const DEFAULT_CONFIG = Object.freeze({
  gateEnabled: true,
  gateTtlMinutes: CONFIG_LIMITS.gateTtlMinutes.default,
  auditDeps: true,
  showInjectionText: false,
  maxFiles: CONFIG_LIMITS.maxFiles.default,
  keepScans: CONFIG_LIMITS.keepScans.default,
  workerThreads: CONFIG_LIMITS.workerThreads.default,
  allowDomains: CONFIG_LIMITS.allowDomains.default,
});

const CONFIG_LABEL = {
  gateEnabled: '安装闸门',
  gateTtlMinutes: '通行证有效期',
  auditDeps: '依赖漏洞查询',
  showInjectionText: '回显注入原文',
  maxFiles: '最多扫描文件数',
  keepScans: '保留扫描历史',
  workerThreads: '扫描线程数',
  allowDomains: '默认可信域',
};

export interface AuditConfig {
  gateEnabled: boolean;
  gateTtlMinutes: number;
  auditDeps: boolean;
  showInjectionText: boolean;
  maxFiles: number;
  keepScans: number;
  workerThreads: number;
  allowDomains: string;
}

function toBoolean(value: unknown, fallback: boolean): boolean {
  return typeof value === 'boolean' ? value : fallback;
}

function toInt(value: unknown, min: number, max: number, fallback: number): number {
  const number = Number(value);
  if (!Number.isFinite(number)) return fallback;
  return Math.min(max, Math.max(min, Math.round(number)));
}

function toList(value: unknown): string[] {
  if (Array.isArray(value)) return value.map((item) => String(item).trim()).filter(Boolean);
  if (typeof value === 'string') return value.split(',').map((item) => item.trim()).filter(Boolean);
  return [];
}

export function normalizeConfig(raw: unknown): AuditConfig {
  const config: Record<string, unknown> = raw && typeof raw === 'object' ? raw as Record<string, unknown> : {};
  return {
    gateEnabled: toBoolean(config.gateEnabled, DEFAULT_CONFIG.gateEnabled),
    gateTtlMinutes: toInt(config.gateTtlMinutes, CONFIG_LIMITS.gateTtlMinutes.min, CONFIG_LIMITS.gateTtlMinutes.max, DEFAULT_CONFIG.gateTtlMinutes),
    auditDeps: toBoolean(config.auditDeps, DEFAULT_CONFIG.auditDeps),
    showInjectionText: toBoolean(config.showInjectionText, DEFAULT_CONFIG.showInjectionText),
    maxFiles: toInt(config.maxFiles, CONFIG_LIMITS.maxFiles.min, CONFIG_LIMITS.maxFiles.max, DEFAULT_CONFIG.maxFiles),
    keepScans: toInt(config.keepScans, CONFIG_LIMITS.keepScans.min, CONFIG_LIMITS.keepScans.max, DEFAULT_CONFIG.keepScans),
    workerThreads: toInt(config.workerThreads, CONFIG_LIMITS.workerThreads.min, CONFIG_LIMITS.workerThreads.max, DEFAULT_CONFIG.workerThreads),
    allowDomains: typeof config.allowDomains === 'string' ? config.allowDomains : DEFAULT_CONFIG.allowDomains,
  };
}

/**
 * 校验 HTTP 设置补丁：只接受已知字段；布尔必须真布尔，数字必须是范围内整数。
 * @returns {{ok: true, patch: object} | {ok: false, field: string, message: string}}
 */
export function validateConfigPatch(payload: unknown): { ok: true; patch: Record<string, unknown> } | { ok: false; field: string; message: string } {
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
    return { ok: false, field: '', message: '设置内容必须是对象' };
  }
  const data = payload as Record<string, unknown>;
  const patch: Record<string, unknown> = {};
  const labels: Record<string, string> = CONFIG_LABEL;
  const limits: Record<string, { min?: number; max?: number; maxLength?: number }> = CONFIG_LIMITS;
  for (const key of BOOL_KEYS) {
    if (!(key in data)) continue;
    if (typeof data[key] !== 'boolean') {
      return { ok: false, field: key, message: labels[key] + '必须是布尔值' };
    }
    patch[key] = data[key];
  }
  for (const key of INT_KEYS) {
    if (!(key in data)) continue;
    const raw = data[key];
    const range = limits[key];
    if (typeof raw !== 'number' || !Number.isFinite(raw) || !Number.isInteger(raw)) {
      return { ok: false, field: key, message: labels[key] + '必须是整数' };
    }
    const min = Number(range.min);
    const max = Number(range.max);
    if (raw < min || raw > max) {
      return {
        ok: false,
        field: key,
        message: labels[key] + '必须在 ' + min + '–' + max + ' 之间（收到 ' + raw + '）',
      };
    }
    patch[key] = raw;
  }
  if ('allowDomains' in data) {
    const value = data.allowDomains;
    if (typeof value !== 'string' || value.length > limits.allowDomains.maxLength!) {
      return { ok: false, field: 'allowDomains', message: '默认可信域必须是不超过 ' + limits.allowDomains.maxLength + ' 字符的字符串' };
    }
    patch.allowDomains = value;
  }
  return { ok: true, patch };
}

/** 兼容旧的单值 API：合法返回 patch，非法返回 undefined。 */
export function pickConfig(payload: unknown): Record<string, unknown> | undefined {
  const result = validateConfigPatch(payload);
  return result.ok ? result.patch : undefined;
}

export type NormalizedOptions = {
  deep: boolean;
  ref: string | null;
  profile: string | null;
  maxFiles: number;
  skip: string[];
  allowDomains: string[];
  showInjectionText: boolean;
  auditDeps: boolean;
  full: boolean;
  json: boolean;
  jsonFull: boolean;
  summary: boolean;
  writeReport: boolean;
  workerThreads: number;
  keepScans: number;
  gateTtlMinutes: number;
  gateEnabled: boolean;
};

export function normalizeOptions(config: unknown, args: Record<string, unknown> = {}): NormalizedOptions {
  const settings = normalizeConfig(config);
  const value: Record<string, unknown> = args || {};
  const has = (name: string): boolean => value[name] !== undefined;
  return {
    deep: value.deep !== false,
    ref: (value.ref || null) as string | null,
    profile: (value.profile || null) as string | null,
    maxFiles: has('maxFiles') ? toInt(value.maxFiles, CONFIG_LIMITS.maxFiles.min, CONFIG_LIMITS.maxFiles.max, settings.maxFiles) : settings.maxFiles,
    skip: toList(value.skip),
    allowDomains: has('allowDomains') ? toList(value.allowDomains) : toList(settings.allowDomains),
    showInjectionText: has('showInjectionText') ? value.showInjectionText === true : settings.showInjectionText,
    auditDeps: has('auditDeps') ? value.auditDeps !== false : settings.auditDeps,
    full: value.full === true,
    json: value.json === true,
    jsonFull: value.jsonFull === true,
    summary: value.summary === true,
    writeReport: value.writeReport !== false,
    workerThreads: settings.workerThreads,
    keepScans: settings.keepScans,
    gateTtlMinutes: settings.gateTtlMinutes,
    gateEnabled: settings.gateEnabled,
  };
}
