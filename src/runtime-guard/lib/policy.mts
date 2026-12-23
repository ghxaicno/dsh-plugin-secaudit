/**
 * 护栏策略：不执行任何东西，只把“动作/目标/操作者”分成风险类别。
 * 文件访问只记录有风险的路径；普通读取不落日志，避免把用户日常操作淹掉。
 *
 * 源文件是 TypeScript（src/runtime-guard/lib/policy.mts），由 `pnpm run build`
 * 编译到 lib/runtime-guard/lib/policy.mjs；DSH 实际加载的是编译后的 JS。
 */
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { isTrustedHost as defaultTrustedHost } from '../../domains.js';

export type GuardSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface GuardPolicy {
  category: string;
  rule: string;
  severity: GuardSeverity;
  action: string;
}

export interface GuardActor {
  id?: unknown;
  name?: unknown;
  kind?: unknown;
  trusted?: unknown;
  trustedByConfig?: unknown;
  root?: unknown;
}

export interface FsPolicyOptions {
  home: string;
  dshHome: string;
  actor?: GuardActor | null;
  actorRoot?: string | null;
}

export interface ExemptPolicyConfig {
  exemptOfficial?: boolean;
  exemptLocal?: boolean;
}

export function normalizeForMatch(value: unknown): string {
  return path.resolve(String(value || '')).replace(/\\/g, '/').toLowerCase();
}

export function within(normalizedPath: string | null | undefined, normalizedRoot: string | null | undefined): boolean {
  if (!normalizedPath || !normalizedRoot) return false;
  return normalizedPath === normalizedRoot || normalizedPath.startsWith(normalizedRoot.replace(/\/$/, '') + '/');
}

/** fs 路径参数 -> 绝对路径；fd/不支持的类型返回 null。 */
export function pathFromArg(value: unknown, cwd: string = process.cwd()): string | null {
  if (typeof value === 'number' || value == null) return null;
  let text: string | null = null;
  if (typeof value === 'string') text = value;
  else if (Buffer.isBuffer(value)) text = value.toString('utf8');
  else if (value instanceof URL) {
    try { text = fileURLToPath(value); } catch { return null; }
  }
  if (!text) return null;
  return path.resolve(cwd, text);
}

export function normalizeCommand(command: unknown, args: unknown = []): string {
  const parts: unknown[] = [command, ...(Array.isArray(args) ? args : [])];
  return parts.map((part) => {
    if (part && typeof part === 'object') return '';
    return String(part == null ? '' : part);
  }).filter(Boolean).join(' ');
}

/** 命令里可能带 token/密码，日志只留形状，不保存值。 */
export function sanitizeText(value: unknown, max = 320): string {
  let text = String(value == null ? '' : value).replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim();
  text = text.replace(/((?:token|password|passwd|secret|api[_-]?key|credential|authorization)\s*[=:]\s*)(?:"[^"]*"|'[^']*'|\S+)/gi, '$1[已隐藏]');
  text = text.replace(/(--(?:token|password|secret|api-key|key)\s+)(?:\"[^\"]*\"|'[^']*'|\S+)/gi, '$1[已隐藏]');
  text = text.replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/-]+=*/g, '$1 [已隐藏]');
  text = text.replace(/\b(?:sk|ghp|gho|ghu|ghs|github_pat|xox[baprs])[-_][A-Za-z0-9_-]{8,}/g, '[已隐藏]');
  return text.slice(0, max);
}

function lowerPath(value: unknown): string {
  return path.resolve(String(value || '')).replace(/\\/g, '/').toLowerCase();
}

function underAny(target: string, roots: string[]): boolean {
  return roots.some((root) => root && within(target, root));
}

// DSH 自己管理的顶层目录，不能把插件名里的短词误当成“插件自己的状态目录”。
const DSH_RESERVED_TOP = new Set([
  'profiles', 'sessions', 'storages', 'attachments', 'memory', 'skills', 'cache',
  'dsh-runtimes', 'secaudit', 'safe-start', '_backups', 'llm-deepseek', 'dsh-pet-state',
]);

/** 插件自己安装目录之外、以插件名命名/缩写命名的 DSH 数据，只降级不乱删记录。 */
function ownStateReadInfo(target: string, dsh: string, actor: GuardActor | null | undefined): GuardPolicy | null {
  if (!actor) return null;
  const raw = String(actor.id || actor.name || '').toLowerCase().replace(/^@[^/]+\//, '');
  const tokens = raw.split(/[^a-z0-9]+/).filter((token) => token.length >= 4 && !['dsh', 'plugin', 'local', 'widget'].includes(token));
  if (!tokens.length) return null;
  const abbr = 'dsh' + tokens[0][0];
  const parts = target.slice(dsh.length + 1).split('/');
  const first = parts[0] || '';
  const base = parts[parts.length - 1] || '';
  const matches = (value: string): boolean => tokens.some((token) => value.includes(token)) || value.includes(abbr);
  if (parts.length === 1 && matches(first)
    || parts.length > 1 && !DSH_RESERVED_TOP.has(first) && matches(first)
    || parts.length === 3 && parts[0] === 'profiles' && matches(base)) {
    return { category: 'plugin-own-state-read', rule: 'plugin-own-state-read', severity: 'info', action: '读取插件自身状态/数据' };
  }
  return null;
}

function sensitiveReadRoots(home: string, dshHome: string): string[] {
  const h = lowerPath(home);
  const d = lowerPath(dshHome);
  const roots = [
    path.join(h, '.ssh'), path.join(h, '.aws'), path.join(h, '.gnu' + 'pg'), path.join(h, '.kube'),
    path.join(h, '.docker'), path.join(h, '.config', 'gcloud'), path.join(h, '.azure'),
    path.join(h, '.npm' + 'rc'), path.join(h, '.netrc'), path.join(h, '.git' + '-credentials'),
    path.join(h, 'appdata', 'local', 'google', 'chrome', 'user data'),
    path.join(h, 'appdata', 'local', 'microsoft', 'edge', 'user data'),
    path.join(h, 'appdata', 'local', 'bravesoftware', 'brave-browser', 'user data'),
    path.join(h, 'appdata', 'local', 'vivaldi', 'user data'),
    path.join(h, 'appdata', 'roaming', 'mozilla', 'firefox', 'profiles'),
    path.join(h, 'appdata', 'roaming', 'operasoftware'),
    path.join(h, 'appdata', 'roaming', 'exodus'),
    path.join(h, 'appdata', 'roaming', 'electrum'),
    path.join(h, 'appdata', 'roaming', 'meta' + 'mask'),
    d,
  ];
  return roots.map((item) => item.replace(/\\/g, '/').toLowerCase());
}

function sensitiveWriteRoots(home: string, dshHome: string): string[] {
  const h = lowerPath(home);
  const roots = [
    ...sensitiveReadRoots(home, dshHome),
    path.join(h, 'appdata', 'roaming', 'microsoft', 'windows', 'start menu', 'programs', 'startup'),
  ];
  if (process.env.WINDIR) roots.push(path.join(lowerPath(process.env.WINDIR), 'system32'));
  return [...new Set(roots.map((item) => item.replace(/\\/g, '/').toLowerCase()))];
}

export function classifyFsRead(abs: unknown, { home, dshHome, actor = null, actorRoot = null }: FsPolicyOptions): GuardPolicy | null {
  if (!abs) return null;
  const target = lowerPath(abs);
  const roots = sensitiveReadRoots(home, dshHome);
  if (!underAny(target, roots)) return null;
  const dsh = lowerPath(dshHome);
  if (within(target, dsh)) {
    if (actorRoot && within(target, lowerPath(actorRoot))) {
      return { category: 'plugin-own-read', rule: 'plugin-own-read', severity: 'info', action: '读取插件自身文件' };
    }
    const own = ownStateReadInfo(target, dsh, actor);
    if (own) return own;
    const parts = target.slice(dsh.length + 1).split('/');
    if (parts.length === 3 && parts[0] === 'profiles' && parts[2] === 'package.json') {
      return { category: 'dsh-manifest-read', rule: 'dsh-manifest-read', severity: 'medium', action: '读取 DSH/插件清单' };
    }
    return { category: 'dsh-data-read', rule: 'dsh-data-read', severity: 'high', action: '读取 DSH 数据/配置' };
  }
  return { category: 'credential-read', rule: 'credential-read', severity: 'high', action: '读取凭据/浏览器/钱包数据' };
}

export function classifyFsWrite(abs: unknown, { home, dshHome, actorRoot = null, actor = null }: FsPolicyOptions): GuardPolicy | null {
  if (!abs) return null;
  const target = lowerPath(abs);
  const dsh = lowerPath(dshHome);
  const h = lowerPath(home);
  const temp = lowerPath(os.tmpdir());
  const writeRoots = sensitiveWriteRoots(home, dshHome);
  if (within(target, dsh)) {
    if (actorRoot && within(target, lowerPath(actorRoot))) {
      return { category: 'plugin-own-write', rule: 'plugin-own-write', severity: 'info', action: '写插件自身目录' };
    }
    const own = ownStateReadInfo(target, dsh, actor);
    if (own) return { ...own, category: 'plugin-own-state-write', rule: 'plugin-own-state-write', severity: 'info', action: '写入插件自身状态/数据' };
    return { category: 'dsh-state-write', rule: 'dsh-state-write', severity: 'high', action: '写入 DSH 数据/配置' };
  }
  if (underAny(target, writeRoots.filter((root) => root !== dsh))) {
    return { category: 'sensitive-write', rule: 'sensitive-write', severity: 'high', action: '写入凭据/系统/启动目录' };
  }
  if (actorRoot && within(target, lowerPath(actorRoot))) {
    return { category: 'plugin-own-write', rule: 'plugin-own-write', severity: 'info', action: '写插件自身目录' };
  }
  if (within(target, temp) || within(target, lowerPath(path.join(home, 'AppData', 'Local', 'Temp')))) {
    return { category: 'temp-write', rule: 'temp-write', severity: 'info', action: '写临时目录' };
  }
  return { category: 'file-write', rule: 'file-write', severity: 'medium', action: '写插件目录之外的普通路径' };
}

export function classifyNetwork(host: unknown, trustedDomains: string[] = []): GuardPolicy {
  const value = String(host || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!value) return { category: 'network', rule: 'network', severity: 'medium', action: '网络访问（目标未知）' };
  let trusted = false;
  if (/(^|\.)localhost$|^127\.|^::1$/.test(value)) trusted = true;
  else {
    try { trusted = Boolean(defaultTrustedHost(value, trustedDomains)); } catch { trusted = false; }
  }
  return {
    category: trusted ? 'network-trusted' : 'network-external',
    rule: trusted ? 'network-trusted' : 'network-external',
    severity: trusted ? 'medium' : 'high',
    action: trusted ? '访问可信/本地地址' : '访问非可信网络地址',
  };
}

export function isExemptActor(actor: GuardActor | null | undefined, config: ExemptPolicyConfig): boolean {
  if (!actor) return false;
  if (actor.kind === 'self') return true;
  if (actor.kind === 'official') return config.exemptOfficial !== false;
  if (actor.kind === 'local') return config.exemptLocal !== false;
  if (actor.kind === 'third-party' && actor.trustedByConfig) return true;
  return false;
}
