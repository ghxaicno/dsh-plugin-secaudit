/**
 * 目标/安装参数的唯一身份规范化。闸门票据、白名单和安装检查共用这里的解析，
 * 避免“扫的是 1.0、装的是 latest”“扫的是目录、装的是同名 registry 包”。
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const DEFAULT_NPM_REGISTRY = 'https://registry.npmjs.org';
export const IDENTITY_VERSION = 1;
const IS_WINDOWS = process.platform === 'win32';
const FULL_COMMIT_RE = /^[0-9a-f]{40}$|^[0-9a-f]{64}$/i;
const EXACT_VERSION_RE = /^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$/;
const NPM_NAME_RE = /^(?:@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/i;

/**
 * 目标身份（闸门票据 key 的来源）。
 *
 * 不同分支携带的字段不同：npm 带 pkg/version/registry/integrity/tarball，github 带
 * repo/ref/commit/subdir，local 带 dir。`version` 在 npm 分支是包版本字符串，
 * 其余分支是 `IDENTITY_VERSION`；未固定的身份带 `reason`。
 */
export interface TargetIdentity {
  version?: number | string | null;
  kind: string;
  pinned: boolean;
  key: string | null;
  reason?: string;
  raw?: unknown;
  repo?: string;
  ref?: string | null;
  commit?: string | null;
  subdir?: string;
  pkg?: string;
  registry?: string;
  integrity?: string | null;
  tarball?: string | null;
  dir?: string;
  requested?: string | null;
}

function trimTrailingSlash(value: unknown): string {
  const text = String(value).replace(/\\/g, '/').replace(/\/+$/, '');
  return text || '/';
}

/** 闸门 key 用的路径规范化：Windows 不区分大小写，POSIX 保留大小写。 */
export function gatePathKey(value: unknown): string {
  let text = trimTrailingSlash(value);
  if (IS_WINDOWS) {
    if (/^[A-Za-z]:/.test(text)) text = text[0].toLowerCase() + text.slice(1);
    text = text.toLowerCase();
  }
  return text;
}

function realDirectory(dir: string): string | null {
  try {
    const real = fs.realpathSync(dir);
    return fs.statSync(real).isDirectory() ? real : null;
  } catch {
    return null;
  }
}

function packageRoot(): string {
  try {
    return fs.realpathSync(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..'));
  } catch {
    return path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  }
}

function isExplicitLocalTarget(raw: string): boolean {
  if (/^file:/i.test(raw)) return true;
  if (/^[A-Za-z]:[\\/]/.test(raw)) return true;
  if (/^\\\\/.test(raw)) return true;
  if (/^\//.test(raw)) return true;
  if (/^~(?=$|[\\/])/.test(raw)) return true;
  if (/^\.{1,2}[\\/]/.test(raw)) return true;
  if (raw.includes('\\')) return true;
  return false;
}

function localPathFromRaw(raw: unknown): string {
  let value = String(raw || '').trim();
  if (/^file:/i.test(value)) {
    try {
      value = fileURLToPath(new URL(value));
    } catch {
      value = decodeURIComponent(value.replace(/^file:(?:\/\/)?/i, ''));
    }
  } else if (/^~(?=$|[\\/])/.test(value)) {
    value = path.join(os.homedir(), value.slice(1));
  }
  return path.resolve(value);
}

export function parseNpmSpec(raw: unknown): { pkg: string; version: string | null } | null {
  let value = String(raw == null ? '' : raw).trim();
  if (!value) return null;
  if (/^npm:/i.test(value)) value = value.slice(4).trim();
  if (!value || /\s/.test(value)) return null;
  const match = /^(@[^/@\s]+\/[^@\s]+|[^@\s/]+)(?:@([^\s]+))?$/.exec(value);
  if (!match || !NPM_NAME_RE.test(match[1])) return null;
  return { pkg: match[1].toLowerCase(), version: match[2] || null };
}

export function exactVersion(value: unknown): string | null {
  const match = EXACT_VERSION_RE.exec(String(value == null ? '' : value).trim());
  return match ? match[1] : null;
}

export function normalizeRegistry(value: unknown): string | null {
  let raw = String(value == null ? '' : value).trim();
  if (!raw) return DEFAULT_NPM_REGISTRY;
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) raw = 'https://' + raw;
  try {
    const url = new URL(raw);
    if (!/^https?:$/.test(url.protocol) || url.username || url.password || url.search || url.hash) return null;
    const pathname = url.pathname.replace(/\/+$/, '');
    return url.protocol.toLowerCase() + '//' + url.host.toLowerCase() + pathname;
  } catch {
    return null;
  }
}

function normalizeRepo(repo: unknown): string {
  return String(repo || '').trim().replace(/^https?:\/\/(?:www\.)?github\.com\//i, '').replace(/^github:/i, '').replace(/^\/+|\/+$/g, '').replace(/\.git$/i, '').toLowerCase();
}

function normalizeSubdir(subdir: unknown): string {
  const text = String(subdir || '').replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
  if (!text || text.split('/').some((part) => part === '..' || part === '.')) return '';
  return text;
}

interface GithubIdentityInput {
  repo: unknown;
  ref: unknown;
  commit: unknown;
  subdir: unknown;
  raw: unknown;
}

function githubIdentity({ repo, ref, commit, subdir, raw }: GithubIdentityInput): TargetIdentity {
  const normalizedRepo = normalizeRepo(repo);
  const sha = FULL_COMMIT_RE.test(String(commit || '')) ? String(commit).toLowerCase() : (FULL_COMMIT_RE.test(String(ref || '')) ? String(ref).toLowerCase() : null);
  const cleanSubdir = normalizeSubdir(subdir);
  const safeRef = (ref || null) as string | null;
  if (!normalizedRepo) return { version: IDENTITY_VERSION, kind: 'github', pinned: false, key: null, reason: 'github-repo-missing', raw };
  if (!sha) return { version: IDENTITY_VERSION, kind: 'github', pinned: false, key: null, reason: 'github-commit-required', repo: normalizedRepo, ref: safeRef, subdir: cleanSubdir, raw };
  return {
    version: IDENTITY_VERSION,
    kind: 'github',
    pinned: true,
    key: 'github:' + normalizedRepo + '@' + sha + (cleanSubdir ? '#' + cleanSubdir : ''),
    repo: normalizedRepo,
    ref: safeRef,
    commit: sha,
    subdir: cleanSubdir,
    raw,
  };
}

/** 从 resolveTarget 的 spec + checkOrigin 的 origin 里取“扫描实际审到的制品”。 */
export function identityFromScan(spec: unknown, origin: unknown): TargetIdentity {
  const originRecord = origin && typeof origin === 'object' ? origin as Record<string, unknown> : null;
  const metaValue = originRecord ? originRecord.meta : null;
  const meta: Record<string, unknown> = metaValue && typeof metaValue === 'object' ? metaValue as Record<string, unknown> : {};
  if (!spec || typeof spec !== 'object') return { version: IDENTITY_VERSION, kind: 'unknown', pinned: false, key: null, reason: 'spec-missing' };
  const specRecord = spec as Record<string, unknown>;
  if (specRecord.kind === 'local') {
    const dir = realDirectory(specRecord.dir as string);
    if (!dir) return { version: IDENTITY_VERSION, kind: 'local', pinned: false, key: null, reason: 'local-missing', raw: specRecord.label || specRecord.dir };
    return { version: IDENTITY_VERSION, kind: 'local', pinned: true, key: 'local:' + gatePathKey(dir), dir, raw: specRecord.label || specRecord.dir };
  }
  if (specRecord.kind === 'npm') {
    const pkg = String(specRecord.pkg || meta.pkg || '').toLowerCase();
    const version = exactVersion(meta.version || specRecord.version || '');
    const registry = normalizeRegistry(specRecord.registry || meta.registry || DEFAULT_NPM_REGISTRY);
    if (!pkg || !NPM_NAME_RE.test(pkg)) return { version: IDENTITY_VERSION, kind: 'npm', pinned: false, key: null, reason: 'npm-name-missing', raw: specRecord.label };
    if (!version) return { version: IDENTITY_VERSION, kind: 'npm', pinned: false, key: null, reason: 'npm-version-unresolved', pkg, requested: (specRecord.version || null) as string | null, raw: specRecord.label };
    if (!registry) return { kind: 'npm', pinned: false, key: null, reason: 'npm-registry-invalid', pkg, version, raw: specRecord.label };
    return {
      kind: 'npm',
      pinned: true,
      key: 'npm:' + registry + '::' + pkg + '@' + version,
      pkg, version, registry,
      integrity: typeof meta.integrity === 'string' ? meta.integrity : null,
      tarball: typeof meta.tarball === 'string' ? meta.tarball : null,
      raw: specRecord.label,
    };
  }
  if (specRecord.kind === 'github') {
    return githubIdentity({
      repo: specRecord.repo || meta.full_name,
      ref: specRecord.ref || meta.ref || null,
      commit: meta.commit || (FULL_COMMIT_RE.test(String(specRecord.ref || '')) ? specRecord.ref : null),
      subdir: specRecord.subdir,
      raw: specRecord.label,
    });
  }
  return { version: IDENTITY_VERSION, kind: String(specRecord.kind || 'unknown'), pinned: false, key: null, reason: 'unsupported-target-kind' };
}

function parseGithubTarget(raw: unknown): { repo: string; ref: string | null; subdir: string | null } | null {
  let text = String(raw || '').trim();
  if (/^github:/i.test(text)) text = 'https://github.com/' + text.slice(7);
  let match: RegExpExecArray | null = /^https?:\/\/(?:www\.)?github\.com\/([^/?#]+)\/([^/?#]+)(?:\/(?:tree|blob)\/([^/?#]+)(?:\/([^?#]+))?)?\/?(?:[?#].*)?$/i.exec(text);
  if (match) {
    let ref = match[3] || null;
    let subdir = match[4] || null;
    try { if (ref) ref = decodeURIComponent(ref); if (subdir) subdir = decodeURIComponent(subdir); } catch { /* keep */ }
    return { repo: match[1] + '/' + match[2].replace(/\.git$/i, ''), ref, subdir };
  }
  match = /^https?:\/\/codeload\.github\.com\/([^/]+)\/([^/]+)\/tar\.gz\/([^/?#]+)/i.exec(text);
  if (match) return { repo: match[1] + '/' + match[2], ref: match[3], subdir: null };
  // owner/repo 或 owner/repo#ref（不含 @scope/name 的 npm 包）。无 ref 无法固定到 commit，解析后会拒绝。
  match = /^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?(?:#([^\s]+))?$/.exec(text);
  if (match) {
    let ref = match[3] || null;
    try { if (ref) ref = decodeURIComponent(ref); } catch { /* keep */ }
    return { repo: match[1] + '/' + match[2], ref, subdir: null };
  }
  return null;
}

/** 从 plugin_manager install_bundle 的 target（+ registry）解析安装者实际会拿到的制品。 */
export function identityFromInstallTarget(rawTarget: unknown, options: { registry?: unknown } = {}): TargetIdentity {
  const raw = String(rawTarget == null ? '' : rawTarget).trim();
  if (!raw) return { version: IDENTITY_VERSION, kind: 'unknown', pinned: false, key: null, reason: 'target-missing' };

  if (isExplicitLocalTarget(raw)) {
    const candidate = localPathFromRaw(raw);
    const dir = realDirectory(candidate);
    if (!dir) return { version: IDENTITY_VERSION, kind: 'local', pinned: false, key: null, reason: 'local-not-directory', raw };
    return { version: IDENTITY_VERSION, kind: 'local', pinned: true, key: 'local:' + gatePathKey(dir), dir, raw };
  }

  if (/^(?:https?:\/\/(?:(?:www\.)?github\.com|codeload\.github\.com)\/|github:)/i.test(raw) || /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:#\S+)?$/.test(raw)) {
    const github = parseGithubTarget(raw);
    if (!github) return { version: IDENTITY_VERSION, kind: 'github', pinned: false, key: null, reason: 'github-target-invalid', raw };
    if (!github.ref) return { version: IDENTITY_VERSION, kind: 'github', pinned: false, key: null, reason: 'github-commit-required', repo: normalizeRepo(github.repo), raw };
    if (!FULL_COMMIT_RE.test(github.ref)) return { version: IDENTITY_VERSION, kind: 'github', pinned: false, key: null, reason: 'github-commit-required', repo: normalizeRepo(github.repo), ref: github.ref, raw };
    return githubIdentity({ repo: github.repo, ref: github.ref, commit: github.ref, subdir: github.subdir, raw });
  }

  if (/^https?:\/\//i.test(raw) || /^git\+|^git@/i.test(raw)) {
    return { version: IDENTITY_VERSION, kind: 'unknown', pinned: false, key: null, reason: 'remote-target-unpinned', raw };
  }

  const npm = parseNpmSpec(raw);
  if (!npm) return { version: IDENTITY_VERSION, kind: 'unknown', pinned: false, key: null, reason: 'target-unrecognized', raw };
  const version = exactVersion(npm.version || '');
  const registry = normalizeRegistry(options.registry);
  if (!registry) return { version: IDENTITY_VERSION, kind: 'npm', pinned: false, key: null, reason: 'npm-registry-invalid', pkg: npm.pkg, raw };
  if (!version) return { kind: 'npm', pinned: false, key: null, reason: 'npm-version-required', pkg: npm.pkg, version: npm.version || null, registry, raw };
  return { kind: 'npm', pinned: true, key: 'npm:' + registry + '::' + npm.pkg + '@' + version, pkg: npm.pkg, version, registry, raw };
}

export function isSelfTarget(rawTarget: unknown): boolean {
  const raw = String(rawTarget == null ? '' : rawTarget).trim();
  if (!raw) return false;
  if (/^(?:npm:)?@ugoiaxnuhc\/dsh-plugin-secaudit$/i.test(raw)) return true;
  if (isExplicitLocalTarget(raw)) {
    const dir = realDirectory(localPathFromRaw(raw));
    return Boolean(dir && gatePathKey(dir) === gatePathKey(packageRoot()));
  }
  return false;
}

export function keyFromSpec(spec: unknown, origin: unknown): string | null {
  return identityFromScan(spec, origin).key || null;
}

export function keyFromInstallTarget(rawTarget: unknown, options: { registry?: unknown } = {}): string | null {
  return identityFromInstallTarget(rawTarget, options).key || null;
}

export function inspectPackageRoot(): string {
  return packageRoot();
}
