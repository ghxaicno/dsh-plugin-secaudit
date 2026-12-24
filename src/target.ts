/**
 * 目标解析与来源获取：本地目录、已安装 DSH bundle、GitHub、npm。
 * 只下载与读取；不安装、不执行。
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { LIMITS } from './const.js';
import { fetchBuffer, fetchJson } from './fetch.js';
import { extractTarGz, resolveExtractRoot, safeRel } from './extract.js';
import { atomicWriteJson, readJsonSafe, sameRepo, sha512Base64 } from './util.js';
import type { Confidence, Severity } from './schema.js';

/** resolveTarget() 能识别的目标种类。 */
export type TargetKind = 'local' | 'npm' | 'github';

export interface LocalTargetSpec {
  kind: 'local';
  dir: string;
  label: string;
  installed?: string;
  ref?: string | null;
  subdir?: string | null;
}

export interface NpmTargetSpec {
  kind: 'npm';
  pkg: string;
  version: string | null;
  label: string;
  registry?: string;
  ref?: string | null;
  subdir?: string | null;
}

export interface GithubTargetSpec {
  kind: 'github';
  repo: string;
  ref: string | null;
  subdir: string | null;
  label: string;
}

export type TargetSpec = LocalTargetSpec | NpmTargetSpec | GithubTargetSpec;

export interface TargetOptions {
  profile?: unknown;
  ref?: string | null;
  signal?: AbortSignal | null;
  subdir?: string | null;
  maxDownloadBytes?: number;
  [key: string]: unknown;
}

export interface InstalledPackage {
  dir: string;
  name: string;
  version: string | null;
}

export interface NpmName {
  pkg: string;
  version: string | null;
}

/** 来路阶段的 finding：没有规则文件/行号，只有来源层面的说明。 */
export interface OriginFinding {
  id: string;
  severity: Severity;
  category: string;
  confidence: Confidence;
  title: string;
  detail: string;
  file: '';
  line: 0;
  evidence: string[];
}

/** 来路元数据：npm registry / GitHub API / package.json 的归一化结果，字段随目标种类变化。 */
export interface OriginMeta {
  name?: string | null;
  version?: string | null;
  license?: string | null;
  repository?: string;
  dependencies?: number;
  devDependencies?: number;
  dsh?: unknown;
  pkg?: string;
  tarball?: string | null;
  integrity?: string | null;
  unpackedSize?: number | null;
  fileCount?: number | null;
  deprecated?: string | null;
  maintainers?: number | null;
  attestations?: boolean;
  scripts?: Record<string, string>;
  bin?: unknown;
  downloads?: number | null;
  repo?: string;
  ref?: string | null;
  full_name?: string;
  stars?: number;
  forks?: number;
  created_at?: string;
  pushed_at?: string;
  archived?: boolean;
  description?: string;
  open_issues?: number;
  is_fork?: boolean;
  default_branch?: string;
  size_kb?: number;
  owner_type?: string | null;
  language?: string | null;
  homepage?: string;
  commit?: string | null;
  [key: string]: unknown;
}

export interface Origin {
  kind: TargetKind;
  label: string;
  facts: string[];
  findings: OriginFinding[];
  meta: OriginMeta;
  coverage: 'metadata' | 'full';
  [key: string]: unknown;
}

export interface SourceIntegrity {
  expected: string | null;
  actual: string;
  ok: boolean | null;
}

export interface SourceExtract {
  files: string[];
  links: Array<{ name: string; target: string; type: string }>;
  bytes: number;
  truncated: boolean;
  truncatedReason: string | null;
  error: string | null;
  maxEntries: number;
}

export interface FetchedSource {
  root: string;
  tarball: string;
  bytes: number;
  integrity: SourceIntegrity;
  extract: SourceExtract;
  cleanup: () => void;
}

interface CachedJsonOptions {
  ttlMs?: unknown;
  force?: unknown;
  maxBytes?: unknown;
  timeoutMs?: unknown;
  headers?: Record<string, string>;
  signal?: AbortSignal | null;
}

interface CacheEntry {
  url?: string;
  time?: number;
  data?: unknown;
}

interface PackageManifest {
  name?: string;
  version?: string;
  license?: string;
  repository?: string | { url?: string };
  dependencies?: Record<string, unknown> | null;
  devDependencies?: Record<string, unknown> | null;
  dsh?: unknown;
}

interface NpmDist {
  tarball?: string;
  integrity?: string;
  unpackedSize?: number;
  fileCount?: number;
  attestations?: unknown;
}

interface NpmRegistryDoc {
  name: string;
  version: string;
  license?: string | null;
  repository?: string | { url?: string } | null;
  dist?: NpmDist | null;
  dependencies?: Record<string, unknown> | null;
  deprecated?: string | false | null;
  maintainers?: unknown[] | null;
  scripts?: Record<string, string> | null;
  bin?: unknown;
}

interface NpmDownloadsDoc {
  downloads?: number;
}

interface GithubRepoDoc {
  full_name: string;
  stargazers_count: number;
  forks_count: number;
  created_at: string;
  pushed_at: string;
  archived: boolean;
  license?: { spdx_id?: string | null } | null;
  description?: string | null;
  open_issues_count: number;
  fork: boolean;
  default_branch: string;
  size: number;
  owner?: { type?: string } | null;
  language?: string | null;
  homepage?: string | null;
}

interface GithubCommitDoc {
  sha?: string | null;
}

function errorMessage(error: unknown): string {
  return String(error && (error as { message?: unknown }).message ? (error as { message: unknown }).message : error);
}

function expandHome(value: unknown): string {
  const raw = String(value || '');
  if (!/^~(?=$|[\\/])/.test(raw)) return raw;
  return path.join(os.homedir(), raw.slice(1));
}

function statSafe(target: string): fs.Stats | null {
  try { return fs.statSync(target); } catch { return null; }
}

function dataRoot(): string {
  return path.join(process.env.DSH_HOME || path.join(os.homedir(), '.dsh'), 'secaudit');
}

function cacheDir(): string {
  const dir = path.join(dataRoot(), 'cache', 'meta');
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function cacheFile(url: string): string {
  const key = crypto.createHash('sha256').update(url).digest('hex').slice(0, 32);
  return path.join(cacheDir(), key + '.json');
}

async function cachedJson<T>(url: string, options: CachedJsonOptions = {}): Promise<{ data: T; cached: boolean }> {
  const ttl = Number(options.ttlMs) > 0 ? Number(options.ttlMs) : 60 * 60 * 1000;
  const file = cacheFile(url);
  if (!options.force) {
    const cached = readJsonSafe<CacheEntry | null>(file);
    if (cached && cached.url === url && Date.now() - Number(cached.time || 0) < ttl && cached.data) {
      return { data: cached.data as T, cached: true };
    }
  }
  const data = await fetchJson<T>(url, options);
  try { atomicWriteJson(file, { url, time: Date.now(), data }); } catch { /* cache 失败不影响结果 */ }
  return { data, cached: false };
}

function parseNpmName(raw: unknown): NpmName | null {
  const match = /^(@[^/@\s]+\/[^@\s]+|[^@\s]+)(?:@([^\s]+))?$/.exec(String(raw || '').trim());
  if (!match) return null;
  if (!/^(?:@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/i.test(match[1])) return null;
  return { pkg: match[1], version: match[2] || null };
}

function profileDir(profile: unknown): string {
  if (profile) {
    const home = process.env.DSH_HOME || path.join(os.homedir(), '.dsh');
    return path.join(home, 'profiles', String(profile));
  }
  if (process.env.DSH_PROFILE_DIR) return process.env.DSH_PROFILE_DIR;
  const home = process.env.DSH_HOME || path.join(os.homedir(), '.dsh');
  return path.join(home, 'profiles', 'desktop');
}

/** 按已安装 bundle 名找目录（DSH 插件审查最常见的入口）。 */
export function findInstalled(name: unknown, profile: unknown): InstalledPackage | null {
  const parsed = parseNpmName(String(name || '').replace(/^npm:/i, ''));
  if (!parsed) return null;
  const candidates: string[] = [];
  const base = path.join(profileDir(profile), 'node_modules');
  candidates.push(path.join(base, ...parsed.pkg.split('/')));
  if (!parsed.pkg.includes('/')) candidates.push(path.join(base, parsed.pkg));
  for (const candidate of candidates) {
    const stat = statSafe(candidate);
    if (!stat || !stat.isDirectory()) continue;
    const manifest = path.join(candidate, 'package.json');
    if (!statSafe(manifest)) continue;
    try { return { dir: fs.realpathSync(candidate), name: parsed.pkg, version: parsed.version }; } catch { return { dir: candidate, name: parsed.pkg, version: parsed.version }; }
  }
  return null;
}

export function resolveTarget(target: unknown, options: TargetOptions = {}): TargetSpec {
  const raw = String(target == null ? '' : target).trim();
  if (!raw) throw new Error('缺少 target');

  if (/^file:\/\//i.test(raw)) {
    let dir = '';
    try {
      const parsed = new URL(raw);
      dir = decodeURIComponent(parsed.pathname.replace(/^\/([A-Za-z]:)/, '$1'));
    } catch {
      throw new Error('无法解析 file URL：' + raw);
    }
    const stat = statSafe(dir);
    if (!stat || !stat.isDirectory()) throw new Error('路径不存在或不是目录：' + dir);
    return { kind: 'local', dir: fs.realpathSync(dir), label: raw };
  }

  const expanded = expandHome(raw);
  const localStat = statSafe(expanded);
  if (localStat && localStat.isDirectory()) {
    return { kind: 'local', dir: fs.realpathSync(expanded), label: raw };
  }

  if (/^https?:\/\//i.test(raw)) {
    const github = /^https?:\/\/(?:www\.)?github\.com\/([^/]+)\/([^/?#]+)(?:\/(?:tree|blob)\/([^/?#]+)(?:\/([^?#]+))?)?/i.exec(raw);
    if (github) {
      const repo = github[1] + '/' + github[2].replace(/\.git$/i, '');
      let ref: string | null = github[3] || null;
      let subdir: string | null = github[4] || null;
      try { if (ref) ref = decodeURIComponent(ref); if (subdir) subdir = decodeURIComponent(subdir); } catch { /* keep */ }
      return { kind: 'github', repo, ref, subdir, label: raw };
    }
    const npmSite = /^https?:\/\/(?:www\.)?npmjs\.com\/package\/(@[^/]+\/[^/?#]+|[^/?#]+)(?:\/v\/([^/?#]+))?/i.exec(raw);
    if (npmSite) return { kind: 'npm', pkg: decodeURIComponent(npmSite[1]), version: npmSite[2] || null, label: raw };
    const registry = /^https?:\/\/registry\.npmjs\.org\/(@[^/]+\/[^/?#]+|[^/?#]+)(?:\/([^/?#]+))?/i.exec(raw);
    if (registry) return { kind: 'npm', pkg: decodeURIComponent(registry[1]), version: registry[2] || null, label: raw };
    throw new Error('不支持的地址：' + raw + '（支持 GitHub、npm 包、本地目录/已装插件）');
  }

  if (/^npm:/i.test(raw)) {
    const parsed = parseNpmName(raw.slice(4).trim());
    if (!parsed) throw new Error('不是合法的 npm 包名：' + raw);
    return { kind: 'npm', pkg: parsed.pkg, version: parsed.version, label: raw };
  }

  const installed = findInstalled(raw, options.profile);
  if (installed) {
    return { kind: 'local', dir: installed.dir, label: raw, installed: installed.name };
  }

  if (/^(?:\.{1,2}[\\/]|[A-Za-z]:[\\/]|\\\\|\/)/.test(raw) || raw.includes('\\')) {
    throw new Error('路径不存在：' + raw);
  }
  if (/^[\w.-]+\/[\w.-]+$/.test(raw)) {
    return { kind: 'github', repo: raw, ref: null, subdir: null, label: raw };
  }
  const npm = parseNpmName(raw);
  if (npm) return { kind: 'npm', pkg: npm.pkg, version: npm.version, label: raw };
  throw new Error('无法识别 target：' + raw + '（本地目录 / 已装插件 / GitHub owner/repo / npm 包名）');
}

function npmDocUrl(pkg: string, version: string | null): string {
  const encoded = pkg.startsWith('@') ? pkg.replace('/', '%2F') : encodeURIComponent(pkg);
  return version
    ? 'https://registry.npmjs.org/' + encoded + '/' + encodeURIComponent(version)
    : 'https://registry.npmjs.org/' + encoded + '/latest';
}

function githubHeaders(): Record<string, string> {
  const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN || '';
  return token ? { authorization: 'Bearer ' + token } : {};
}

function pushFinding(origin: Origin, severity: Severity, title: string, detail: string, evidence: string[] = []): void {
  origin.findings.push({
    id: 'origin-' + origin.findings.length,
    severity,
    category: 'origin',
    confidence: 'medium',
    title,
    detail,
    file: '',
    line: 0,
    evidence,
  });
}

export async function checkOrigin(spec: TargetSpec, options: TargetOptions = {}): Promise<Origin> {
  const origin: Origin = { kind: spec.kind, label: spec.label, facts: [], findings: [], meta: {}, coverage: 'metadata' };
  const signal = options.signal || null;
  const aborted = () => Boolean(signal && signal.aborted);

  if (spec.kind === 'local') {
    const manifest = readJsonSafe<PackageManifest | null>(path.join(spec.dir, 'package.json'));
    if (manifest) {
      origin.meta = {
        name: manifest.name || null,
        version: manifest.version || null,
        license: manifest.license || null,
        repository: typeof manifest.repository === 'string' ? manifest.repository : (manifest.repository && manifest.repository.url) || '',
        dependencies: Object.keys(manifest.dependencies || {}).length,
        devDependencies: Object.keys(manifest.devDependencies || {}).length,
        dsh: manifest.dsh || null,
      };
      origin.facts.push('本地包 ' + (manifest.name || '?') + '@' + (manifest.version || '?') + ' · 依赖 ' + origin.meta.dependencies + ' 个');
      if (manifest.dsh) origin.facts.push('清单里声明了 dsh 插件入口');
    } else {
      origin.facts.push('本地目录里没有可解析的 package.json');
    }
    if (spec.installed) origin.facts.push('目标来自已安装插件：' + spec.installed);
    origin.coverage = 'full';
    return origin;
  }

  if (spec.kind === 'npm') {
    const version = spec.version || options.ref || null;
    origin.meta.pkg = spec.pkg;
    origin.meta.version = version;
    try {
      const result = await cachedJson<NpmRegistryDoc>(npmDocUrl(spec.pkg, version), { maxBytes: 4 * 1024 * 1024, signal });
      const doc = result.data;
      origin.meta = {
        ...origin.meta,
        name: doc.name,
        version: doc.version,
        license: doc.license || null,
        repository: typeof doc.repository === 'string' ? doc.repository : (doc.repository && doc.repository.url) || '',
        tarball: doc.dist && doc.dist.tarball ? doc.dist.tarball : null,
        integrity: doc.dist && doc.dist.integrity ? doc.dist.integrity : null,
        unpackedSize: doc.dist && doc.dist.unpackedSize ? doc.dist.unpackedSize : null,
        fileCount: doc.dist && doc.dist.fileCount ? doc.dist.fileCount : null,
        dependencies: Object.keys(doc.dependencies || {}).length,
        deprecated: doc.deprecated || null,
        maintainers: Array.isArray(doc.maintainers) ? doc.maintainers.length : null,
        attestations: Boolean(doc.dist && doc.dist.attestations),
        scripts: doc.scripts || {},
        bin: doc.bin || null,
      };
      origin.facts.push('npm ' + doc.name + '@' + doc.version + '：依赖 ' + origin.meta.dependencies + ' 个 · 许可 ' + (doc.license || '无'));
      if (origin.meta.unpackedSize) origin.facts.push('解包体积 ' + Math.round(origin.meta.unpackedSize / 1024) + ' KB · ' + (origin.meta.fileCount || '?') + ' 个文件');
      if (origin.meta.maintainers != null) origin.facts.push('维护者 ' + origin.meta.maintainers + ' 人');
      if (origin.meta.attestations) origin.facts.push('发布带 provenance 证明（dist.attestations）');
      if (result.cached) origin.facts.push('元数据来自本地缓存（1 小时内）');
      const hooks = ['preinstall', 'install', 'postinstall', 'prepare'].filter((hook) => doc.scripts && doc.scripts[hook]);
      if (hooks.length) origin.facts.push('安装钩子：' + hooks.join('、'));

      if (doc.deprecated) pushFinding(origin, 'high', '包已被标记 deprecated', String(doc.deprecated).slice(0, 200));
      if (!origin.meta.repository) pushFinding(origin, 'medium', '没有仓库地址', '无法核对源码与发布包是否一致。');
      if (!origin.meta.integrity) pushFinding(origin, 'medium', 'registry 没有提供完整性校验值', '无法验证下载的 tarball 是否被篡改。');
      if (doc.bin) pushFinding(origin, 'medium', '包会安装命令到 PATH', '确认这些命令的用途。');
      if (origin.meta.unpackedSize && origin.meta.unpackedSize > 20 * 1024 * 1024) pushFinding(origin, 'low', '解包体积偏大', Math.round(origin.meta.unpackedSize / 1024 / 1024) + ' MB。');
      if (origin.meta.fileCount && origin.meta.fileCount > 5000) pushFinding(origin, 'low', '发布文件数量偏多', origin.meta.fileCount + ' 个文件，人工审查覆盖面有限。');

      try {
        const encoded = spec.pkg.startsWith('@') ? spec.pkg.replace('/', '%2F') : encodeURIComponent(spec.pkg);
        const downloads = await cachedJson<NpmDownloadsDoc>('https://api.npmjs.org/downloads/point/last-month/' + encoded, { ttlMs: 24 * 60 * 60 * 1000, signal });
        origin.meta.downloads = downloads.data && downloads.data.downloads != null ? downloads.data.downloads : null;
        if (origin.meta.downloads != null) origin.facts.push('上月下载 ' + origin.meta.downloads + ' 次');
        if (typeof origin.meta.downloads === 'number' && origin.meta.downloads < 100) pushFinding(origin, 'low', '下载量很低', '社区验证少，也可能只是新包。');
      } catch (error) { if (aborted()) throw error; /* 下载量拿不到就算了 */ }
    } catch (error) {
      if (aborted()) throw error;
      pushFinding(origin, 'low', '查不到 npm 元数据', errorMessage(error).slice(0, 180));
    }
    return origin;
  }

  if (spec.kind === 'github') {
    origin.meta.repo = spec.repo;
    origin.meta.ref = spec.ref || null;
    try {
      const result = await cachedJson<GithubRepoDoc>('https://api.github.com/repos/' + spec.repo, { headers: githubHeaders(), signal });
      const repo = result.data;
      const ageDays = Math.max(0, Math.floor((Date.now() - new Date(repo.created_at).getTime()) / 86400000));
      const staleDays = Math.floor((Date.now() - new Date(repo.pushed_at).getTime()) / 86400000);
      origin.meta = {
        ...origin.meta,
        full_name: repo.full_name,
        stars: repo.stargazers_count,
        forks: repo.forks_count,
        created_at: repo.created_at,
        pushed_at: repo.pushed_at,
        archived: repo.archived,
        license: repo.license && repo.license.spdx_id ? repo.license.spdx_id : null,
        description: repo.description || '',
        open_issues: repo.open_issues_count,
        is_fork: repo.fork,
        default_branch: repo.default_branch,
        size_kb: repo.size,
        owner_type: repo.owner && repo.owner.type ? repo.owner.type : null,
        language: repo.language || null,
        homepage: repo.homepage || '',
      };
      origin.facts.push('仓库 ' + repo.full_name + '：★' + repo.stargazers_count + ' · fork ' + repo.forks_count + ' · 建于 ' + ageDays + ' 天前');
      origin.facts.push('最近推送 ' + staleDays + ' 天前 · 许可 ' + (origin.meta.license || '无') + ' · 默认分支 ' + repo.default_branch);
      origin.facts.push('体积 ' + repo.size + ' KB · 开放 issue ' + repo.open_issues_count + ' · 主要语言 ' + (repo.language || '未知'));
      if (repo.description) origin.facts.push('简介：' + String(repo.description).slice(0, 140));
      if (repo.archived) pushFinding(origin, 'medium', '仓库已归档', '作者停止维护，后续无人修安全问题。');
      if (repo.fork) pushFinding(origin, 'low', '这是 fork 仓库', '需确认它是否与原版一致、是否被改过。');
      if (!repo.license) pushFinding(origin, 'low', '没有开源许可', '没有许可证时，授权和分发都缺少依据。');
      if (ageDays < 30 && repo.stargazers_count > 200) pushFinding(origin, 'medium', '星数与仓库年龄不匹配', ageDays + ' 天拿到 ' + repo.stargazers_count + ' 星，留意刷星或营销。');
      if (staleDays > 730) pushFinding(origin, 'medium', '两年以上没有推送', '无人维护的代码更容易带着未修的漏洞。');
      if (repo.stargazers_count < 3 && ageDays < 90) pushFinding(origin, 'low', '新仓库且社区验证少', '★' + repo.stargazers_count + '，建于 ' + ageDays + ' 天前。');
      if (repo.size > 300000) pushFinding(origin, 'low', '仓库体积偏大', repo.size + ' KB，可能包含大量二进制或构建产物。');
    } catch (error) {
      if (aborted()) throw error;
      pushFinding(origin, 'low', '查不到仓库元数据', errorMessage(error).slice(0, 180));
    }
    // 解析 ref 到 commit（可复现）
    const ref = spec.ref || origin.meta.default_branch || 'main';
    try {
      const commit = await cachedJson<GithubCommitDoc>('https://api.github.com/repos/' + spec.repo + '/commits/' + encodeURIComponent(ref), { headers: githubHeaders(), signal });
      const sha = commit.data && commit.data.sha ? commit.data.sha : null;
      origin.meta.commit = sha;
      if (sha) origin.facts.push('提交 ' + sha.slice(0, 12) + '（' + ref + '）');
    } catch (error) {
      if (aborted()) throw error;
      origin.meta.commit = null;
    }
    return origin;
  }

  return origin;
}

/**
 * 下载远程源码到临时目录。
 */
export async function fetchSource(spec: TargetSpec, originMeta: OriginMeta = {}, options: TargetOptions = {}): Promise<FetchedSource> {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'secaudit-'));
  try {
    let url: string | null = null;
    let expected: string | null = null;
    if (spec.kind === 'github') {
      const ref = originMeta.commit || options.ref || spec.ref || originMeta.default_branch || 'main';
      const encoded = String(ref).split('/').map(encodeURIComponent).join('/');
      url = 'https://codeload.github.com/' + spec.repo + '/tar.gz/' + encoded;
    } else if (spec.kind === 'npm') {
      url = originMeta.tarball || null;
      expected = originMeta.integrity || null;
      if (!url) throw new Error('registry 没有给出 tarball 地址');
    } else {
      throw new Error('本地目标不需要下载');
    }
    if (!url) throw new Error('缺少下载地址');

    const buffer = await fetchBuffer(url, { maxBytes: options.maxDownloadBytes || LIMITS.maxDownloadBytes, signal: options.signal });
    const actual = sha512Base64(buffer);
    const integrity: SourceIntegrity = { expected, actual, ok: expected ? expected === actual : null };
    const extractDir = path.join(temp, 'src');
    fs.mkdirSync(extractDir, { recursive: true });
    const extract: SourceExtract = extractTarGz(buffer, extractDir);
    let root = resolveExtractRoot(extractDir);
    const subdir = options.subdir || spec.subdir;
    if (subdir) {
      const candidate = path.join(root, safeRel(subdir) || '');
      const candidateStat = statSafe(candidate);
      if (candidateStat && candidateStat.isDirectory()) root = candidate;
    }
    return {
      root,
      tarball: url,
      bytes: buffer.length,
      integrity,
      extract,
      cleanup: () => { try { fs.rmSync(temp, { recursive: true, force: true }); } catch { /* ignore */ } },
    };
  } catch (error) {
    try { fs.rmSync(temp, { recursive: true, force: true }); } catch { /* ignore */ }
    throw error;
  }
}

export { sameRepo };
