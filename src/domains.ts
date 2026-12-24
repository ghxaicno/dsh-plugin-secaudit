/**
 * 域名与 URL：可信判定、内网/保留域、从文本里提取主机。
 */
import { TRUSTED_DOMAINS } from './const.js';

// 169.254.0.0/16 是链路本地/云元数据地址，不属于可信“内网”；不能随私网一起默认放行。
const PRIVATE_RE = /^(?:10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.0\.0\.0$|\[?::1?\]?$)/;
const NON_ROUTABLE_RE = /(?:^|\.)(?:test|invalid|example|localhost|local|internal|lan|home\.arpa)$/i;
// github.io 的子域是任意用户可托管的页面，不能作为默认可信后缀；显式 extra 仍可覆盖。
const DEFAULT_TRUSTED = new Set(TRUSTED_DOMAINS
  .map(normalizeDomainEntry)
  .filter((domain) => domain && domain !== 'github.io' && !domain.endsWith('.github.io')));
const EXTRA_TRUSTED_CACHE = new WeakMap<string[], Set<string>>();

const TLD = 'com|net|org|io|cn|dev|app|ai|co|me|xyz|top|info|biz|cloud|site|online|tech|store|shop|link|pro|live|fun|space|website|gov|edu|cc|tv|us|uk|jp|de|fr|ru|in|br|au|ca|hk|tw|sg|kr|nl|se|no|fi|dk|pl|it|es|ch|at|be|cz|pt|gr|ie|nz|za|mx|ar|cl|id|my|th|vn|ph|tr|il|ae|sa|ir|pk|bd|lk|np|mm|kh|la|mn';

/** 把用户输入的域名条目规范成小写主机名；允许带 scheme/端口/路径。 */
export function normalizeDomainEntry(entry: unknown): string {
  let value = String(entry == null ? '' : entry).trim().toLowerCase();
  if (!value) return '';
  value = value.replace(/^[a-z]+:\/\//, '').replace(/^\.+/, '');
  value = value.split(/[/?#]/)[0].split(':')[0].trim();
  return /^[a-z0-9.-]+$/.test(value) || value === 'localhost' ? value : '';
}

export function isNonRoutableHost(host: string): boolean {
  if (!host) return true;
  if (!host.includes('.')) return true;
  if (NON_ROUTABLE_RE.test(host)) return true;
  if (/(?:^|\.)example\.(?:com|net|org)$/i.test(host)) return true;
  if (/^example\./i.test(host) || host === 'example.com') return true;
  return false;
}

export function isPrivateHost(host: string): boolean {
  return PRIVATE_RE.test(host);
}

/** 点分隔后缀匹配，避免 evil-github.com 被当成 github.com。 */
export function isTrustedHost(host: string, extra: string[] = []): boolean {
  if (!host) return true;
  const value = String(host).toLowerCase();
  if (isNonRoutableHost(value) || isPrivateHost(value)) return true;
  if (matchesDomainSet(value, DEFAULT_TRUSTED)) return true;
  if (Array.isArray(extra) && extra.length) {
    let set = EXTRA_TRUSTED_CACHE.get(extra);
    if (!set) {
      set = new Set(extra.map(normalizeDomainEntry).filter(Boolean));
      EXTRA_TRUSTED_CACHE.set(extra, set);
    }
    if (matchesDomainSet(value, set)) return true;
  }
  return false;
}

/** 点分隔后缀匹配，避免 evil-github.com 被当成 github.com。 */
function matchesDomainSet(host: string, set: Set<string>): boolean {
  let candidate = host;
  while (candidate) {
    if (set.has(candidate)) return true;
    const dot = candidate.indexOf('.');
    if (dot < 0) break;
    candidate = candidate.slice(dot + 1);
  }
  return false;
}

/** 粗略的 registrable domain（用于聚合展示，不用于安全判定）。 */
export function registrableDomain(host: unknown): string {
  const parts = String(host || '').toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  const lastTwo = parts.slice(-2).join('.');
  const twoLevel = /^(?:co|com|net|org|gov|edu|ac)\.[a-z]{2}$/.test(lastTwo);
  return twoLevel ? parts.slice(-3).join('.') : lastTwo;
}

const URL_RE = /\b(?:https?|wss?|ftp):\/\/[^\s'"<>()\[\]{}|\\^]+/gi;

/** 从任意文本提取 URL（去掉尾部标点）。 */
export function extractUrls(text: unknown): Array<{ url: string; host: string; index: number }> {
  const found: Array<{ url: string; host: string; index: number }> = [];
  const source = String(text || '');
  let match: RegExpExecArray | null;
  URL_RE.lastIndex = 0;
  while ((match = URL_RE.exec(source)) !== null) {
    const url = match[0].replace(/[.,;:!?]+$/, '');
    try {
      const parsed = new URL(url);
      if (!parsed.hostname) continue;
      found.push({ url, host: parsed.hostname.toLowerCase(), index: match.index });
    } catch {
      // 忽略非法 URL
    }
    if (found.length >= 500) break;
  }
  return found;
}

const BARE_RE = new RegExp('\\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:' + TLD + ')\\b', 'gi');

/** 从文本提取裸域名（不含 URL 里的，调用方可自行去重）。 */
export function extractBareHosts(text: unknown): Array<{ host: string; index: number }> {
  const found: Array<{ host: string; index: number }> = [];
  const source = String(text || '');
  let match: RegExpExecArray | null;
  BARE_RE.lastIndex = 0;
  while ((match = BARE_RE.exec(source)) !== null) {
    found.push({ host: match[0].toLowerCase(), index: match.index });
    if (found.length >= 500) break;
  }
  return found;
}
