/**
 * 锁文件检查：依赖来源、完整性、安装脚本。
 */
import { isTrustedHost } from './domains.js';
import { hostOf } from './util.js';

interface LockFinding { name: string; resolved: string }
interface LockAnalysis {
  name: string;
  packages: number;
  nonRegistry: LockFinding[];
  missingIntegrity: number;
  installScripts: string[];
}
interface LockError { error: string }

function officialResolved(url: string): boolean {
  try {
    const host = hostOf(url);
    if (!host) return true;
    return host === 'registry.npmjs.org' || host === 'registry.npmmirror.com' || isTrustedHost(host);
  } catch {
    return true;
  }
}

export function analyzeNpmLock(text: unknown): LockAnalysis | LockError {
  let data: unknown;
  try { data = JSON.parse(String(text)); } catch { return { error: 'invalid-json' }; }
  const root = data && typeof data === 'object' ? data as { packages?: unknown } : null;
  const packages: Record<string, unknown> = root && root.packages && typeof root.packages === 'object' ? root.packages as Record<string, unknown> : {};
  const result: LockAnalysis = { name: 'package-lock.json', packages: 0, nonRegistry: [], missingIntegrity: 0, installScripts: [] };
  for (const [key, value] of Object.entries(packages)) {
    if (!value || typeof value !== 'object' || !key) continue;
    if (key === '') continue;
    const item = value as Record<string, unknown>;
    result.packages += 1;
    if (typeof item.resolved === 'string' && /^(?:git\+|git:|https?:|file:)/i.test(item.resolved)) {
      if (/^https?:/i.test(item.resolved) && !officialResolved(item.resolved)) {
        result.nonRegistry.push({ name: key.replace(/^.*node_modules\//, ''), resolved: item.resolved });
      } else if (!/^https?:/i.test(item.resolved)) {
        result.nonRegistry.push({ name: key.replace(/^.*node_modules\//, ''), resolved: item.resolved });
      }
    }
    if (item.hasInstallScript === true) {
      result.installScripts.push(key.replace(/^.*node_modules\//, ''));
    }
    if (item.link !== true && item.resolved && !item.integrity && /^node_modules\//.test(key)) {
      result.missingIntegrity += 1;
    }
  }
  result.nonRegistry = result.nonRegistry.slice(0, 30);
  result.installScripts = [...new Set(result.installScripts)].slice(0, 30);
  return result;
}

export function analyzePnpmLock(text: unknown): LockAnalysis {
  const source = String(text || '');
  const result: LockAnalysis = { name: 'pnpm-lock.yaml', packages: 0, nonRegistry: [], missingIntegrity: 0, installScripts: [] };
  result.packages = (source.match(/^ {2}(?:\/|[\w@])/gm) || []).length;
  const lines = source.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    if (/requiresBuild:\s*true/.test(lines[i])) {
      for (let j = i - 1; j >= Math.max(0, i - 20); j -= 1) {
        const match = /^\s{2}\/?((?:@[^/\s]+\/)?[^:\s]+)@([^:\s]+):\s*$/.exec(lines[j]);
        if (match) { result.installScripts.push(match[1]); break; }
      }
    }
    const resolved = /\b(?:tarball|resolution):\s*['"]?(https?:\/\/[^'"\s]+)/.exec(lines[i]);
    if (resolved && !officialResolved(resolved[1])) {
      result.nonRegistry.push({ name: '(pnpm)', resolved: resolved[1] });
    }
  }
  result.installScripts = [...new Set(result.installScripts)].slice(0, 30);
  result.nonRegistry = result.nonRegistry.slice(0, 30);
  return result;
}

export function analyzeYarnLock(text: unknown): LockAnalysis {
  const source = String(text || '');
  const result: LockAnalysis = { name: 'yarn.lock', packages: 0, nonRegistry: [], missingIntegrity: 0, installScripts: [] };
  for (const match of source.matchAll(/^(\S[^:\n]*):\s*$/gm)) {
    if (!/^\s*$/.test(match[1]) && !/^#/.test(match[1])) result.packages += 1;
  }
  for (const match of source.matchAll(/resolved\s+"(https?:\/\/[^"]+)"/g)) {
    if (!officialResolved(match[1])) result.nonRegistry.push({ name: '(yarn)', resolved: match[1] });
  }
  result.nonRegistry = result.nonRegistry.slice(0, 30);
  return result;
}

export function analyzeLock(text: unknown, base: string): LockAnalysis | LockError {
  if (base === 'pnpm-lock.yaml') return analyzePnpmLock(text);
  if (base === 'yarn.lock') return analyzeYarnLock(text);
  return analyzeNpmLock(text);
}
