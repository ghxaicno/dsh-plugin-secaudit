/**
 * 把一次调用栈归到 DSH 官方 / 本地自写 / 第三方插件。
 * 这是启发式：原生代码、WASM、跨线程回调和动态拼接的栈可能归因不到，标记为 unknown。
 * 源文件是这个 .mts；由 `pnpm run build` 编译到 lib/runtime-guard/lib/attribution.mjs。
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { GUARD_ROOT } from './config.mjs';

export type ActorKind = 'official' | 'self' | 'unknown' | 'local' | 'third-party';

export interface GuardActor {
  id: string;
  name: string;
  kind: ActorKind;
  trusted: boolean;
  trustedByConfig?: boolean;
  root?: string;
  spec?: string;
}

export interface RootEntry {
  root: string;
  actor: GuardActor;
}

export interface PluginIndex {
  roots: RootEntry[];
  actors: Map<string, GuardActor>;
  official: GuardActor;
  self: GuardActor;
  unknown: GuardActor;
  home?: string;
  dshHome?: string;
  profileDir?: string;
  runtimeDir?: string;
}

export interface GuardSource {
  file: string;
  line: number;
}

export interface AttributionHit {
  actor: GuardActor;
  source: GuardSource | null;
}

interface ParsedFrame extends GuardSource {
  rawFile: string;
  column: number;
}

function normalizePath(value: unknown): string {
  return path.resolve(String(value || '')).replace(/\\/g, '/').toLowerCase();
}

function safeRealpath(value: string, originalFs: typeof fs): string | null {
  try { return originalFs.realpathSync(value); } catch { return null; }
}

function packageDir(profileDir: string, name: string): string {
  return path.join(profileDir, 'node_modules', ...String(name).split('/'));
}

export function buildPluginIndex({ profileDir, runtimeDir, config = {}, originalFs = fs }: {
  profileDir: string;
  runtimeDir: string;
  config?: { trustedPlugins?: string[] };
  originalFs?: typeof fs;
}): PluginIndex {
  const roots: RootEntry[] = [];
  const actors = new Map<string, GuardActor>();
  const official: GuardActor = { id: 'dsh-official', name: 'DSH 官方/内置', kind: 'official', trusted: true };
  const self: GuardActor = { id: 'runtime-guard', name: 'secaudit 运行时护栏', kind: 'self', trusted: true };
  const unknown: GuardActor = { id: 'unknown', name: '未知来源', kind: 'unknown', trusted: false };
  const addRoot = (root: string | null | undefined, actor: GuardActor): void => {
    if (!root) return;
    const normalized = normalizePath(root);
    if (!normalized) return;
    if (roots.some((item) => item.root === normalized && item.actor.id === actor.id)) return;
    roots.push({ root: normalized, actor });
  };

  addRoot(GUARD_ROOT, self);
  if (runtimeDir) addRoot(runtimeDir, official);

  const trustedPlugins = new Set(config.trustedPlugins || []);
  let manifest: { dependencies?: Record<string, unknown> } | null = null;
  try { manifest = JSON.parse(originalFs.readFileSync(path.join(profileDir, 'package.json'), 'utf8')); } catch { /* ignore */ }
  const deps: Record<string, unknown> = manifest && manifest.dependencies && typeof manifest.dependencies === 'object' ? manifest.dependencies : {};
  for (const [name, spec] of Object.entries(deps)) {
    const dir = packageDir(profileDir, name);
    const real = safeRealpath(dir, originalFs);
    if (!real) continue;
    const specText = String(spec || '');
    const local = /^@local\//i.test(name) || /^(?:link:|file:|portal:)/i.test(specText);
    const trustedByConfig = trustedPlugins.has(name);
    const actor: GuardActor = {
      id: name,
      name,
      kind: local ? 'local' : 'third-party',
      root: normalizePath(real),
      trusted: local || trustedByConfig,
      trustedByConfig,
      spec: specText.slice(0, 120),
    };
    actors.set(name, actor);
    addRoot(real, actor);
    addRoot(dir, actor);
  }
  roots.sort((a, b) => b.root.length - a.root.length);
  return { roots, actors, official, self, unknown };
}

function parseFrame(raw: string): ParsedFrame | null {
  let line = raw.trim();
  if (!line.startsWith('at ')) return null;
  line = line.slice(3).trim();
  if (line.startsWith('async ')) line = line.slice(6).trim();
  let location = line;
  const open = line.lastIndexOf('(');
  if (open >= 0 && line.endsWith(')')) location = line.slice(open + 1, -1);
  if (!location || location === '<anonymous>' || location.startsWith('node:') || location.startsWith('internal/')) return null;
  const match = /^(.*):(\d+):(\d+)$/.exec(location);
  if (!match) return null;
  let file = match[1];
  if (file.startsWith('file://')) {
    try { file = fileURLToPath(file); } catch { return null; }
  }
  if (!/^(?:[A-Za-z]:[\\/]|\\\\|\/)/.test(file)) return null;
  return { file: normalizePath(file), rawFile: file, line: Number(match[2]), column: Number(match[3]) };
}

function matchRoot(file: string, roots: RootEntry[]): RootEntry | null {
  for (const item of roots) {
    if (file === item.root || file.startsWith(item.root + '/')) return item;
  }
  return null;
}

export function attributeStack(stack: unknown, index: PluginIndex): AttributionHit {
  const lines = String(stack || '').split(/\r?\n/);
  let thirdPartyHit: AttributionHit | null = null;
  let localHit: AttributionHit | null = null;
  let officialHit: AttributionHit | null = null;
  let selfHit: AttributionHit | null = null;
  let unknownHit: AttributionHit | null = null;
  for (const line of lines) {
    const frame = parseFrame(line);
    if (!frame) continue;
    const matched = matchRoot(frame.file, index.roots);
    if (matched) {
      if (matched.actor.kind === 'official') {
        if (!officialHit) officialHit = { actor: matched.actor, source: null };
        continue;
      }
      if (matched.actor.kind === 'self') {
        if (!selfHit) selfHit = { actor: matched.actor, source: null };
        continue;
      }
      const hit: AttributionHit = { actor: matched.actor, source: { file: frame.rawFile, line: frame.line } };
      if (matched.actor.kind === 'third-party') {
        if (!thirdPartyHit) thirdPartyHit = hit;
      } else if (!localHit) {
        localHit = hit;
      }
      continue;
    }
    if (!unknownHit) unknownHit = { actor: index.unknown, source: { file: frame.rawFile, line: frame.line } };
  }
  // 不可信第三方优先于本地自写/官方：防止第三方调用受信任工具的代码后借归属放行。
  if (thirdPartyHit) return thirdPartyHit;
  if (localHit) return localHit;
  if (officialHit) return officialHit;
  if (selfHit) return selfHit;
  return unknownHit || { actor: index.unknown, source: null };
}

export function describeIndex(index: PluginIndex): GuardActor[] {
  const out: GuardActor[] = [];
  for (const item of index.roots) {
    if (item.actor.kind === 'third-party' && item.actor.trustedByConfig) out.push({ ...item.actor });
  }
  return out;
}
