/**
 * 仅用于编译期：hooks.mjs 继续保留原生 JS（动态替换 Node 内置模块的方法），
 * 这里给 bootstrap.mts 提供它的最小返回形状；运行时不加载本声明。
 */
import type { GuardConfig } from './config.mjs';
import type { PluginIndex } from './attribution.mjs';
import type { AskEvent } from './ask.mjs';

export interface HooksState {
  mode: string;
  events: number;
  asked: number;
}

export function installHooks(input: {
  config: GuardConfig;
  index: PluginIndex;
  store: { append(event: Record<string, unknown>): void; writeStatus(extra?: Record<string, unknown>): void };
  asker?: ((event: AskEvent) => unknown) | null;
  onEvent?: ((info: { event: unknown; events: number; asked: number }) => void) | null;
}): { state: HooksState; original: Record<string, unknown> };
