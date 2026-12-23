/**
 * secaudit 2.0 对外入口（兼容旧 import 名字）。
 */
export { audit } from './lib/engine.js';
export { scanFile } from './lib/scan.js';
export { resolveTarget, checkOrigin, fetchSource } from './lib/target.js';
export { renderMarkdown, renderSummary } from './lib/report.js';
export { verdictOf, decideDecision } from './lib/score.js';
