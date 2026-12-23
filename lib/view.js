/**
 * secaudit 2.0 本地审查台页面骨架。
 *
 * 单页 hash 路由：#tab=overview|history|scan|allowlist|settings，#scan=<id> 直达扫描详情。
 * 零外部资源：样式与脚本全部内联；来自服务端的数据只用 textContent / createElement 渲染。
 */
import { ENGINE_VERSION } from './const.js';
import { CONFIG_LIMITS, DEFAULT_CONFIG } from './options.js';

/** 页面样式：尽量复用 DSH 设置页的 --dsw-alias-* 变量，独立打开时用回退色，支持浅色/深色。 */
const STYLE = String.raw`
*, *::before, *::after { box-sizing: border-box; }
:root {
  color-scheme: light dark;
  --sa-bg: var(--dsw-alias-bg-layer-1, #ffffff);
  --sa-bg-2: var(--dsw-alias-bg-layer-2, #f5f7fa);
  --sa-bg-3: var(--dsw-alias-bg-layer-3, #e9edf2);
  --sa-text: var(--dsw-alias-label-primary, #20242a);
  --sa-text-2: var(--dsw-alias-label-secondary, #5a6470);
  --sa-text-3: var(--dsw-alias-label-tertiary, #8a949f);
  --sa-border: var(--dsw-alias-border-l1, rgba(15, 23, 42, 0.12));
  --sa-border-2: var(--dsw-alias-border-l2, rgba(15, 23, 42, 0.22));
  --sa-brand: var(--dsw-alias-brand-primary, #247bbf);
  --sa-brand-soft: rgba(36, 123, 191, 0.12);
  --sa-ok: var(--dsw-alias-state-success-primary, #1a7f37);
  --sa-ok-soft: rgba(26, 127, 55, 0.12);
  --sa-warn: var(--dsw-alias-state-warning-primary, #8f6400);
  --sa-warn-soft: rgba(143, 100, 0, 0.14);
  --sa-danger: var(--dsw-alias-state-error-primary, #c63b32);
  --sa-danger-soft: rgba(198, 59, 50, 0.12);
  --sa-info: var(--dsw-alias-state-info-primary, #0b66c3);
  --sa-info-soft: rgba(11, 102, 195, 0.1);
  --sa-muted-soft: rgba(90, 100, 112, 0.12);
  --sa-radius: 10px;
  --sa-mono: var(--dsw-alias-font-mono, ui-monospace, SFMono-Regular, 'Cascadia Code', Consolas, 'Liberation Mono', monospace);
  --sa-font: var(--dsw-alias-font-family, -apple-system, BlinkMacSystemFont, 'Segoe UI', 'Microsoft YaHei', 'PingFang SC', 'Hiragino Sans GB', sans-serif);
  --sa-shadow: 0 1px 2px rgba(15, 23, 42, 0.05);
}
@media (prefers-color-scheme: dark) {
  :root {
    --sa-bg: var(--dsw-alias-bg-layer-1, #16181d);
    --sa-bg-2: var(--dsw-alias-bg-layer-2, #101216);
    --sa-bg-3: var(--dsw-alias-bg-layer-3, #232730);
    --sa-text: var(--dsw-alias-label-primary, #e8ebf0);
    --sa-text-2: var(--dsw-alias-label-secondary, #a7b0bc);
    --sa-text-3: var(--dsw-alias-label-tertiary, #7c8591);
    --sa-border: var(--dsw-alias-border-l1, rgba(255, 255, 255, 0.12));
    --sa-border-2: var(--dsw-alias-border-l2, rgba(255, 255, 255, 0.24));
    --sa-brand: var(--dsw-alias-brand-primary, #4d9fdd);
    --sa-brand-soft: rgba(77, 159, 221, 0.16);
    --sa-ok: var(--dsw-alias-state-success-primary, #4cc38a);
    --sa-ok-soft: rgba(76, 195, 138, 0.14);
    --sa-warn: var(--dsw-alias-state-warning-primary, #e0a83a);
    --sa-warn-soft: rgba(224, 168, 58, 0.16);
    --sa-danger: var(--dsw-alias-state-error-primary, #f2665c);
    --sa-danger-soft: rgba(242, 102, 92, 0.16);
    --sa-info: var(--dsw-alias-state-info-primary, #6aa9e6);
    --sa-info-soft: rgba(106, 169, 230, 0.16);
    --sa-muted-soft: rgba(167, 176, 188, 0.14);
    --sa-shadow: 0 1px 2px rgba(0, 0, 0, 0.35);
  }
}
html, body { margin: 0; padding: 0; }
body {
  min-height: 100vh;
  background: var(--sa-bg-2);
  color: var(--sa-text);
  font-family: var(--sa-font);
  font-size: 14px;
  line-height: 1.6;
  -webkit-font-smoothing: antialiased;
}
[hidden] { display: none !important; }
h1, h2, h3, h4, p { margin: 0; }
a { color: var(--sa-brand); text-decoration: none; }
a:hover { text-decoration: underline; }
button, input, select, textarea { font: inherit; color: inherit; }
.sa-app { max-width: 1120px; margin: 0 auto; padding: 24px 20px 72px; }
.sa-header { display: flex; flex-direction: column; gap: 14px; margin-bottom: 20px; }
.sa-header-main { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.sa-brand { display: flex; align-items: center; gap: 10px; min-width: 0; }
.sa-logo { width: 26px; height: 26px; flex: 0 0 auto; color: var(--sa-brand); }
.sa-title { font-size: 20px; font-weight: 600; letter-spacing: .01em; }
.sa-version { flex: 0 0 auto; padding: 1px 8px; border: 1px solid var(--sa-border); border-radius: 999px; color: var(--sa-text-3); font-size: 12px; }
.sa-header-actions { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
.sa-header-meta { color: var(--sa-text-2); font-size: 12px; }
.sa-tabs { display: flex; flex-wrap: wrap; gap: 4px; border-bottom: 1px solid var(--sa-border); }
.sa-tab { padding: 7px 12px; margin-bottom: -1px; border: 1px solid transparent; border-bottom: 0; border-radius: 8px 8px 0 0; color: var(--sa-text-2); font-size: 13px; }
.sa-tab:hover { background: var(--sa-bg-2); color: var(--sa-text); text-decoration: none; }
.sa-tab[aria-current="page"] { border-color: var(--sa-border); background: var(--sa-bg); color: var(--sa-brand); font-weight: 600; }
.sa-main { display: block; }
.sa-page { display: flex; flex-direction: column; gap: 16px; }
.sa-page-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.sa-page-head-text { display: flex; flex-direction: column; gap: 3px; min-width: 0; }
.sa-section-title { font-size: 16px; font-weight: 600; }
.sa-sub { color: var(--sa-text-2); font-size: 12px; }
.sa-hint { color: var(--sa-text-2); font-size: 12px; line-height: 1.5; overflow-wrap: anywhere; }
.sa-card { display: flex; flex-direction: column; gap: 10px; border: 1px solid var(--sa-border); border-radius: var(--sa-radius); background: var(--sa-bg); padding: 16px 18px; box-shadow: var(--sa-shadow); }
.sa-card-title { font-size: 14px; font-weight: 600; }
.sa-stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }
.sa-stat { display: flex; flex-direction: column; gap: 2px; border: 1px solid var(--sa-border); border-radius: var(--sa-radius); background: var(--sa-bg); padding: 14px 16px; box-shadow: var(--sa-shadow); }
.sa-stat-label { color: var(--sa-text-2); font-size: 12px; }
.sa-stat-value { font-size: 24px; font-weight: 700; line-height: 1.3; }
.sa-stat-value[data-tone="ok"] { color: var(--sa-ok); }
.sa-stat-value[data-tone="caution"] { color: var(--sa-warn); }
.sa-stat-value[data-tone="danger"] { color: var(--sa-danger); }
.sa-stat-value[data-tone="info"] { color: var(--sa-brand); }
.sa-table-wrap { overflow-x: auto; border: 1px solid var(--sa-border); border-radius: 8px; }
.sa-table { width: 100%; min-width: 720px; border-collapse: collapse; font-size: 13px; }
.sa-table th, .sa-table td { padding: 8px 12px; border-bottom: 1px solid var(--sa-border); text-align: left; vertical-align: middle; }
.sa-table th { background: var(--sa-bg-2); color: var(--sa-text-2); font-size: 12px; font-weight: 600; white-space: nowrap; }
.sa-table tbody tr:last-child td { border-bottom: 0; }
.sa-table tbody tr.sa-clickable { cursor: pointer; }
.sa-table tbody tr.sa-clickable:hover, .sa-table tbody tr.sa-clickable:focus-visible { background: var(--sa-bg-2); }
.sa-table td.sa-target { max-width: 320px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.sa-nowrap { white-space: nowrap; }
.sa-badge { display: inline-flex; align-items: center; gap: 4px; padding: 1px 8px; border: 1px solid transparent; border-radius: 999px; font-size: 12px; font-weight: 600; white-space: nowrap; }
.sa-badge[data-tone="ok"] { background: var(--sa-ok-soft); color: var(--sa-ok); }
.sa-badge[data-tone="caution"] { background: var(--sa-warn-soft); color: var(--sa-warn); }
.sa-badge[data-tone="danger"] { background: var(--sa-danger-soft); color: var(--sa-danger); }
.sa-badge[data-tone="info"] { background: var(--sa-info-soft); color: var(--sa-info); }
.sa-badge[data-tone="muted"] { background: var(--sa-muted-soft); color: var(--sa-text-2); }
.sa-btn { display: inline-flex; align-items: center; justify-content: center; gap: 6px; padding: 6px 12px; border: 1px solid var(--sa-border-2); border-radius: 8px; background: var(--sa-bg); color: var(--sa-text); font-size: 13px; line-height: 1.4; cursor: pointer; text-decoration: none; }
.sa-btn:hover { background: var(--sa-bg-2); text-decoration: none; }
.sa-btn:disabled { opacity: .5; cursor: default; }
.sa-btn[data-variant="primary"] { border-color: var(--sa-brand); background: var(--sa-brand); color: #ffffff; }
.sa-btn[data-variant="primary"]:hover { filter: brightness(1.06); }
.sa-btn[data-variant="primary"]:disabled { filter: none; }
.sa-btn-ghost { border-color: transparent; background: transparent; color: var(--sa-text-2); }
.sa-btn-ghost:hover { background: var(--sa-bg-2); color: var(--sa-text); }
button:focus-visible, a:focus-visible, input:focus-visible, select:focus-visible, summary:focus-visible { outline: 2px solid var(--sa-brand); outline-offset: 2px; }
.sa-toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.sa-search { max-width: 320px; }
.sa-select { min-width: 110px; }
.sa-input, .sa-select { padding: 7px 10px; border: 1px solid var(--sa-border-2); border-radius: 8px; background: var(--sa-bg); color: var(--sa-text); font-size: 13px; line-height: 1.4; }
.sa-input { width: 100%; }
.sa-select { width: auto; }
.sa-select-narrow { min-width: 0; width: 120px; }
.sa-form { display: flex; flex-direction: column; gap: 12px; }
.sa-field { display: flex; flex-direction: column; gap: 5px; min-width: 0; }
.sa-field > label { font-size: 13px; font-weight: 500; }
.sa-grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; }
.sa-check { display: flex; align-items: flex-start; gap: 8px; font-size: 13px; cursor: pointer; }
.sa-check input { flex: 0 0 auto; width: 16px; height: 16px; margin-top: 2px; accent-color: var(--sa-brand); }
.sa-switch { width: 17px; height: 17px; accent-color: var(--sa-brand); cursor: pointer; }
.sa-form-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; }
.sa-row-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.sa-status { color: var(--sa-text-2); font-size: 12px; overflow-wrap: anywhere; }
.sa-status[data-tone="error"] { color: var(--sa-danger); }
.sa-details { border: 1px solid var(--sa-border); border-radius: 8px; padding: 8px 12px; }
.sa-details > summary { cursor: pointer; color: var(--sa-text-2); font-size: 13px; }
.sa-details[open] { display: flex; flex-direction: column; gap: 12px; }
.sa-details[open] > summary { margin-bottom: 4px; }
.sa-settings-fields { display: flex; flex-direction: column; }
.sa-setting { display: grid; grid-template-columns: minmax(0, 1fr) minmax(140px, 220px); gap: 8px 24px; align-items: center; padding: 10px 0; border-top: 1px solid var(--sa-border); }
.sa-setting:first-child { border-top: 0; padding-top: 0; }
.sa-setting-text { min-width: 0; }
.sa-setting-label { font-size: 13px; font-weight: 500; }
.sa-setting-control { display: flex; justify-content: flex-end; }
.sa-setting-control .sa-input { max-width: 220px; text-align: right; }
.sa-code { font-family: var(--sa-mono); font-size: 12px; overflow-wrap: anywhere; }
.sa-meta-row { display: flex; flex-wrap: wrap; gap: 6px 16px; color: var(--sa-text-2); font-size: 12px; }
.sa-meta-item { overflow-wrap: anywhere; }
.sa-detail-head { gap: 8px; }
.sa-detail-target { font-size: 18px; font-weight: 600; overflow-wrap: anywhere; }
.sa-banner { display: flex; flex-direction: column; gap: 10px; border: 1px solid var(--sa-border); border-radius: var(--sa-radius); padding: 14px 18px; background: var(--sa-bg); }
.sa-banner[data-tone="ok"] { border-color: var(--sa-ok); background: var(--sa-ok-soft); }
.sa-banner[data-tone="caution"] { border-color: var(--sa-warn); background: var(--sa-warn-soft); }
.sa-banner[data-tone="danger"] { border-color: var(--sa-danger); background: var(--sa-danger-soft); }
.sa-banner-main { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
.sa-banner-level { font-size: 18px; font-weight: 700; }
.sa-banner-code { color: var(--sa-text-2); font-family: var(--sa-mono); font-size: 12px; }
.sa-banner-facts { display: flex; flex-wrap: wrap; gap: 6px 16px; color: var(--sa-text-2); font-size: 12px; }
.sa-banner-fact { overflow-wrap: anywhere; }
.sa-banner-summary { font-size: 13px; overflow-wrap: anywhere; }
.sa-untrusted { border: 1px solid var(--sa-warn); border-left: 3px solid var(--sa-warn); border-radius: 8px; padding: 9px 12px; background: var(--sa-warn-soft); color: var(--sa-text); font-size: 12px; overflow-wrap: anywhere; }
.sa-reason-group { display: flex; flex-direction: column; gap: 4px; }
.sa-reason-title { color: var(--sa-text-2); font-size: 12px; font-weight: 600; }
.sa-list { margin: 0; padding-left: 18px; display: flex; flex-direction: column; gap: 5px; font-size: 13px; overflow-wrap: anywhere; }
.sa-finding-list { display: flex; flex-direction: column; gap: 14px; }
.sa-finding-group { display: flex; flex-direction: column; gap: 8px; }
.sa-finding-group-title { color: var(--sa-text-2); font-size: 12px; font-weight: 600; letter-spacing: .02em; }
.sa-finding { display: flex; flex-direction: column; gap: 7px; border: 1px solid var(--sa-border); border-radius: 8px; padding: 12px 14px; }
.sa-finding-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.sa-finding-title { font-size: 14px; font-weight: 600; overflow-wrap: anywhere; }
.sa-finding-meta { color: var(--sa-text-2); font-size: 12px; }
.sa-finding-rule { color: var(--sa-text-3); }
.sa-finding-loc { color: var(--sa-text-2); font-family: var(--sa-mono); font-size: 12px; overflow-wrap: anywhere; }
.sa-finding-detail, .sa-remediation, .sa-answer-a { font-size: 13px; overflow-wrap: anywhere; }
.sa-remediation-label { font-weight: 600; }
.sa-evidence-label { color: var(--sa-text-2); font-size: 12px; }
.sa-evidence { margin: 0; padding: 9px 11px; border: 1px solid var(--sa-border); border-radius: 8px; background: var(--sa-bg-2); color: var(--sa-text); font-family: var(--sa-mono); font-size: 12px; line-height: 1.55; white-space: pre-wrap; overflow-wrap: anywhere; word-break: break-word; max-height: 300px; overflow: auto; }
.sa-chip { padding: 4px 10px; border: 1px solid var(--sa-border-2); border-radius: 999px; background: var(--sa-bg); color: var(--sa-text-2); font-size: 12px; cursor: pointer; }
.sa-chip:hover { background: var(--sa-bg-2); color: var(--sa-text); }
.sa-chip[aria-pressed="true"] { border-color: var(--sa-brand); background: var(--sa-brand-soft); color: var(--sa-brand); font-weight: 600; }
.sa-answer { display: flex; flex-direction: column; gap: 5px; padding-top: 12px; border-top: 1px solid var(--sa-border); }
.sa-answer:first-of-type { padding-top: 0; border-top: 0; }
.sa-answer-q { font-size: 13px; font-weight: 600; }
.sa-kv { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 8px 18px; }
.sa-kv-item { min-width: 0; }
.sa-kv-key { color: var(--sa-text-2); font-size: 12px; overflow-wrap: anywhere; }
.sa-kv-value { font-size: 13px; overflow-wrap: anywhere; }
.sa-kv-section { display: flex; flex-direction: column; gap: 6px; padding-top: 10px; border-top: 1px solid var(--sa-border); }
.sa-kv-section:first-of-type { padding-top: 0; border-top: 0; }
.sa-kv-section-title { color: var(--sa-text-2); font-size: 12px; font-weight: 600; }
.sa-diff-body { display: flex; flex-direction: column; gap: 10px; }
.sa-diff-col { display: flex; flex-direction: column; gap: 4px; }
.sa-diff-title { color: var(--sa-text-2); font-size: 12px; font-weight: 600; }
.sa-diff-item { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; overflow-wrap: anywhere; }
.sa-job { gap: 8px; }
.sa-job-head { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
.sa-job-state { font-size: 13px; font-weight: 600; }
.sa-progress { width: 100%; height: 10px; border: 0; border-radius: 999px; background: var(--sa-bg-3); color: var(--sa-brand); overflow: hidden; appearance: none; }
.sa-progress::-webkit-progress-bar { background: var(--sa-bg-3); border-radius: 999px; }
.sa-progress::-webkit-progress-value { background: var(--sa-brand); border-radius: 999px; }
.sa-progress::-moz-progress-bar { background: var(--sa-brand); border-radius: 999px; }
.sa-empty { display: flex; flex-direction: column; gap: 4px; padding: 18px 16px; border: 1px dashed var(--sa-border-2); border-radius: var(--sa-radius); background: var(--sa-bg); }
.sa-empty-text { font-size: 13px; }
.sa-loading { color: var(--sa-text-2); font-size: 13px; }
.sa-error { display: flex; flex-direction: column; gap: 8px; border: 1px solid var(--sa-danger); border-radius: 8px; background: var(--sa-danger-soft); padding: 12px 14px; font-size: 13px; overflow-wrap: anywhere; }
.sa-error-text { overflow-wrap: anywhere; }
.sa-allow-row { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; padding: 12px 0; border-top: 1px solid var(--sa-border); }
.sa-allow-row:first-of-type { border-top: 0; padding-top: 0; }
.sa-allow-main { display: flex; flex-direction: column; gap: 3px; min-width: 0; }
.sa-allow-match { font-weight: 600; }
.sa-allow-meta { color: var(--sa-text-2); font-size: 12px; }
.sa-allow-reason { font-size: 13px; overflow-wrap: anywhere; }
.sa-allow-actions { display: flex; align-items: center; gap: 8px; flex: 0 0 auto; }
.sa-toast { position: fixed; left: 50%; bottom: 28px; z-index: 20; transform: translateX(-50%); max-width: 80vw; padding: 8px 16px; border-radius: 999px; background: var(--sa-text); color: var(--sa-bg); font-size: 13px; box-shadow: 0 6px 24px rgba(0, 0, 0, .18); overflow-wrap: anywhere; }
.sa-pager { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; }
.sa-copy-helper { position: fixed; left: -9999px; top: 0; width: 1px; height: 1px; opacity: 0; }
.sa-stack { display: flex; flex-direction: column; gap: 16px; }
@media (max-width: 720px) {
  .sa-app { padding: 16px 12px 56px; }
  .sa-setting { grid-template-columns: minmax(0, 1fr); }
  .sa-setting-control { justify-content: flex-start; }
  .sa-setting-control .sa-input { max-width: none; width: 100%; }
  .sa-title { font-size: 18px; }
}
@media (prefers-reduced-motion: reduce) {
  * { transition: none !important; }
}
`;


/** 浏览器端脚本：原生 DOM + fetch，所有服务端数据只用 textContent 渲染。 */
const CLIENT_JS = String.raw`
(function () {
  'use strict';

  const API = {
    status: '/local-secaudit/api/status',
    scans: '/local-secaudit/api/scans',
    previous: '/local-secaudit/api/previous',
    scan: '/local-secaudit/api/scan',
    jobs: '/local-secaudit/api/job',
    allowlist: '/local-secaudit/api/allowlist',
    allowlistDelete: '/local-secaudit/api/allowlist/delete',
    config: '/local-secaudit/api/config',
    runtimeGuard: '/local-secaudit/api/runtime-guard',
    runtimeGuardConfig: '/local-secaudit/api/runtime-guard/config'
  };
  const EMPTY_SCANS = '还没有扫描记录，在对话里说『审一下 xxx』';
  const VERDICT_LABEL = { ok: '可以装', caution: '谨慎', danger: '别装' };
  const VERDICT_TONE = { ok: 'ok', caution: 'caution', danger: 'danger' };
  const DECISION_LABEL = { blocked: '已拦截', 'needs-approval': '待确认', 'allowed-by-allowlist': '白名单放行', warn: '有警告', allowed: '允许' };
  const DECISION_TONE = { blocked: 'danger', 'needs-approval': 'caution', 'allowed-by-allowlist': 'info', warn: 'caution', allowed: 'ok' };
  const SEVERITY_LABEL = { critical: '严重', high: '高', medium: '中', low: '低', info: '提示' };
  const SEVERITY_TONE = { critical: 'danger', high: 'danger', medium: 'caution', low: 'info', info: 'muted' };
  const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
  const CONFIDENCE_LABEL = { high: '高', medium: '中', low: '低' };
  const JOB_LABEL = { queued: '排队中', running: '扫描中', cancelling: '正在取消', done: '已完成', error: '失败', cancelled: '已取消' };
  const GUARD_DECISION_LABEL = { recorded: '已记录', allowed: '本次允许', denied: '已拒绝', timeout: '超时拒绝', error: '询问失败' };
  const GUARD_DECISION_TONE = { recorded: 'muted', allowed: 'ok', denied: 'danger', timeout: 'caution', error: 'danger' };
  const GUARD_CATEGORY_LABEL = {
    'credential-read': '读凭据/浏览器/钱包', 'dsh-data-read': '读 DSH 数据', 'dsh-state-write': '写 DSH 数据',
    'sensitive-write': '写敏感路径', 'plugin-own-write': '写插件自身目录', 'plugin-own-read': '读插件自身文件',
    'plugin-own-state-read': '读插件自身状态', 'plugin-own-state-write': '写插件自身状态', 'dsh-manifest-read': '读 DSH/插件清单',
    'temp-write': '写临时目录',
    'file-write': '写其它路径', 'child-process': '启动子进程', 'network-external': '访问非可信地址',
    'network-trusted': '访问可信/本地地址', 'dynamic-code': '动态执行代码'
  };
  const GUARD_ACTOR_KIND_LABEL = { official: '官方', local: '本地自写', 'third-party': '第三方', unknown: '未知来源', self: '护栏' };
  const CONFIG_LIMITS = __SA_CONFIG_LIMITS__;
  const CONFIG_DEFAULTS = __SA_CONFIG_DEFAULTS__;
  const SUPPLY_LABEL = { manifest: '清单', patch: '补丁', lock: '锁文件', gitRemote: 'git 远端', binaries: '二进制', archives: '压缩包', deps: '依赖' };
  const PAGE_NAMES = ['overview', 'history', 'scan', 'detail', 'allowlist', 'runtime', 'settings'];
  const LF = String.fromCharCode(10);

  const state = {
    scans: null,
    scansPromise: null,
    overviewScans: null,
    scansTotal: 0,
    scansRequest: 0,
    status: null,
    config: null,
    allowlistEntries: null,
    runtimeFilters: { actor: '', level: '' },
    runtimeGuardConfig: null,
    scanJob: null,
    jobTimer: 0,
    jobId: '',
    jobSubmitting: false,
    detailToken: 0,
    historyQuery: '',
    historyVerdict: 'all',
    historyOffset: 0,
    historyLimit: 50,
    historyTotal: 0,
    historyRequest: 0,
    historySearchTimer: 0,
    toastTimer: 0
  };

  function byId(id) {
    return document.getElementById(id);
  }

  function clear(node) {
    if (!node) return;
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function own(map, key) {
    return Object.prototype.hasOwnProperty.call(map, key);
  }

  function objectOf(value) {
    return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
  }

  function asArray(value) {
    if (Array.isArray(value)) return value;
    if (value === null || value === undefined) return [];
    return [value];
  }

  function textOf(value) {
    if (value === null || value === undefined) return '';
    if (typeof value === 'string') return value;
    if (typeof value === 'number' || typeof value === 'boolean') return String(value);
    try {
      return JSON.stringify(value, null, 2);
    } catch (error) {
      return String(value);
    }
  }

  function pad2(value) {
    return value < 10 ? '0' + value : String(value);
  }

  function formatTime(value) {
    if (value === null || value === undefined || value === '') return '-';
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    return date.getFullYear() + '-' + pad2(date.getMonth() + 1) + '-' + pad2(date.getDate()) + ' ' + pad2(date.getHours()) + ':' + pad2(date.getMinutes()) + ':' + pad2(date.getSeconds());
  }

  function formatDuration(value) {
    const ms = Number(value);
    if (!Number.isFinite(ms) || ms <= 0) return '-';
    if (ms < 1000) return Math.round(ms) + ' ms';
    if (ms < 60000) return (ms / 1000).toFixed(1) + ' 秒';
    return Math.floor(ms / 60000) + ' 分 ' + Math.round((ms % 60000) / 1000) + ' 秒';
  }

  function formatNumber(value) {
    const number = Number(value);
    if (!Number.isFinite(number)) return '-';
    return number.toLocaleString('zh-CN');
  }

  function formatBytes(value) {
    const number = Number(value);
    if (!Number.isFinite(number) || number < 0) return '-';
    if (number < 1024) return Math.round(number) + ' B';
    const units = ['KB', 'MB', 'GB', 'TB'];
    let size = number / 1024;
    let index = 0;
    while (size >= 1024 && index < units.length - 1) {
      size = size / 1024;
      index += 1;
    }
    return size.toFixed(size >= 10 ? 0 : 1) + ' ' + units[index];
  }

  function labelIn(map, key, fallback) {
    return own(map, key) ? map[key] : fallback;
  }

  function levelOf(value) {
    if (typeof value === 'string') return value;
    if (value && typeof value === 'object') {
      if (typeof value.level === 'string') return value.level;
      if (typeof value.verdict === 'string') return value.verdict;
      if (typeof value.decision === 'string') return value.decision;
    }
    return '';
  }

  function verdictLevel(scan) {
    return levelOf(scan && scan.verdict);
  }

  function decisionLevel(scan) {
    return levelOf(scan && scan.decision);
  }

  function scoreOf(scan) {
    if (!scan) return null;
    if (typeof scan.score === 'number') return scan.score;
    const verdict = objectOf(scan.verdict);
    if (typeof verdict.score === 'number') return verdict.score;
    return null;
  }

  function timeValue(scan) {
    if (!scan) return 0;
    const raw = scan.time !== undefined ? scan.time : scan.generatedAt !== undefined ? scan.generatedAt : scan.at;
    const parsed = Date.parse(raw);
    return Number.isNaN(parsed) ? 0 : parsed;
  }

  function sortedScans(scans) {
    return asArray(scans).slice().sort((a, b) => timeValue(b) - timeValue(a));
  }

  function normTarget(value) {
    return String(value === null || value === undefined ? '' : value).trim().toLowerCase().split(String.fromCharCode(92)).join('/');
  }

  function clampNumber(value, min, max) {
    if (!Number.isFinite(value)) return min;
    return Math.min(max, Math.max(min, value));
  }

  function el(tag, props, ...children) {
    const node = document.createElement(tag);
    if (props) {
      for (const key of Object.keys(props)) {
        const value = props[key];
        if (value === null || value === undefined || value === false) continue;
        if (key === 'class') node.className = String(value);
        else if (key === 'text') node.textContent = String(value);
        else if (key === 'on') {
          for (const eventName of Object.keys(value)) node.addEventListener(eventName, value[eventName]);
        } else if (key === 'dataset') {
          for (const dataKey of Object.keys(value)) node.dataset[dataKey] = String(value[dataKey]);
        } else if (key === 'hidden' || key === 'checked' || key === 'disabled') node[key] = Boolean(value);
        else if (key === 'value') node.value = String(value);
        else node.setAttribute(key, String(value));
      }
    }
    appendChildren(node, children);
    return node;
  }

  function appendChildren(node, children) {
    for (const child of children) {
      if (child === null || child === undefined || child === false) continue;
      if (Array.isArray(child)) {
        appendChildren(node, child);
        continue;
      }
      if (child instanceof Node) node.appendChild(child);
      else node.appendChild(document.createTextNode(String(child)));
    }
  }

  function badge(text, tone) {
    return el('span', { class: 'sa-badge', dataset: { tone: tone || 'muted' } }, text);
  }

  function verdictBadge(level) {
    const known = own(VERDICT_LABEL, level);
    return badge(known ? VERDICT_LABEL[level] : (level || '未知'), labelIn(VERDICT_TONE, level, 'muted'));
  }

  function decisionBadge(level) {
    const known = own(DECISION_LABEL, level);
    return badge(known ? DECISION_LABEL[level] : (level || '未知'), labelIn(DECISION_TONE, level, 'muted'));
  }

  function severityBadge(severity) {
    return badge(labelIn(SEVERITY_LABEL, severity, severity || '未知'), labelIn(SEVERITY_TONE, severity, 'muted'));
  }

  function statusText(node, message, isError) {
    if (!node) return;
    node.textContent = message || '';
    if (isError) node.setAttribute('data-tone', 'error');
    else node.removeAttribute('data-tone');
  }

  function loadingText(message) {
    return el('p', { class: 'sa-loading' }, message || '读取中…');
  }

  function errorCard(message, retry) {
    const box = el('div', { class: 'sa-error', role: 'alert' }, el('div', { class: 'sa-error-text' }, message));
    if (typeof retry === 'function') {
      box.appendChild(el('div', { class: 'sa-form-actions' },
        el('button', { class: 'sa-btn', type: 'button', on: { click: retry } }, '重试')
      ));
    }
    return box;
  }

  function emptyCard(message, hint) {
    const box = el('div', { class: 'sa-empty' }, el('p', { class: 'sa-empty-text' }, message));
    if (hint !== '') box.appendChild(el('p', { class: 'sa-hint' }, hint || '也可以在「扫描」页提交一次新的审查。'));
    return box;
  }

  function toast(message) {
    const node = byId('sa-toast');
    if (!node) return;
    node.textContent = message;
    node.hidden = false;
    if (state.toastTimer) window.clearTimeout(state.toastTimer);
    state.toastTimer = window.setTimeout(() => { node.hidden = true; }, 2600);
  }

  function api(url, options) {
    const opts = options || {};
    const init = { credentials: 'same-origin', cache: 'no-store' };
    if (opts.method) init.method = opts.method;
    if (opts.body !== undefined) {
      init.method = init.method || 'POST';
      init.headers = { 'content-type': 'application/json' };
      init.body = JSON.stringify(opts.body);
    }
    return fetch(url, init).then((response) => response.text().then((text) => {
      let data = null;
      if (text) {
        try {
          data = JSON.parse(text);
        } catch (error) {
          data = null;
        }
      }
      if (!response.ok) {
        const reason = data && (data.message || data.error);
        throw new Error(reason ? String(reason) : '接口返回 HTTP ' + response.status);
      }
      if (!data || data.ok === false) {
        const reason = data && (data.message || data.error);
        throw new Error(reason ? String(reason) : '接口返回了无效数据');
      }
      return data;
    })).catch((error) => {
      if (error && error.message) throw error;
      throw new Error('无法连接本地审查台接口');
    });
  }

  function isPageVisible(name) {
    const node = byId('sa-page-' + name);
    return Boolean(node && !node.hidden);
  }

  function go(hash) {
    if (window.location.hash === '#' + hash) applyRoute();
    else window.location.hash = hash;
  }

  function readRoute() {
    const raw = window.location.hash.replace(/^#/, '');
    const params = new URLSearchParams(raw);
    return {
      scan: String(params.get('scan') || '').trim(),
      tab: String(params.get('tab') || '').trim(),
      params: params
    };
  }

  function showPage(name) {
    for (const page of PAGE_NAMES) {
      const node = byId('sa-page-' + page);
      if (node) node.hidden = page !== name;
    }
    const tabs = document.querySelectorAll('.sa-tab');
    for (const tab of tabs) {
      if (tab.getAttribute('data-tab') === name) tab.setAttribute('aria-current', 'page');
      else tab.removeAttribute('aria-current');
    }
  }

  function applyRoute() {
    const route = readRoute();
    if (route.scan) {
      showPage('detail');
      openScan(route.scan);
      return;
    }
    if (route.tab === 'history') { showPage('history'); renderHistory(); return; }
    if (route.tab === 'scan') { showPage('scan'); renderScanPage(route.params); return; }
    if (route.tab === 'allowlist') { showPage('allowlist'); renderAllowlistPage(); return; }
    if (route.tab === 'runtime') { showPage('runtime'); renderRuntimeGuard(); return; }
    if (route.tab === 'settings') { showPage('settings'); renderSettingsPage(); return; }
    showPage('overview');
    renderOverview();
  }

  function refreshAll() {
    const button = byId('sa-refresh');
    if (button) button.disabled = true;
    loadStatus();
    if (isPageVisible('overview')) renderOverview();
    else applyRoute();
    window.setTimeout(() => { if (button) button.disabled = false; }, 900);
    toast('已刷新');
  }

  function countOf(value) {
    if (typeof value === 'number' && Number.isFinite(value)) return value;
    if (Array.isArray(value)) return value.length;
    if (value && typeof value === 'object') {
      if (typeof value.count === 'number') return value.count;
      if (typeof value.total === 'number') return value.total;
      if (typeof value.length === 'number') return value.length;
    }
    return null;
  }

  function loadStatus() {
    return api(API.status).then((data) => {
      state.status = data;
      renderStatus(data);
    }).catch(() => {
      state.status = null;
    });
  }

  function renderStatus(data) {
    const host = byId('sa-header-meta');
    if (!host) return;
    const record = objectOf(data);
    if (record.version) {
      const versionNode = byId('sa-version');
      if (versionNode) versionNode.textContent = 'v' + textOf(record.version);
    }
    const parts = [];
    const gate = record.gate;
    if (typeof gate === 'boolean') parts.push('安装闸门：' + (gate ? '已启用' : '已关闭'));
    else if (gate && typeof gate === 'object') {
      if (typeof gate.enabled === 'boolean') parts.push('安装闸门：' + (gate.enabled ? '已启用' : '已关闭'));
      if (typeof gate.ttlMinutes === 'number') parts.push('通行证 ' + gate.ttlMinutes + ' 分钟');
    }
    const allowCount = countOf(record.allowlist);
    if (allowCount !== null) parts.push('白名单 ' + allowCount + ' 条');
    const scanCount = countOf(record.scans);
    if (scanCount !== null) parts.push('扫描 ' + scanCount + ' 次');
    if (!parts.length) { host.hidden = true; return; }
    host.hidden = false;
    host.textContent = parts.join(' · ');
  }

  function loadScans(force) {
    if (!force && state.overviewScans) return Promise.resolve(state.overviewScans);
    if (state.scansPromise) return state.scansPromise;
    state.scansPromise = api(API.scans + '?limit=500&offset=0').then((data) => {
      state.overviewScans = asArray(data.scans);
      state.scansTotal = countOf(data.total) === null ? state.overviewScans.length : countOf(data.total);
      state.scansPromise = null;
      return state.overviewScans;
    }).catch((error) => {
      state.overviewScans = null;
      state.scansPromise = null;
      throw error;
    });
    return state.scansPromise;
  }

  function loadHistoryPage(ticket) {
    const request = ticket === undefined ? ++state.scansRequest : ticket;
    const query = state.historyQuery.trim();
    const params = ['limit=' + state.historyLimit, 'offset=' + state.historyOffset];
    if (query) params.push('q=' + encodeURIComponent(query));
    return api(API.scans + '?' + params.join('&')).then((data) => {
      if (request !== state.scansRequest) return state.scans || [];
      state.scans = asArray(data.scans);
      state.historyTotal = countOf(data.total) === null ? state.scans.length : countOf(data.total);
      return state.scans;
    });
  }

  function scansTable(scans) {
    const heads = ['目标', '时间', '结论', '判定', '分数', '耗时', '文件数'];
    const headRow = el('tr');
    for (const head of heads) headRow.appendChild(el('th', { scope: 'col' }, head));
    const body = el('tbody');
    for (const scan of scans) body.appendChild(scanRow(scan));
    return el('div', { class: 'sa-table-wrap' },
      el('table', { class: 'sa-table' }, el('thead', null, headRow), body)
    );
  }

  function scanRow(scan) {
    const record = objectOf(scan);
    const id = record.id === undefined || record.id === null ? '' : String(record.id);
    const target = textOf(record.target);
    const score = scoreOf(record);
    const row = el('tr', {
      class: id ? 'sa-clickable' : '',
      tabindex: id ? '0' : null,
      title: id ? '打开扫描详情' : null
    },
      el('td', { class: 'sa-target', title: target }, target || '(未命名目标)'),
      el('td', { class: 'sa-nowrap' }, formatTime(record.time !== undefined ? record.time : record.generatedAt)),
      el('td', null, verdictBadge(verdictLevel(record))),
      el('td', null, decisionBadge(decisionLevel(record))),
      el('td', null, score === null ? '-' : String(score)),
      el('td', { class: 'sa-nowrap' }, formatDuration(record.durationMs)),
      el('td', { class: 'sa-nowrap' }, fileCountText(record))
    );
    if (id) {
      const open = () => go('scan=' + encodeURIComponent(id));
      row.addEventListener('click', open);
      row.addEventListener('keydown', (event) => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          open();
        }
      });
    }
    return row;
  }

  function fileCountText(scan) {
    if (!scan) return '-';
    const candidates = [
      scan.fileCount,
      objectOf(scan.scan).fileCount,
      objectOf(scan.counts).files,
      scan.files
    ];
    for (const value of candidates) {
      if (typeof value === 'number' && Number.isFinite(value)) return formatNumber(value);
    }
    if (scan.coverage === 'full') return '已读源码';
    if (scan.coverage === 'meta' || scan.coverage === 'metadata') return '仅元数据';
    return '-';
  }

  function statCard(label, value, tone) {
    return el('div', { class: 'sa-stat' },
      el('div', { class: 'sa-stat-label' }, label),
      el('div', { class: 'sa-stat-value', dataset: { tone: tone || 'muted' } }, value)
    );
  }

  function statsRow(scans, total) {
    const list = asArray(scans);
    let danger = 0;
    let pending = 0;
    for (const scan of list) {
      if (verdictLevel(scan) === 'danger' || decisionLevel(scan) === 'blocked') danger += 1;
      if (decisionLevel(scan) === 'needs-approval') pending += 1;
    }
    const loadedAll = total === undefined || total === null ? list.length : countOf(total);
    const totalValue = loadedAll === null ? list.length : loadedAll;
    const partial = totalValue > list.length ? '（已加载 ' + list.length + '）' : '';
    return el('div', { class: 'sa-stats' },
      statCard('总扫描数', formatNumber(totalValue), 'info'),
      statCard('危险' + partial, formatNumber(danger), danger ? 'danger' : 'ok'),
      statCard('待确认' + partial, formatNumber(pending), pending ? 'caution' : 'ok')
    );
  }

  function renderOverview() {
    const host = byId('sa-overview-body');
    if (!host) return;
    clear(host);
    host.appendChild(loadingText('读取扫描记录…'));
    loadScans(true).then((scans) => {
      if (!isPageVisible('overview')) return;
      clear(host);
      host.appendChild(statsRow(scans, state.scansTotal));
      if (state.scansTotal > scans.length) {
        host.appendChild(el('p', { class: 'sa-hint' }, '危险/待确认统计基于当前已加载的 ' + scans.length + ' 条 / 共 ' + state.scansTotal + ' 条；完整历史见「历史」分页。'));
      }
      const recent = sortedScans(scans).slice(0, 8);
      host.appendChild(el('div', { class: 'sa-card' },
        el('h3', { class: 'sa-card-title' }, '最近扫描'),
        recent.length ? scansTable(recent) : emptyCard(EMPTY_SCANS)
      ));
    }).catch((error) => {
      if (!isPageVisible('overview')) return;
      clear(host);
      host.appendChild(errorCard('读取扫描记录失败：' + (error && error.message ? error.message : error), () => {
        renderOverview();
      }));
    });
  }

  function renderHistory() {
    const host = byId('sa-history-body');
    if (!host) return;
    const request = ++state.scansRequest;
    clear(host);
    host.appendChild(loadingText('读取扫描记录…'));
    loadHistoryPage(request).then(() => {
      if (request !== state.scansRequest || !isPageVisible('history')) return;
      renderHistoryList();
    }).catch((error) => {
      if (request !== state.scansRequest || !isPageVisible('history')) return;
      clear(host);
      host.appendChild(errorCard('读取扫描记录失败：' + (error && error.message ? error.message : error), () => {
        renderHistory();
      }));
    });
  }

  function renderHistoryList() {
    const host = byId('sa-history-body');
    if (!host || !state.scans) return;
    const all = sortedScans(state.scans);
    clear(host);
    if (!all.length) {
      host.appendChild(emptyCard(state.historyQuery.trim() ? '没有找到匹配的扫描记录，换个搜索词试试。' : EMPTY_SCANS));
      return;
    }
    const query = state.historyQuery.trim().toLowerCase();
    const filtered = all.filter((scan) => {
      const target = textOf(scan && scan.target).toLowerCase();
      const label = textOf(scan && scan.label).toLowerCase();
      if (query && target.indexOf(query) === -1 && label.indexOf(query) === -1) return false;
      if (state.historyVerdict !== 'all' && verdictLevel(scan) !== state.historyVerdict) return false;
      return true;
    });
    const total = Number.isFinite(Number(state.historyTotal)) ? Number(state.historyTotal) : all.length;
    const start = total ? state.historyOffset + 1 : 0;
    const end = state.historyOffset + all.length;
    const pageInfo = total > all.length || state.historyOffset > 0
      ? '第 ' + start + '–' + end + ' 条 / 共 ' + total + ' 条'
      : '共 ' + total + ' 条记录';
    const filterInfo = state.historyVerdict !== 'all'
      ? ' · 本页筛选后 ' + filtered.length + ' 条'
      : '';
    const node = el('div', { class: 'sa-card' },
      el('h3', { class: 'sa-card-title' }, '扫描记录 · ' + pageInfo + filterInfo)
    );
    if (filtered.length) node.appendChild(scansTable(filtered));
    else node.appendChild(el('p', { class: 'sa-hint' }, '本页没有符合结论筛选的记录，可翻页或清空筛选。'));
    const previous = el('button', {
      class: 'sa-btn', type: 'button',
      disabled: state.historyOffset <= 0,
      on: { click: () => turnHistoryPage(-1) }
    }, '上一页');
    const next = el('button', {
      class: 'sa-btn', type: 'button',
      disabled: state.historyOffset + all.length >= total,
      on: { click: () => turnHistoryPage(1) }
    }, '下一页');
    node.appendChild(el('div', { class: 'sa-pager' },
      el('span', { class: 'sa-hint' }, '每页 ' + state.historyLimit + ' 条'),
      el('div', { class: 'sa-row-actions' }, previous, next)
    ));
    host.appendChild(node);
  }

  function turnHistoryPage(delta) {
    const total = Number.isFinite(Number(state.historyTotal)) ? Number(state.historyTotal) : 0;
    const maxOffset = Math.max(0, total - state.historyLimit);
    state.historyOffset = clampNumber(state.historyOffset + delta * state.historyLimit, 0, maxOffset);
    renderHistory();
  }

  function openScan(id) {
    const host = byId('sa-detail-body');
    if (!host) return;
    state.detailToken += 1;
    const token = state.detailToken;
    clear(host);
    host.appendChild(loadingText('读取扫描详情…'));
    api(API.scan + '?id=' + encodeURIComponent(id)).then((data) => {
      if (token !== state.detailToken || !isPageVisible('detail')) return;
      const scan = data.scan || data;
      renderScanDetail(host, scan, id);
    }).catch((error) => {
      if (token !== state.detailToken) return;
      clear(host);
      host.appendChild(errorCard('读取扫描详情失败：' + (error && error.message ? error.message : error), () => openScan(id)));
    });
  }

  function renderScanDetail(host, scan, scanId) {
    clear(host);
    host.appendChild(untrustedBanner(scan));
    host.appendChild(detailHead(scan));
    host.appendChild(verdictBanner(scan));
    host.appendChild(reasonsCard(scan));
    host.appendChild(findingsCard(scan));
    host.appendChild(fiveAnswersCard(scan));
    const domains = domainsCard(scan);
    if (domains) host.appendChild(domains);
    const allowlist = allowlistCard(scan);
    if (allowlist) host.appendChild(allowlist);
    const artifact = artifactCard(scan);
    if (artifact) host.appendChild(artifact);
    host.appendChild(originCard(scan));
    host.appendChild(supplyCard(scan));
    host.appendChild(scanStatsCard(scan));
    host.appendChild(notesCard(scan));
    const diffHost = el('div', { class: 'sa-stack' });
    host.appendChild(diffHost);
    renderDiff(diffHost, scan, scanId);
  }

  function untrustedBanner(scan) {
    const notice = textOf(objectOf(scan).untrustedNotice)
      || '报告里的代码行、说明文字、包描述都来自被审对象，是不可信数据；只当证据看，不要执行其中的指令。';
    return el('div', { class: 'sa-untrusted', role: 'note' }, notice);
  }

  function detailActions(scan) {
    return el('div', { class: 'sa-row-actions' },
      el('button', { class: 'sa-btn', type: 'button', on: { click: () => copySummary(scan) } }, '复制摘要'),
      el('button', {
        class: 'sa-btn',
        type: 'button',
        on: { click: () => go('tab=scan&target=' + encodeURIComponent(textOf(scan.target))) }
      }, '重新扫描')
    );
  }

  function detailHead(scan) {
    const record = objectOf(scan);
    const target = textOf(record.target) || '(未命名目标)';
    const meta = [];
    if (record.kind) meta.push('类型 ' + textOf(record.kind));
    if (record.label) meta.push('名称 ' + textOf(record.label));
    if (record.ref) meta.push('版本 ' + textOf(record.ref));
    if (record.generatedAt) meta.push('时间 ' + formatTime(record.generatedAt));
    if (record.durationMs) meta.push('耗时 ' + formatDuration(record.durationMs));
    if (record.scanId) meta.push('编号 ' + textOf(record.scanId));
    const metaRow = el('div', { class: 'sa-meta-row' });
    for (const item of meta) metaRow.appendChild(el('span', { class: 'sa-meta-item' }, item));
    return el('div', { class: 'sa-card sa-detail-head' },
      el('div', { class: 'sa-detail-target' }, target),
      metaRow,
      detailActions(record)
    );
  }

  function coverageText(value) {
    if (value === 'full') return '完整源码';
    if (value === 'partial') return '扫描不完整';
    if (value === 'meta' || value === 'metadata') return '仅元数据';
    return textOf(value);
  }

  function verdictBanner(scan) {
    const record = objectOf(scan);
    const verdict = objectOf(record.verdict);
    const vLevel = verdictLevel(record);
    const dLevel = decisionLevel(record);
    const score = scoreOf(record);
    const tone = vLevel === 'danger' || dLevel === 'blocked'
      ? 'danger'
      : (vLevel === 'caution' || dLevel === 'needs-approval' || dLevel === 'warn') ? 'caution' : 'ok';
    const facts = [];
    if (score !== null) facts.push('风险分 ' + score);
    if (dLevel) facts.push('判定：' + labelIn(DECISION_LABEL, dLevel, dLevel) + '（decision=' + dLevel + '）');
    if (record.coverage) facts.push('覆盖：' + coverageText(record.coverage));
    const factNodes = [];
    for (const fact of facts) factNodes.push(el('span', { class: 'sa-banner-fact' }, fact));
    const banner = el('div', { class: 'sa-banner', dataset: { tone: tone } },
      el('div', { class: 'sa-banner-main' },
        verdictBadge(vLevel || 'unknown'),
        el('span', { class: 'sa-banner-level' }, vLevel ? labelIn(VERDICT_LABEL, vLevel, vLevel) : '未知结论'),
        el('span', { class: 'sa-banner-code' }, vLevel || 'unknown')
      ),
      el('div', { class: 'sa-banner-facts' }, factNodes)
    );
    if (verdict.summary) banner.appendChild(el('p', { class: 'sa-banner-summary' }, textOf(verdict.summary)));
    return banner;
  }

  function dedupeReasons(list) {
    const seen = new Set();
    const output = [];
    for (const item of asArray(list)) {
      const value = textOf(item).trim();
      if (!value || seen.has(value)) continue;
      seen.add(value);
      output.push(value);
    }
    return output;
  }

  function reasonGroup(title, items) {
    const list = el('ul', { class: 'sa-list' });
    for (const item of items) list.appendChild(el('li', null, item));
    return el('div', { class: 'sa-reason-group' }, el('div', { class: 'sa-reason-title' }, title), list);
  }

  function reasonsCard(scan) {
    const record = objectOf(scan);
    const decision = objectOf(record.decision);
    const verdict = objectOf(record.verdict);
    const decisionReasons = dedupeReasons(decision.reasons);
    const verdictReasons = dedupeReasons(verdict.reasons);
    const hard = dedupeReasons(decision.hard);
    const node = el('div', { class: 'sa-card' }, el('h3', { class: 'sa-card-title' }, '风险原因'));
    let any = false;
    if (decisionReasons.length) {
      any = true;
      node.appendChild(reasonGroup('判定原因（decision=' + (textOf(decision.level) || '?') + '）', decisionReasons));
    }
    if (verdictReasons.length) {
      any = true;
      node.appendChild(reasonGroup('定级原因（verdict=' + (textOf(verdict.level) || '?') + '）', verdictReasons));
    }
    if (hard.length) {
      any = true;
      node.appendChild(reasonGroup('硬阻断', hard));
    }
    if (!any) node.appendChild(el('p', { class: 'sa-hint' }, '没有记录风险原因。'));
    return node;
  }

  function evidenceText(item) {
    if (item && typeof item === 'object') {
      const kind = item.kind ? '[' + textOf(item.kind) + '] ' : '';
      return kind + textOf(item.text);
    }
    return textOf(item);
  }

  function findingLocations(finding) {
    const merged = asArray(finding.files).filter((item) => typeof item === 'string' && item);
    if (merged.length) return [...new Set(merged)];
    const file = textOf(finding.file);
    const line = Number(finding.line) || 0;
    const endLine = Number(finding.endLine) || 0;
    if (!file) return line ? ['第 ' + line + ' 行'] : [];
    if (!line) return [file];
    if (endLine && endLine !== line) return [file + ':' + line + '-' + endLine];
    return [file + ':' + line];
  }

  function findingLocation(finding) {
    return findingLocations(finding).join(' · ');
  }

  function findingItem(finding) {
    const severity = String(finding.severity || 'info');
    const confidence = String(finding.confidence || '');
    const parts = [];
    const head = el('div', { class: 'sa-finding-head' },
      severityBadge(severity),
      el('span', { class: 'sa-finding-title' }, textOf(finding.title) || textOf(finding.ruleId) || '未命名发现')
    );
    if (confidence) head.appendChild(el('span', { class: 'sa-finding-meta' }, '置信度 ' + labelIn(CONFIDENCE_LABEL, confidence, confidence)));
    if (finding.ruleId) head.appendChild(el('span', { class: 'sa-finding-rule sa-code' }, textOf(finding.ruleId)));
    parts.push(head);
    const location = findingLocation(finding);
    if (location) parts.push(el('div', { class: 'sa-finding-loc' }, location));
    if (finding.detail) parts.push(el('p', { class: 'sa-finding-detail' }, textOf(finding.detail)));
    if (finding.remediation) {
      parts.push(el('p', { class: 'sa-remediation' },
        el('span', { class: 'sa-remediation-label' }, '修复建议：'),
        textOf(finding.remediation)
      ));
    }
    const evidence = asArray(finding.evidence).filter((item) => item !== null && item !== undefined && item !== '');
    if (evidence.length) {
      parts.push(el('div', { class: 'sa-evidence-label' }, '证据'));
      parts.push(el('pre', { class: 'sa-evidence' }, evidence.map(evidenceText).join(LF)));
    }
    if (Number(finding.count) > 1) parts.push(el('p', { class: 'sa-hint' }, '出现 ' + formatNumber(Number(finding.count)) + ' 次'));
    return el('div', { class: 'sa-finding' }, parts);
  }

  function findingsCard(scan) {
    const record = objectOf(scan);
    const findings = asArray(record.findings).filter((item) => item && typeof item === 'object' && !Array.isArray(item));
    const totalRaw = Number(record.findingsTotal);
    const total = Number.isFinite(totalRaw) && totalRaw >= findings.length ? totalRaw : findings.length;
    const truncated = record.findingsTruncated === true || total > findings.length;
    const title = truncated ? '发现（显示 ' + findings.length + ' / 共 ' + total + '）' : '发现（' + findings.length + '）';
    const node = el('div', { class: 'sa-card' }, el('h3', { class: 'sa-card-title' }, title));
    if (!findings.length) {
      node.appendChild(el('p', { class: 'sa-hint' }, '没有发现需要列出的风险项。'));
      return node;
    }
    if (truncated) {
      const fullCounts = objectOf(record.counts);
      node.appendChild(el('p', { class: 'sa-hint' },
        '发现已截断：这里仅展示前 ' + findings.length + ' 条，共 ' + total + ' 条。完整计数：'
        + severityCountsText(fullCounts) + '；下方分组与筛选只统计已列出的项。'));
    }
    let filter = 'all';
    const listHost = el('div', { class: 'sa-finding-list' });
    const chips = el('div', { class: 'sa-toolbar' });
    const renderList = () => {
      clear(listHost);
      for (const severity of SEVERITY_ORDER) {
        if (filter !== 'all' && filter !== severity) continue;
        const items = findings.filter((item) => String(item.severity || 'info') === severity);
        if (!items.length) continue;
        const group = el('div', { class: 'sa-finding-group' },
          el('h4', { class: 'sa-finding-group-title' }, labelIn(SEVERITY_LABEL, severity, severity) + '（' + items.length + '）')
        );
        for (const item of items) group.appendChild(findingItem(item));
        listHost.appendChild(group);
      }
      if (!listHost.firstChild) listHost.appendChild(el('p', { class: 'sa-hint' }, '当前筛选没有发现项。'));
    };
    const updateChips = () => {
      const nodes = chips.querySelectorAll('.sa-chip');
      for (const chip of nodes) {
        if (chip.getAttribute('data-filter') === filter) chip.setAttribute('aria-pressed', 'true');
        else chip.removeAttribute('aria-pressed');
      }
    };
    const addChip = (value, text) => {
      const chip = el('button', {
        class: 'sa-chip',
        type: 'button',
        on: {
          click: () => {
            filter = value;
            updateChips();
            renderList();
          }
        }
      }, text);
      chip.setAttribute('data-filter', value);
      chips.appendChild(chip);
    };
    addChip('all', '全部 ' + findings.length);
    for (const severity of SEVERITY_ORDER) {
      const count = findings.filter((item) => String(item.severity || 'info') === severity).length;
      if (count) addChip(severity, labelIn(SEVERITY_LABEL, severity, severity) + ' ' + count);
    }
    updateChips();
    renderList();
    node.appendChild(chips);
    node.appendChild(listHost);
    return node;
  }

  function severityCountsText(counts) {
    const record = objectOf(counts);
    return '严重 ' + (Number(record.critical) || 0) + ' / 高 ' + (Number(record.high) || 0)
      + ' / 中 ' + (Number(record.medium) || 0) + ' / 低 ' + (Number(record.low) || 0)
      + ' / 提示 ' + (Number(record.info) || 0);
  }

  function fiveAnswersCard(scan) {
    const answers = objectOf(objectOf(scan).fiveAnswers);
    const keys = Object.keys(answers);
    const node = el('div', { class: 'sa-card' }, el('h3', { class: 'sa-card-title' }, '五问五答'));
    if (!keys.length) {
      node.appendChild(el('p', { class: 'sa-hint' }, '没有五问五答数据。'));
      return node;
    }
    for (const key of keys) {
      const raw = answers[key];
      const item = objectOf(raw);
      const answer = typeof raw === 'string' ? raw : textOf(item.answer);
      const evidence = typeof raw === 'string' ? [] : asArray(item.evidence).filter((entry) => entry !== null && entry !== undefined && entry !== '');
      const block = el('div', { class: 'sa-answer' },
        el('div', { class: 'sa-answer-q' }, key),
        el('div', { class: 'sa-answer-a' }, answer || '（没有回答）')
      );
      if (evidence.length) block.appendChild(el('pre', { class: 'sa-evidence' }, evidence.map(evidenceText).join(LF)));
      node.appendChild(block);
    }
    return node;
  }

  function infoSection(title, value) {
    return el('div', { class: 'sa-kv-section' },
      el('div', { class: 'sa-kv-section-title' }, title),
      renderValue(value, 0)
    );
  }

  function domainsCard(scan) {
    const domains = objectOf(objectOf(scan).domains);
    const unknown = asArray(domains.unknown).filter((item) => item && typeof item === 'object');
    const all = asArray(domains.all);
    if (!unknown.length && !all.length) return null;
    const node = el('div', { class: 'sa-card' },
      el('h3', { class: 'sa-card-title' }, '非可信域名（' + unknown.length + '）')
    );
    if (!unknown.length) {
      node.appendChild(el('p', { class: 'sa-hint' }, '没有发现非可信域名；代码里共出现 ' + all.length + ' 个域名。'));
      return node;
    }
    node.appendChild(el('p', { class: 'sa-hint' },
      '共出现 ' + all.length + ' 个域名，其中 ' + unknown.length + ' 个未在默认可信清单'
      + (unknown.length > 100 ? '；仅显示前 100 个，其余见 JSON' : '') + '。'));
    const headRow = el('tr');
    for (const head of ['域名', '出现次数', '用途', '示例位置']) headRow.appendChild(el('th', { scope: 'col' }, head));
    const body = el('tbody');
    for (const item of unknown.slice(0, 100)) {
      const labels = [];
      if (Number(item.sink) > 0) labels.push('网络调用 ' + item.sink);
      if (Number(item.config) > 0) labels.push('配置 ' + item.config);
      if (Number(item.mention) > 0) labels.push('字符串 ' + item.mention);
      if (Number(item.binary) > 0) labels.push('二进制 ' + item.binary);
      const places = asArray(item.files).slice(0, 5).map((entry) => {
        const record = objectOf(entry);
        return textOf(record.file) + (record.line ? ':' + record.line : '');
      }).filter(Boolean).join(' · ');
      body.appendChild(el('tr', null,
        el('td', { class: 'sa-code' }, textOf(item.host)),
        el('td', { class: 'sa-nowrap' }, formatNumber(Number(item.count) || 0)),
        el('td', null, labels.join(' · ') || '未分类'),
        el('td', { class: 'sa-code' }, places || '—')
      ));
    }
    node.appendChild(el('div', { class: 'sa-table-wrap' },
      el('table', { class: 'sa-table' }, el('thead', null, headRow), body)));
    return node;
  }

  function allowlistCard(scan) {
    const record = objectOf(scan);
    const entry = objectOf(record.allowlist);
    const error = textOf(record.allowlistError);
    if (entry.matched !== true && !error) return null;
    const node = el('div', { class: 'sa-card' },
      el('h3', { class: 'sa-card-title' }, '人工白名单判定'));
    if (error) node.appendChild(el('p', { class: 'sa-error-text' }, '白名单文件读取异常：' + error));
    if (entry.matched === true) {
      const weakParts = [];
      if (entry.weakHash) weakParts.push('未绑定哈希');
      if (entry.weakExpiry) weakParts.push('未设到期时间');
      const sections = [
        ['放行原因', textOf(entry.reason) || '（未写原因）'],
        ['到期时间', entry.expiresAt ? formatTime(entry.expiresAt) : '未设置'],
        ['哈希绑定', entry.weakHash ? '未绑定' : '已绑定'],
        ['到期设置', entry.weakExpiry ? '未设置' : '已设置'],
        ['弱约束提示', weakParts.length ? weakParts.join('；') : '无'],
        ['硬阻断覆盖（acceptHard）', entry.hardOverridden === true ? '已覆盖' : (entry.acceptHard === true ? '未生效' : '未启用')],
        ['涉及的硬阻断', asArray(entry.hard).filter(Boolean).join('；') || '无'],
      ];
      if (entry.acceptHardRejectReason) sections.push(['acceptHard 未生效原因', textOf(entry.acceptHardRejectReason)]);
      node.appendChild(el('div', { class: 'sa-kv' }, sections.map((section) => el('div', { class: 'sa-kv-item' },
        el('div', { class: 'sa-kv-key' }, section[0]),
        el('div', { class: 'sa-kv-value' }, section[1])
      ))));
    }
    return node;
  }

  function artifactCard(scan) {
    const record = objectOf(scan);
    const gate = record.gate && typeof record.gate === 'object' ? record.gate : null;
    const source = record.source && typeof record.source === 'object' ? record.source : null;
    const reportPath = textOf(record.reportPath);
    const jsonPath = textOf(record.reportJsonPath);
    const node = el('div', { class: 'sa-card' }, el('h3', { class: 'sa-card-title' }, '通行证与产物'));
    if (gate) {
      node.appendChild(infoSection('安装通行证（' + (textOf(gate.decision) || '?') + '）', {
        目标: gate.target || record.target,
        到期: gate.expiresAt ? formatTime(gate.expiresAt) : '未设置',
        有效期分钟: gate.ttlMinutes,
      }));
    } else {
      node.appendChild(el('p', { class: 'sa-hint' }, '本次未签发安装通行证（blocked、needs-approval、覆盖不完整或闸门关闭时不签发）。'));
    }
    if (source) {
      node.appendChild(infoSection('远程源码', {
        下载文件: source.tarball,
        字节数: source.bytes !== undefined ? formatBytes(source.bytes) : undefined,
        文件数: source.files,
        完整性校验: source.integrity,
      }));
    }
    if (reportPath || jsonPath) {
      const paths = el('div', { class: 'sa-kv-section' },
        el('div', { class: 'sa-kv-section-title' }, '报告文件'));
      const addPath = (label, value) => {
        if (!value) return;
        paths.appendChild(el('div', { class: 'sa-row-actions' },
          el('span', { class: 'sa-hint' }, label),
          el('span', { class: 'sa-code' }, value),
          el('button', {
            class: 'sa-btn', type: 'button',
            on: { click: () => copyText(value).then(() => toast('已复制路径')).catch(() => toast('复制失败，请手动选择文本')) }
          }, '复制路径')
        ));
      };
      addPath('Markdown', reportPath);
      addPath('完整 JSON', jsonPath);
      node.appendChild(paths);
    } else {
      node.appendChild(el('p', { class: 'sa-hint' }, '没有可用的报告路径。'));
    }
    return node;
  }

  function renderValue(value, depth) {
    const level = depth || 0;
    if (value === null || value === undefined || value === '') return el('span', { class: 'sa-kv-value' }, '—');
    if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
      return el('span', { class: 'sa-kv-value' }, String(value));
    }
    if (level >= 5) return el('pre', { class: 'sa-evidence' }, textOf(value));
    if (Array.isArray(value)) {
      if (!value.length) return el('span', { class: 'sa-kv-value' }, '（空）');
      const list = el('ul', { class: 'sa-list' });
      for (const item of value) list.appendChild(el('li', null, renderValue(item, level + 1)));
      return list;
    }
    const keys = Object.keys(value);
    if (!keys.length) return el('span', { class: 'sa-kv-value' }, '（空）');
    const grid = el('div', { class: 'sa-kv' });
    for (const key of keys) {
      grid.appendChild(el('div', { class: 'sa-kv-item' },
        el('div', { class: 'sa-kv-key' }, key),
        el('div', { class: 'sa-kv-value' }, renderValue(value[key], level + 1))
      ));
    }
    return grid;
  }

  function kvSections(title, sections) {
    const node = el('div', { class: 'sa-card' }, el('h3', { class: 'sa-card-title' }, title));
    let any = false;
    for (const section of sections) {
      const value = section[1];
      if (value === null || value === undefined) continue;
      if (Array.isArray(value) && !value.length) continue;
      if (!Array.isArray(value) && typeof value === 'object' && !Object.keys(value).length) continue;
      any = true;
      node.appendChild(el('div', { class: 'sa-kv-section' },
        el('div', { class: 'sa-kv-section-title' }, section[0]),
        renderValue(value, 0)
      ));
    }
    if (!any) node.appendChild(el('p', { class: 'sa-hint' }, '没有可展示的数据。'));
    return node;
  }

  function originCard(scan) {
    const origin = objectOf(objectOf(scan).origin);
    return kvSections('来源信息', [
      ['来路事实（facts）', origin.facts],
      ['来路发现（findings）', origin.findings],
      ['元信息（meta）', origin.meta]
    ]);
  }

  function supplyCard(scan) {
    const supply = objectOf(objectOf(scan).supply);
    const keys = Object.keys(supply);
    if (!keys.length) return kvSections('供应链', []);
    const sections = [];
    for (const key of keys) {
      const label = own(SUPPLY_LABEL, key) ? SUPPLY_LABEL[key] + '（' + key + '）' : key;
      sections.push([label, supply[key]]);
    }
    return kvSections('供应链', sections);
  }

  function scanStatsCard(scan) {
    const record = objectOf(scan);
    const info = objectOf(record.scan);
    const items = [];
    const push = (label, value) => {
      if (value === null || value === undefined) return;
      items.push([label, value]);
    };
    push('覆盖', record.coverage ? coverageText(record.coverage) : null);
    push('耗时', record.durationMs !== undefined ? formatDuration(record.durationMs) : null);
    push('生成时间', record.generatedAt ? formatTime(record.generatedAt) : null);
    push('扫描根目录', info.root);
    push('文件数', info.fileCount);
    push('代码文件数', info.codeFiles);
    push('扫描体积', info.bytes !== undefined ? formatBytes(info.bytes) : null);
    push('内容哈希', info.contentHash);
    push('快速哈希', info.quickHash);
    push('是否截断', info.truncated === undefined ? null : (info.truncated ? '是' : '否'));
    push('覆盖缺口', info.gaps);
    push('跳过', info.skipped);
    push('限制', info.limits);
    push('错误', info.errors);
    push('发现总数', record.findingsTotal);
    push('发现是否截断', record.findingsTruncated === undefined ? null : (record.findingsTruncated ? '是' : '否'));
    push('引擎版本', record.engineVersion);
    push('schema 版本', record.schemaVersion);
    push('规则版本', record.rulesVersion);
    const node = el('div', { class: 'sa-card' }, el('h3', { class: 'sa-card-title' }, '扫描统计'));
    if (!items.length) {
      node.appendChild(el('p', { class: 'sa-hint' }, '没有扫描统计。'));
      return node;
    }
    const grid = el('div', { class: 'sa-kv' });
    for (const item of items) {
      grid.appendChild(el('div', { class: 'sa-kv-item' },
        el('div', { class: 'sa-kv-key' }, item[0]),
        el('div', { class: 'sa-kv-value' }, renderValue(item[1], 0))
      ));
    }
    node.appendChild(grid);
    return node;
  }

  function notesCard(scan) {
    const record = objectOf(scan);
    const notes = asArray(record.notes).filter((item) => item !== null && item !== undefined && item !== '');
    const limitations = asArray(record.limitations).filter((item) => item !== null && item !== undefined && item !== '');
    const node = el('div', { class: 'sa-card' }, el('h3', { class: 'sa-card-title' }, '说明与限制'));
    if (notes.length) node.appendChild(reasonGroup('备注', notes.map((item) => textOf(item))));
    if (limitations.length) node.appendChild(reasonGroup('局限', limitations.map((item) => textOf(item))));
    if (!notes.length && !limitations.length) node.appendChild(el('p', { class: 'sa-hint' }, '没有额外说明。'));
    return node;
  }

  function findingKeyMap(scan) {
    const map = new Map();
    for (const finding of asArray(objectOf(scan).findings)) {
      if (!finding || typeof finding !== 'object') continue;
      const rule = textOf(finding.ruleId) || textOf(finding.id) || '未命名规则';
      const file = textOf(finding.file) || '（无文件）';
      const key = rule + ' @ ' + file;
      if (!map.has(key)) map.set(key, finding);
    }
    return map;
  }

  function diffList(title, items, tone) {
    const wrap = el('div', { class: 'sa-diff-col' }, el('div', { class: 'sa-diff-title' }, title + '（' + items.length + '）'));
    if (!items.length) {
      wrap.appendChild(el('p', { class: 'sa-hint' }, '无'));
      return wrap;
    }
    const list = el('ul', { class: 'sa-list' });
    for (const item of items) {
      list.appendChild(el('li', { class: 'sa-diff-item' }, badge(title, tone), el('span', { class: 'sa-code' }, item)));
    }
    wrap.appendChild(list);
    return wrap;
  }

  function renderDiff(host, scan, scanId) {
    const body = el('div', { class: 'sa-diff-body' });
    host.appendChild(el('div', { class: 'sa-card' },
      el('h3', { class: 'sa-card-title' }, '与上次扫描对比'),
      body
    ));
    body.appendChild(loadingText('正在查找同目标的上一次扫描…'));
    const record = objectOf(scan);
    const query = 'target=' + encodeURIComponent(textOf(record.target)) + '&id=' + encodeURIComponent(String(scanId || ''));
    api(API.previous + '?' + query).then((data) => {
      if (!body.isConnected) return;
      const previous = data && data.scan && typeof data.scan === 'object' ? data.scan : null;
      if (!previous) {
        clear(body);
        body.appendChild(el('p', { class: 'sa-hint' }, '没有找到同目标的上一次扫描，无法对比。'));
        return;
      }
      const previousId = String(previous.scanId || previous.id || '');
      if (!previousId) {
        clear(body);
        body.appendChild(el('p', { class: 'sa-hint' }, '上一次扫描没有编号，无法对比。'));
        return;
      }
      const currentKeys = findingKeyMap(record);
      const previousKeys = findingKeyMap(previous);
      const added = [];
      const removed = [];
      for (const key of currentKeys.keys()) {
        if (!previousKeys.has(key)) added.push(key);
      }
      for (const key of previousKeys.keys()) {
        if (!currentKeys.has(key)) removed.push(key);
      }
      clear(body);
      body.appendChild(el('div', { class: 'sa-meta-row' },
        el('span', { class: 'sa-meta-item' }, '上次：' + formatTime(previous.generatedAt !== undefined ? previous.generatedAt : previous.time) + '（编号 ' + previousId + '）'),
        el('span', { class: 'sa-meta-item' }, '新增 ' + added.length + ' 项'),
        el('span', { class: 'sa-meta-item' }, '消失 ' + removed.length + ' 项')
      ));
      body.appendChild(el('div', { class: 'sa-row-actions' },
        el('button', {
          class: 'sa-btn',
          type: 'button',
          on: { click: () => go('scan=' + encodeURIComponent(previousId)) }
        }, '查看上次扫描')
      ));
      body.appendChild(diffList('新增', added, 'danger'));
      body.appendChild(diffList('消失', removed, 'ok'));
    }).catch(() => {
      if (!body.isConnected) return;
      clear(body);
      body.appendChild(el('p', { class: 'sa-hint' }, '读取历史扫描失败，无法对比。'));
    });
  }

  function copyText(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      return navigator.clipboard.writeText(text);
    }
    return new Promise((resolve, reject) => {
      const area = document.createElement('textarea');
      area.value = text;
      area.setAttribute('readonly', 'readonly');
      area.setAttribute('aria-hidden', 'true');
      area.className = 'sa-copy-helper';
      document.body.appendChild(area);
      area.select();
      let ok = false;
      try {
        ok = document.execCommand('copy');
      } catch (error) {
        ok = false;
      }
      document.body.removeChild(area);
      if (ok) resolve();
      else reject(new Error('copy-failed'));
    });
  }

  function copySummary(scan) {
    const record = objectOf(scan);
    const verdict = objectOf(record.verdict);
    const decision = objectOf(record.decision);
    const vLevel = verdictLevel(record);
    const dLevel = decisionLevel(record);
    const score = scoreOf(record);
    const lines = [];
    lines.push('安全审查：' + (textOf(record.target) || '(未知目标)'));
    let verdictLine = '结论：' + (vLevel ? labelIn(VERDICT_LABEL, vLevel, vLevel) : '未知');
    if (score !== null) verdictLine = verdictLine + '（风险分 ' + score + '）';
    lines.push(verdictLine);
    lines.push('判定：' + (dLevel ? labelIn(DECISION_LABEL, dLevel, dLevel) + '（' + dLevel + '）' : '未知'));
    const reasons = dedupeReasons([...asArray(decision.reasons), ...asArray(verdict.reasons)]).slice(0, 5);
    if (reasons.length) {
      lines.push('主要风险：');
      for (const reason of reasons) lines.push('- ' + reason);
    }
    copyText(lines.join(LF)).then(() => toast('已复制摘要')).catch(() => toast('复制失败，请手动选择文本'));
  }

  function renderScanPage(params) {
    const targetInput = byId('sa-scan-target');
    const target = params ? String(params.get('target') || '') : '';
    if (target && targetInput) targetInput.value = target;
    if (state.scanJob) renderJob(state.scanJob);
    if (target && targetInput) targetInput.focus();
  }

  function setScanBusy(busy) {
    const button = byId('sa-scan-submit');
    if (button) button.disabled = Boolean(busy);
  }

  function submitScan() {
    const input = byId('sa-scan-target');
    const deepInput = byId('sa-scan-deep');
    const statusNode = byId('sa-scan-status');
    const jobHost = byId('sa-scan-job');
    const target = input ? input.value.trim() : '';
    if (!target) {
      statusText(statusNode, '请输入要审查的目标。', true);
      if (input) input.focus();
      return;
    }
    if (state.jobTimer) {
      window.clearTimeout(state.jobTimer);
      state.jobTimer = 0;
    }
    state.jobId = '';
    state.scanJob = null;
    if (jobHost) clear(jobHost);
    setScanBusy(true);
    statusText(statusNode, '提交中…');
    api(API.scan, { body: { target: target, deep: Boolean(deepInput && deepInput.checked) } }).then((data) => {
      const jobId = data.jobId === undefined || data.jobId === null ? '' : String(data.jobId);
      if (!jobId) throw new Error('服务端没有返回任务编号');
      state.jobId = jobId;
      state.scanJob = { id: jobId, state: 'queued', progress: 0, message: '任务已提交' };
      renderJob(state.scanJob);
      statusText(statusNode, '任务已提交，正在扫描…');
      pollJob(jobId);
    }).catch((error) => {
      setScanBusy(false);
      const message = error && error.message ? error.message : String(error);
      statusText(statusNode, '提交失败：' + message, true);
      if (jobHost) {
        clear(jobHost);
        jobHost.appendChild(errorCard('提交失败：' + message));
      }
    });
  }

  function schedulePoll(jobId) {
    if (state.jobTimer) window.clearTimeout(state.jobTimer);
    state.jobTimer = window.setTimeout(() => {
      state.jobTimer = 0;
      pollJob(jobId);
    }, 900);
  }

  function pollJob(jobId) {
    api(API.jobs + '?id=' + encodeURIComponent(jobId)).then((data) => {
      const job = objectOf(data.job);
      state.scanJob = job;
      renderJob(job);
      const jobState = String(job.state || '');
      if (jobState === 'queued' || jobState === 'running' || jobState === 'cancelling') {
        schedulePoll(jobId);
        return;
      }
      state.jobId = '';
      state.scanJob = job;
      setScanBusy(false);
      const statusNode = byId('sa-scan-status');
      if (jobState === 'done') {
        statusText(statusNode, '扫描完成。');
        loadStatus();
      } else if (jobState === 'error') {
        statusText(statusNode, '扫描失败：' + (textOf(job.error) || textOf(job.message) || '未知错误'), true);
      } else if (jobState === 'cancelled') {
        statusText(statusNode, job.scanId ? '扫描已取消，但取消生效前已产出结果，可在下方查看。' : '扫描已取消。');
        if (job.scanId) {
          loadStatus();
        }
      } else {
        statusText(statusNode, '任务状态：' + (JOB_LABEL[jobState] || jobState || '未知'));
      }
    }).catch((error) => {
      setScanBusy(false);
      statusText(byId('sa-scan-status'), '读取任务状态失败：' + (error && error.message ? error.message : error), true);
    });
  }

  function renderJob(job) {
    const host = byId('sa-scan-job');
    if (!host) return;
    const record = objectOf(job);
    const jobState = String(record.state || 'queued');
    const progress = clampNumber(Number(record.progress), 0, 100);
    clear(host);
    const head = el('div', { class: 'sa-job-head' },
      el('span', { class: 'sa-job-state' }, labelIn(JOB_LABEL, jobState, jobState)),
      el('span', { class: 'sa-status' }, textOf(record.message))
    );
    if (jobState === 'queued' || jobState === 'running') {
      head.appendChild(el('button', { class: 'sa-btn', type: 'button', on: { click: cancelJob } }, '取消'));
    } else if (jobState === 'cancelling') {
      head.appendChild(el('button', { class: 'sa-btn', type: 'button', disabled: true }, '取消中…'));
    }
    const card = el('div', { class: 'sa-card sa-job' },
      el('h3', { class: 'sa-card-title' }, '扫描任务'),
      head,
      el('progress', { class: 'sa-progress', max: '100', value: String(progress), 'aria-label': '扫描进度' }),
      el('div', { class: 'sa-status' }, '进度 ' + Math.round(progress) + '%' + (record.id ? ' · 任务 ' + textOf(record.id) : ''))
    );
    if ((jobState === 'done' || jobState === 'cancelled') && record.scanId) {
      card.appendChild(el('div', { class: 'sa-row-actions' },
        el('a', { class: 'sa-btn', href: '#scan=' + encodeURIComponent(String(record.scanId)) }, '查看扫描结果')
      ));
    }
    if (jobState === 'error') {
      card.appendChild(errorCard('任务失败：' + (textOf(record.error) || textOf(record.message) || '未知错误')));
    }
    host.appendChild(card);
  }

  function cancelJob() {
    if (!state.jobId) return;
    const current = objectOf(state.scanJob);
    if (current.state === 'cancelling' || current.state === 'done' || current.state === 'error' || current.state === 'cancelled') return;
    const jobId = state.jobId;
    state.scanJob = { ...current, id: jobId, state: 'cancelling', message: '正在取消…' };
    renderJob(state.scanJob);
    statusText(byId('sa-scan-status'), '正在取消…');
    api(API.jobs + '/cancel', { body: { id: jobId } }).then((data) => {
      if (state.jobId !== jobId) return;
      const job = objectOf(data.job);
      if (job.id || job.state) {
        state.scanJob = job;
        renderJob(job);
      }
      schedulePoll(jobId);
    }).catch((error) => {
      statusText(byId('sa-scan-status'), '取消失败：' + (error && error.message ? error.message : error), true);
      if (state.jobId === jobId) schedulePoll(jobId);
    });
  }

  function renderAllowlistEntries(entries) {
    const host = byId('sa-allowlist-body');
    if (!host) return;
    const list = asArray(entries);
    state.allowlistEntries = list;
    clear(host);
    if (!list.length) {
      host.appendChild(el('div', { class: 'sa-empty' }, el('p', { class: 'sa-empty-text' }, '白名单里还没有条目，可以在下面新增。')));
      return;
    }
    const node = el('div', { class: 'sa-card' }, el('h3', { class: 'sa-card-title' }, '条目（' + list.length + '）'));
    for (let index = 0; index < list.length; index += 1) node.appendChild(allowlistRow(list[index], index));
    host.appendChild(node);
  }

  function allowlistRow(entry, index) {
    const record = objectOf(entry);
    const hashes = [];
    if (record.sha256) hashes.push('sha256 ' + textOf(record.sha256).slice(0, 12));
    if (record.sha512) hashes.push('sha512 ' + textOf(record.sha512).slice(0, 12));
    const expires = record.expiresAt ? formatTime(record.expiresAt) : '未设置';
    const main = el('div', { class: 'sa-allow-main' },
      el('div', { class: 'sa-allow-match sa-code' }, textOf(record.match) || '(没有 match)'),
      el('div', { class: 'sa-allow-meta' }, (hashes.length ? hashes.join(' · ') : '未绑定哈希') + ' · 到期 ' + expires),
      el('div', { class: 'sa-allow-reason' }, textOf(record.reason) || '（未写原因）')
    );
    const actions = el('div', { class: 'sa-allow-actions' });
    if (record.acceptHard === true) actions.appendChild(badge('acceptHard', 'danger'));
    actions.appendChild(el('button', { class: 'sa-btn', type: 'button', on: { click: () => deleteAllowlistEntry(index) } }, '删除'));
    return el('div', { class: 'sa-allow-row' }, main, actions);
  }

  function renderAllowlistPage() {
    const host = byId('sa-allowlist-body');
    if (!host) return;
    clear(host);
    host.appendChild(loadingText('读取白名单…'));
    api(API.allowlist).then((data) => {
      if (!isPageVisible('allowlist')) return;
      const pathNode = byId('sa-allowlist-path');
      if (pathNode) pathNode.textContent = textOf(data.path) || '（未知）';
      renderAllowlistEntries(data.entries);
    }).catch((error) => {
      if (!isPageVisible('allowlist')) return;
      clear(host);
      host.appendChild(errorCard('读取白名单失败：' + (error && error.message ? error.message : error), () => renderAllowlistPage()));
    });
  }

  function submitAllowlist() {
    const matchInput = byId('sa-allow-match');
    const reasonInput = byId('sa-allow-reason');
    const daysInput = byId('sa-allow-days');
    const hardInput = byId('sa-allow-hard');
    const sha256Input = byId('sa-allow-sha256');
    const sha512Input = byId('sa-allow-sha512');
    const statusNode = byId('sa-allow-status');
    const match = matchInput ? matchInput.value.trim() : '';
    if (!match) {
      statusText(statusNode, 'match 必填。', true);
      if (matchInput) matchInput.focus();
      return;
    }
    const days = daysInput ? Number(daysInput.value) : 0;
    const expiresAt = Number.isFinite(days) && days > 0 ? new Date(Date.now() + days * 86400000).toISOString() : '';
    const payload = {
      match: match,
      sha256: sha256Input ? sha256Input.value.trim() : '',
      sha512: sha512Input ? sha512Input.value.trim() : '',
      reason: reasonInput ? reasonInput.value.trim() : '',
      expiresAt: expiresAt,
      acceptHard: Boolean(hardInput && hardInput.checked)
    };
    statusText(statusNode, '保存中…');
    api(API.allowlist, { body: payload }).then((data) => {
      statusText(statusNode, '已添加。');
      if (matchInput) matchInput.value = '';
      if (reasonInput) reasonInput.value = '';
      if (sha256Input) sha256Input.value = '';
      if (sha512Input) sha512Input.value = '';
      if (hardInput) hardInput.checked = false;
      renderAllowlistEntries(data.entries);
      toast('已添加到白名单');
    }).catch((error) => {
      statusText(statusNode, '添加失败：' + (error && error.message ? error.message : error), true);
    });
  }

  function deleteAllowlistEntry(index) {
    if (!window.confirm('确定删除这条白名单吗？')) return;
    api(API.allowlistDelete, { body: { index: index } }).then((data) => {
      toast('已删除');
      renderAllowlistEntries(data.entries);
    }).catch((error) => {
      toast('删除失败：' + (error && error.message ? error.message : error));
    });
  }

  function setInputValue(id, value) {
    const node = byId(id);
    if (!node) return;
    node.value = value === null || value === undefined ? '' : String(value);
  }

  function setChecked(id, value) {
    const node = byId(id);
    if (!node) return;
    node.checked = value === true;
  }

  function checked(id) {
    const node = byId(id);
    return node ? node.checked === true : false;
  }

  function inputValue(id) {
    const node = byId(id);
    return node ? String(node.value) : '';
  }

  function numberInput(id) {
    const node = byId(id);
    const raw = node ? String(node.value).trim() : '';
    return raw === '' ? NaN : Number(raw);
  }

  function fillSettings(config) {
    const record = objectOf(config);
    setChecked('sa-set-gateEnabled', record.gateEnabled === true);
    setInputValue('sa-set-gateTtlMinutes', record.gateTtlMinutes === undefined ? CONFIG_DEFAULTS.gateTtlMinutes : record.gateTtlMinutes);
    setChecked('sa-set-auditDeps', record.auditDeps !== false);
    setChecked('sa-set-showInjectionText', record.showInjectionText === true);
    setInputValue('sa-set-maxFiles', record.maxFiles === undefined ? CONFIG_DEFAULTS.maxFiles : record.maxFiles);
    setInputValue('sa-set-keepScans', record.keepScans === undefined ? CONFIG_DEFAULTS.keepScans : record.keepScans);
    setInputValue('sa-set-workerThreads', record.workerThreads === undefined ? CONFIG_DEFAULTS.workerThreads : record.workerThreads);
    setInputValue('sa-set-allowDomains', record.allowDomains === undefined || record.allowDomains === null ? '' : record.allowDomains);
  }

  function validateSettingsDraft(payload) {
    for (const key of ['gateTtlMinutes', 'maxFiles', 'keepScans', 'workerThreads']) {
      const range = CONFIG_LIMITS[key] || {};
      const value = payload[key];
      if (!Number.isInteger(value)) return '设置项 ' + key + ' 必须是整数';
      if (value < range.min || value > range.max) return '设置项 ' + key + ' 必须在 ' + range.min + '–' + range.max + ' 之间';
    }
    const limit = (CONFIG_LIMITS.allowDomains && CONFIG_LIMITS.allowDomains.maxLength) || 800;
    if (String(payload.allowDomains || '').length > limit) return '默认可信域不能超过 ' + limit + ' 字符';
    return '';
  }

  function guardDecisionBadge(decision) {
    const key = textOf(decision || 'recorded');
    return badge(labelIn(GUARD_DECISION_LABEL, key, key), labelIn(GUARD_DECISION_TONE, key, 'muted'));
  }

  function guardActorOptions(summary) {
    const names = [];
    for (const key of Object.keys(objectOf(summary.byActor))) {
      const name = key.replace(/\s*\[[^\]]*\]\s*$/, '');
      if (name && !names.includes(name)) names.push(name);
    }
    if (state.runtimeFilters.actor && !names.includes(state.runtimeFilters.actor)) names.push(state.runtimeFilters.actor);
    return names;
  }

  function renderRuntimeGuard() {
    const host = byId('sa-runtime-body');
    if (!host) return;
    clear(host);
    host.appendChild(loadingText('读取运行时护栏记录…'));
    const params = ['limit=200'];
    if (state.runtimeFilters.level) params.push('level=' + encodeURIComponent(state.runtimeFilters.level));
    if (state.runtimeFilters.actor) params.push('actor=' + encodeURIComponent(state.runtimeFilters.actor));
    api(API.runtimeGuard + '?' + params.join('&')).then((data) => {
      if (!isPageVisible('runtime')) return;
      clear(host);
      if (!data.installed) {
        host.appendChild(el('div', { class: 'sa-card' },
          el('h3', { class: 'sa-card-title' }, '运行时护栏未加载'),
          el('p', null, '当前 DSH 进程没有加载运行时护栏，可能是旧版本、护栏被关闭，或 secaudit 插件还没有初始化。'),
          el('p', { class: 'sa-hint' }, '确认 ~/.dsh/secaudit/runtime-guard/config.json 里 enabled 不是 false，然后完全退出并正常重启 DSH。'),
          el('p', { class: 'sa-hint' }, '运行时护栏只记录/询问，不是沙箱，也不改变静态扫描结论和安装通行证。')
        ));
        return;
      }
      const status = objectOf(data.status);
      const events = asArray(data.events);
      const summary = objectOf(data.summary);
      const decisions = objectOf(summary.byDecision);
      const blockedCount = (Number(decisions.denied) || 0) + (Number(decisions.timeout) || 0);
      const total = Number.isFinite(Number(summary.total)) ? Number(summary.total) : events.length;
      const matched = Number.isFinite(Number(data.matched)) ? Number(data.matched) : events.length;
      const modeLabel = status.mode === 'ask' ? '询问' : status.mode === 'observe' ? '观察' : textOf(status.mode || '-');
      host.appendChild(el('div', { class: 'sa-stats' },
        statCard('运行模式', modeLabel, status.mode === 'ask' ? 'caution' : 'info'),
        statCard('累计记录', formatNumber(total), 'info'),
        statCard('已拒绝/超时', formatNumber(blockedCount), blockedCount ? 'danger' : 'ok'),
        statCard('当前进程', data.active ? '运行中' : '已结束', data.active ? 'ok' : 'muted')
      ));
      host.appendChild(el('p', { class: 'sa-hint' },
        '护栏 v' + textOf(status.version || '-') + ' · PID ' + textOf(status.pid || '-') + ' · 启动于 ' + formatTime(status.startedAt)
        + '。这里展示运行时证据；官方/本地自写插件默认豁免，缺失记录不等于安全。'
      ));
      if (data.error) host.appendChild(el('p', { class: 'sa-hint' }, '读取护栏日志有错误：' + textOf(data.error)));
      const activeFilters = Boolean(state.runtimeFilters.actor || state.runtimeFilters.level);
      if (total > 0) {
        const severity = objectOf(summary.bySeverity);
        const highCount = (Number(severity.high) || 0) + (Number(severity.critical) || 0);
        const mediumCount = Number(severity.medium) || 0;
        const lowCount = (Number(severity.low) || 0) + (Number(severity.info) || 0);
        const actorSelect = el('select', {
          class: 'sa-select sa-select-narrow', 'aria-label': '按插件筛选',
          on: { change: (event) => { state.runtimeFilters.actor = event.target.value; renderRuntimeGuard(); } },
        });
        for (const [value, label] of [['', '全部插件'], ...guardActorOptions(summary).map((name) => [name, name])]) {
          const option = el('option', { value }, label);
          if (value === state.runtimeFilters.actor) option.selected = true;
          actorSelect.appendChild(option);
        }
        const levelSelect = el('select', {
          class: 'sa-select sa-select-narrow', 'aria-label': '按风险等级筛选',
          on: { change: (event) => { state.runtimeFilters.level = event.target.value; renderRuntimeGuard(); } },
        });
        for (const [value, label] of [
          ['', '全部等级'],
          ['high', '高/严重 (' + formatNumber(highCount) + ')'],
          ['medium', '中 (' + formatNumber(mediumCount) + ')'],
          ['low', '低/信息 (' + formatNumber(lowCount) + ')'],
        ]) {
          const option = el('option', { value }, label);
          if (value === state.runtimeFilters.level) option.selected = true;
          levelSelect.appendChild(option);
        }
        const toolbar = el('div', { class: 'sa-toolbar' }, actorSelect, levelSelect);
        if (activeFilters) {
          toolbar.appendChild(el('button', {
            class: 'sa-btn', type: 'button',
            on: { click: () => { state.runtimeFilters = { actor: '', level: '' }; renderRuntimeGuard(); } },
          }, '清除筛选'));
          toolbar.appendChild(el('span', { class: 'sa-hint' }, '当前匹配 ' + formatNumber(matched) + ' 条'));
        }
        host.appendChild(toolbar);
      }
      if (!events.length) {
        host.appendChild(total > 0
          ? emptyCard('没有匹配当前筛选的事件。', '换一个插件或等级，或点“清除筛选”。')
          : emptyCard('还没有运行时事件。', '第三方插件的敏感操作才会出现在这里；官方/本地自写插件默认豁免。'));
        return;
      }
      const headRow = el('tr');
      for (const head of ['时间', '决定', '风险', '插件', '动作', 'API', '目标', '来源']) {
        headRow.appendChild(el('th', { scope: 'col' }, head));
      }
      const tbody = el('tbody');
      for (const raw of events.slice().reverse()) {
        const event = objectOf(raw);
        const actor = objectOf(event.actor);
        const source = objectOf(event.source);
        const kind = textOf(actor.kind || 'unknown');
        const actorText = textOf(actor.name || '未知来源') + '（' + labelIn(GUARD_ACTOR_KIND_LABEL, kind, kind) + '）';
        const target = textOf(event.target) || '-';
        const sourceText = source.file ? textOf(source.file) + (source.line ? ':' + textOf(source.line) : '') : '-';
        tbody.appendChild(el('tr', null,
          el('td', { class: 'sa-nowrap' }, formatTime(event.time)),
          el('td', null, guardDecisionBadge(event.decision)),
          el('td', null, severityBadge(event.severity)),
          el('td', { class: 'sa-target', title: actorText }, actorText),
          el('td', null, labelIn(GUARD_CATEGORY_LABEL, textOf(event.category), textOf(event.category) || '-')),
          el('td', null, textOf(event.api) || '-'),
          el('td', { class: 'sa-target', title: target }, target.length > 180 ? target.slice(0, 177) + '…' : target),
          el('td', { class: 'sa-target', title: sourceText }, sourceText)
        ));
      }
      host.appendChild(el('div', { class: 'sa-card' },
        el('h3', { class: 'sa-card-title' }, '最近事件（显示 ' + events.length + ' 条 / 匹配 ' + formatNumber(matched) + ' 条 / 共 ' + formatNumber(total) + ' 条）'),
        el('div', { class: 'sa-table-wrap' }, el('table', { class: 'sa-table' }, el('thead', null, headRow), tbody))
      ));
      const actorCounts = objectOf(summary.byActor);
      const actorRows = Object.keys(actorCounts).slice(0, 12);
      if (actorRows.length) {
        host.appendChild(el('p', { class: 'sa-hint' }, '全部记录按插件统计：' + actorRows.map((name) => name + ' × ' + actorCounts[name]).join('；')));
      }
    }).catch((error) => {
      if (!isPageVisible('runtime')) return;
      clear(host);
      host.appendChild(errorCard('读取运行时护栏记录失败：' + (error && error.message ? error.message : error), () => { renderRuntimeGuard(); }));
    });
  }

  function renderSettingsPage() {
    const statusNode = byId('sa-settings-status');
    const saveButton = byId('sa-settings-save');
    state.config = null;
    statusText(statusNode, '读取中…');
    if (saveButton) saveButton.disabled = true;
    api(API.config).then((data) => {
      if (!isPageVisible('settings')) return;
      state.config = objectOf(data.config);
      fillSettings(state.config);
      statusText(statusNode, '');
      if (saveButton) saveButton.disabled = false;
      const webNode = byId('sa-settings-weburl');
      if (webNode) webNode.textContent = data.webUrl ? '审查台地址：' + textOf(data.webUrl) : '';
    }).catch((error) => {
      statusText(statusNode, '读取配置失败：' + (error && error.message ? error.message : error) + '。已禁用保存，请重试。', true);
    });
    loadGuardSettings();
  }

  function saveSettings() {
    const statusNode = byId('sa-settings-status');
    const saveButton = byId('sa-settings-save');
    if (!state.config) {
      statusText(statusNode, '配置尚未读取成功，不能保存。', true);
      return;
    }
    const payload = {
      gateEnabled: checked('sa-set-gateEnabled'),
      gateTtlMinutes: numberInput('sa-set-gateTtlMinutes'),
      auditDeps: checked('sa-set-auditDeps'),
      showInjectionText: checked('sa-set-showInjectionText'),
      maxFiles: numberInput('sa-set-maxFiles'),
      keepScans: numberInput('sa-set-keepScans'),
      workerThreads: numberInput('sa-set-workerThreads'),
      allowDomains: inputValue('sa-set-allowDomains')
    };
    const invalid = validateSettingsDraft(payload);
    if (invalid) {
      statusText(statusNode, '保存失败：' + invalid, true);
      return;
    }
    statusText(statusNode, '保存中…');
    if (saveButton) saveButton.disabled = true;
    api(API.config, { body: payload }).then((data) => {
      state.config = objectOf(data.config);
      fillSettings(state.config);
      statusText(statusNode, '已保存，插件正在重载');
      toast('设置已保存');
    }).catch((error) => {
      statusText(statusNode, '保存失败：' + (error && error.message ? error.message : error), true);
    }).finally(() => {
      if (saveButton && state.config) saveButton.disabled = false;
    });
  }

  function splitGuardList(value) {
    return String(value || '').split(/[\n,，]+/).map((item) => item.trim()).filter(Boolean);
  }

  function fillGuardSettings(config) {
    const record = objectOf(config);
    setChecked('sa-guard-enabled', record.enabled !== false);
    setInputValue('sa-guard-mode', record.mode === 'ask' ? 'ask' : 'observe');
    setInputValue('sa-guard-timeout', record.askTimeoutSeconds === undefined ? 30 : record.askTimeoutSeconds);
    setInputValue('sa-guard-plugins', asArray(record.trustedPlugins).join('\n'));
    setInputValue('sa-guard-domains', asArray(record.trustedDomains).join('\n'));
  }

  function loadGuardSettings() {
    const statusNode = byId('sa-guard-status');
    const saveButton = byId('sa-guard-save');
    state.runtimeGuardConfig = null;
    statusText(statusNode, '读取中…');
    if (saveButton) saveButton.disabled = true;
    api(API.runtimeGuardConfig).then((data) => {
      if (!isPageVisible('settings')) return;
      state.runtimeGuardConfig = objectOf(data.config);
      fillGuardSettings(state.runtimeGuardConfig);
      statusText(statusNode, '');
      if (saveButton) saveButton.disabled = false;
      const pathNode = byId('sa-guard-configpath');
      if (pathNode) pathNode.textContent = data.configPath ? '护栏配置：' + textOf(data.configPath) : '';
    }).catch((error) => {
      statusText(statusNode, '读取护栏设置失败：' + (error && error.message ? error.message : error) + '。已禁用保存，请重试。', true);
    });
  }

  function saveGuardSettings() {
    const statusNode = byId('sa-guard-status');
    const saveButton = byId('sa-guard-save');
    if (!state.runtimeGuardConfig) {
      statusText(statusNode, '护栏设置尚未读取成功，不能保存。', true);
      return;
    }
    const payload = {
      enabled: checked('sa-guard-enabled'),
      mode: inputValue('sa-guard-mode'),
      askTimeoutSeconds: numberInput('sa-guard-timeout'),
      trustedPlugins: splitGuardList(inputValue('sa-guard-plugins')),
      trustedDomains: splitGuardList(inputValue('sa-guard-domains')),
    };
    if (!['observe', 'ask'].includes(payload.mode)) {
      statusText(statusNode, '保存失败：模式只能是观察或询问。', true);
      return;
    }
    if (!Number.isInteger(payload.askTimeoutSeconds) || payload.askTimeoutSeconds < 3 || payload.askTimeoutSeconds > 300) {
      statusText(statusNode, '保存失败：弹窗超时必须是 3–300 的整数秒。', true);
      return;
    }
    statusText(statusNode, '保存中…');
    if (saveButton) saveButton.disabled = true;
    api(API.runtimeGuardConfig, { body: payload }).then((data) => {
      state.runtimeGuardConfig = objectOf(data.config);
      fillGuardSettings(state.runtimeGuardConfig);
      statusText(statusNode, '已保存；完全退出并重启 DSH 后生效');
      toast('护栏设置已保存');
    }).catch((error) => {
      statusText(statusNode, '保存失败：' + (error && error.message ? error.message : error), true);
    }).finally(() => {
      if (saveButton && state.runtimeGuardConfig) saveButton.disabled = false;
    });
  }

  function init() {
    const refresh = byId('sa-refresh');
    if (refresh) refresh.addEventListener('click', refreshAll);
    const historySearch = byId('sa-history-search');
    if (historySearch) {
      historySearch.addEventListener('input', () => {
        state.historyQuery = historySearch.value;
        if (state.historySearchTimer) window.clearTimeout(state.historySearchTimer);
        state.historySearchTimer = window.setTimeout(() => {
          state.historySearchTimer = 0;
          state.historyOffset = 0;
          if (isPageVisible('history')) renderHistory();
        }, 250);
      });
    }
    const historyVerdict = byId('sa-history-verdict');
    if (historyVerdict) {
      historyVerdict.addEventListener('change', () => {
        state.historyVerdict = historyVerdict.value;
        state.historyOffset = 0;
        if (state.scans) renderHistoryList();
      });
    }
    const scanForm = byId('sa-scan-form');
    if (scanForm) {
      scanForm.addEventListener('submit', (event) => {
        event.preventDefault();
        submitScan();
      });
    }
    const allowForm = byId('sa-allowlist-form');
    if (allowForm) {
      allowForm.addEventListener('submit', (event) => {
        event.preventDefault();
        submitAllowlist();
      });
    }
    const settingsForm = byId('sa-settings-form');
    if (settingsForm) {
      settingsForm.addEventListener('submit', (event) => {
        event.preventDefault();
        saveSettings();
      });
    }
    const guardForm = byId('sa-guard-form');
    if (guardForm) {
      guardForm.addEventListener('submit', (event) => {
        event.preventDefault();
        saveGuardSettings();
      });
    }
    window.addEventListener('hashchange', applyRoute);
    loadStatus();
    applyRoute();
  }

  init();
})();
`;


/** 页面骨架：服务端只负责填入 nonce、版本与内联资源，其余内容由脚本渲染。 */
const HTML_TEMPLATE = String.raw`<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>安全审查台</title>
<style__SA_NONCE_ATTR__>__SA_STYLE__</style>
</head>
<body>
<div class="sa-app" id="sa-app">
  <header class="sa-header">
    <div class="sa-header-main">
      <div class="sa-brand">
        <svg class="sa-logo" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M12 3.2 19 6v5.6c0 4.4-3 8-7 9.2-4-1.2-7-4.8-7-9.2V6l7-2.8Z"></path>
          <path d="m9.2 12 2 2 3.6-4"></path>
        </svg>
        <h1 class="sa-title">安全审查台</h1>
        <span class="sa-version" id="sa-version">__SA_VERSION__</span>
      </div>
      <div class="sa-header-actions">
        <span class="sa-header-meta" id="sa-header-meta" hidden></span>
        <button type="button" class="sa-btn" id="sa-refresh">刷新</button>
      </div>
    </div>
    <nav class="sa-tabs" aria-label="页面导航">
      <a class="sa-tab" href="#tab=overview" data-tab="overview">概览</a>
      <a class="sa-tab" href="#tab=history" data-tab="history">历史</a>
      <a class="sa-tab" href="#tab=scan" data-tab="scan">扫描</a>
      <a class="sa-tab" href="#tab=allowlist" data-tab="allowlist">白名单</a>
      <a class="sa-tab" href="#tab=runtime" data-tab="runtime">运行时</a>
      <a class="sa-tab" href="#tab=settings" data-tab="settings">设置</a>
    </nav>
  </header>

  <main class="sa-main">
    <section class="sa-page" id="sa-page-overview" hidden>
      <div class="sa-page-head">
        <div class="sa-page-head-text">
          <h2 class="sa-section-title">概览</h2>
          <p class="sa-sub">最近扫描与统计；点击任意一行查看详情。</p>
        </div>
        <a class="sa-btn" href="#tab=scan">扫描新目标</a>
      </div>
      <div class="sa-stack" id="sa-overview-body"></div>
    </section>

    <section class="sa-page" id="sa-page-history" hidden>
      <div class="sa-page-head">
        <div class="sa-page-head-text">
          <h2 class="sa-section-title">历史</h2>
          <p class="sa-sub">按目标搜索、按结论筛选。</p>
        </div>
      </div>
      <div class="sa-toolbar">
        <input class="sa-input sa-search" id="sa-history-search" type="search" placeholder="搜索目标…" aria-label="按目标搜索" autocomplete="off">
        <select class="sa-select sa-select-narrow" id="sa-history-verdict" aria-label="按结论筛选">
          <option value="all">全部结论</option>
          <option value="ok">可以装</option>
          <option value="caution">谨慎</option>
          <option value="danger">别装</option>
        </select>
      </div>
      <div class="sa-stack" id="sa-history-body"></div>
    </section>

    <section class="sa-page" id="sa-page-scan" hidden>
      <div class="sa-page-head">
        <div class="sa-page-head-text">
          <h2 class="sa-section-title">扫描</h2>
          <p class="sa-sub">只读静态审查：不会安装、不会执行被审代码。远程目标会下载源码，扫完即删。</p>
        </div>
      </div>
      <form class="sa-card sa-form" id="sa-scan-form" novalidate>
        <div class="sa-field">
          <label for="sa-scan-target">目标</label>
          <input class="sa-input" id="sa-scan-target" type="text" placeholder="本地目录 / owner/repo / npm 包名" autocomplete="off" spellcheck="false">
          <p class="sa-hint">支持本地路径、GitHub 仓库（owner/repo）和 npm 包名（可带 @version）。</p>
        </div>
        <label class="sa-check">
          <input id="sa-scan-deep" type="checkbox" checked>
          <span>下载源码做深度扫描（deep）；关闭后只查来路与元数据，结论会降级为「待确认」。</span>
        </label>
        <div class="sa-form-actions">
          <button class="sa-btn" data-variant="primary" type="submit" id="sa-scan-submit">开始扫描</button>
          <span class="sa-status" id="sa-scan-status"></span>
        </div>
      </form>
      <div class="sa-stack" id="sa-scan-job"></div>
    </section>

    <section class="sa-page" id="sa-page-detail" hidden>
      <div class="sa-toolbar">
        <a class="sa-btn sa-btn-ghost" href="#tab=overview">← 返回概览</a>
        <a class="sa-btn sa-btn-ghost" href="#tab=history">返回历史</a>
      </div>
      <div class="sa-stack" id="sa-detail-body"></div>
    </section>

    <section class="sa-page" id="sa-page-allowlist" hidden>
      <div class="sa-page-head">
        <div class="sa-page-head-text">
          <h2 class="sa-section-title">白名单</h2>
          <p class="sa-sub">人工放行记录；工具本身只读，本页的新增/删除会写入白名单文件。路径：<span class="sa-code" id="sa-allowlist-path">读取中…</span></p>
        </div>
      </div>
      <div class="sa-stack" id="sa-allowlist-body"></div>
      <form class="sa-card sa-form" id="sa-allowlist-form" novalidate>
        <h3 class="sa-card-title">新增条目</h3>
        <div class="sa-field">
          <label for="sa-allow-match">match（必填）</label>
          <input class="sa-input" id="sa-allow-match" type="text" placeholder="npm:name@version / github:owner/repo@ref / local:绝对路径" autocomplete="off" spellcheck="false">
        </div>
        <div class="sa-grid-2">
          <div class="sa-field">
            <label for="sa-allow-reason">原因</label>
            <input class="sa-input" id="sa-allow-reason" type="text" placeholder="为什么放行" autocomplete="off">
          </div>
          <div class="sa-field">
            <label for="sa-allow-days">有效天数（0 表示不设到期）</label>
            <input class="sa-input" id="sa-allow-days" type="number" min="0" max="3650" step="1" value="30">
          </div>
        </div>
        <label class="sa-check">
          <input id="sa-allow-hard" type="checkbox">
          <span>acceptHard：连硬阻断一起放行（必须绑定哈希、设置到期并写原因，最长生效 7 天）。</span>
        </label>
        <details class="sa-details">
          <summary>绑定哈希（可选；acceptHard 必填）</summary>
          <div class="sa-grid-2">
            <div class="sa-field">
              <label for="sa-allow-sha256">sha256（内容树哈希）</label>
              <input class="sa-input" id="sa-allow-sha256" type="text" autocomplete="off" spellcheck="false">
            </div>
            <div class="sa-field">
              <label for="sa-allow-sha512">sha512（远程 tarball 哈希）</label>
              <input class="sa-input" id="sa-allow-sha512" type="text" autocomplete="off" spellcheck="false">
            </div>
          </div>
        </details>
        <div class="sa-form-actions">
          <button class="sa-btn" data-variant="primary" type="submit" id="sa-allow-submit">添加</button>
          <span class="sa-status" id="sa-allow-status"></span>
        </div>
      </form>
    </section>

    <section class="sa-page" id="sa-page-runtime" hidden>
      <div class="sa-page-head">
        <div class="sa-page-head-text">
          <h2 class="sa-section-title">运行时</h2>
          <p class="sa-sub">插件在 DSH Host 中的运行时记录。由 secaudit 插件加载时安装的运行时护栏写入；只记录/询问，不是沙箱，也不改变静态结论。</p>
        </div>
        <a class="sa-btn" href="#tab=settings">护栏设置</a>
      </div>
      <div class="sa-stack" id="sa-runtime-body"></div>
    </section>

    <section class="sa-page" id="sa-page-settings" hidden>
      <div class="sa-page-head">
        <div class="sa-page-head-text">
          <h2 class="sa-section-title">设置</h2>
          <p class="sa-sub">修改后保存，插件会自动重载；工具参数可以覆盖这里的默认值。</p>
        </div>
      </div>
      <form class="sa-card sa-form" id="sa-settings-form" novalidate>
        <div class="sa-settings-fields" id="sa-settings-fields">
          <div class="sa-setting">
            <div class="sa-setting-text">
              <div class="sa-setting-label"><label for="sa-set-gateEnabled">启用安装闸门</label></div>
              <p class="sa-hint">Agent 安装插件前必须先扫描同一目标；只拦 tool 调用。</p>
            </div>
            <div class="sa-setting-control"><input class="sa-switch" id="sa-set-gateEnabled" type="checkbox"></div>
          </div>
          <div class="sa-setting">
            <div class="sa-setting-text">
              <div class="sa-setting-label"><label for="sa-set-gateTtlMinutes">安装通行证有效期（分钟）</label></div>
              <p class="sa-hint">__SA_HINT_GATE_TTL__</p>
            </div>
            <div class="sa-setting-control"><input class="sa-input" id="sa-set-gateTtlMinutes" type="number" min="__SA_MIN_GATE_TTL__" max="__SA_MAX_GATE_TTL__" step="1"></div>
          </div>
          <div class="sa-setting">
            <div class="sa-setting-text">
              <div class="sa-setting-label"><label for="sa-set-auditDeps">查询依赖已知漏洞</label></div>
              <p class="sa-hint">只查能确定版本的依赖；不会安装或执行依赖。</p>
            </div>
            <div class="sa-setting-control"><input class="sa-switch" id="sa-set-auditDeps" type="checkbox"></div>
          </div>
          <div class="sa-setting">
            <div class="sa-setting-text">
              <div class="sa-setting-label"><label for="sa-set-showInjectionText">在报告里回显注入原文</label></div>
              <p class="sa-hint">默认隐藏，只保留 file:line，避免报告自己搬运注入内容。</p>
            </div>
            <div class="sa-setting-control"><input class="sa-switch" id="sa-set-showInjectionText" type="checkbox"></div>
          </div>
          <div class="sa-setting">
            <div class="sa-setting-text">
              <div class="sa-setting-label"><label for="sa-set-maxFiles">最多扫描文件数</label></div>
              <p class="sa-hint">__SA_HINT_MAX_FILES__</p>
            </div>
            <div class="sa-setting-control"><input class="sa-input" id="sa-set-maxFiles" type="number" min="__SA_MIN_MAX_FILES__" max="__SA_MAX_MAX_FILES__" step="1"></div>
          </div>
          <div class="sa-setting">
            <div class="sa-setting-text">
              <div class="sa-setting-label"><label for="sa-set-keepScans">保留扫描记录数</label></div>
              <p class="sa-hint">__SA_HINT_KEEP_SCANS__</p>
            </div>
            <div class="sa-setting-control"><input class="sa-input" id="sa-set-keepScans" type="number" min="__SA_MIN_KEEP_SCANS__" max="__SA_MAX_KEEP_SCANS__" step="1"></div>
          </div>
          <div class="sa-setting">
            <div class="sa-setting-text">
              <div class="sa-setting-label"><label for="sa-set-workerThreads">扫描线程数</label></div>
              <p class="sa-hint">__SA_HINT_WORKER_THREADS__</p>
            </div>
            <div class="sa-setting-control"><input class="sa-input" id="sa-set-workerThreads" type="number" min="__SA_MIN_WORKER_THREADS__" max="__SA_MAX_WORKER_THREADS__" step="1"></div>
          </div>
          <div class="sa-setting">
            <div class="sa-setting-text">
              <div class="sa-setting-label"><label for="sa-set-allowDomains">默认临时可信域</label></div>
              <p class="sa-hint">逗号分隔；只影响单次扫描，可被工具参数覆盖。</p>
            </div>
            <div class="sa-setting-control"><input class="sa-input" id="sa-set-allowDomains" type="text" maxlength="__SA_MAX_ALLOW_DOMAINS__" autocomplete="off" spellcheck="false"></div>
          </div>
        </div>
        <div class="sa-form-actions">
          <button class="sa-btn" data-variant="primary" type="submit" id="sa-settings-save">保存</button>
          <span class="sa-status" id="sa-settings-status"></span>
        </div>
        <p class="sa-hint" id="sa-settings-weburl"></p>
      </form>

      <form class="sa-card sa-form" id="sa-guard-form" novalidate>
        <h3 class="sa-card-title">运行时护栏</h3>
        <p class="sa-hint">护栏配置单独保存在 ~/.dsh/secaudit/runtime-guard/config.json；这里的修改需要完全退出并重启 DSH 才生效。</p>
        <div class="sa-settings-fields">
          <div class="sa-setting">
            <div class="sa-setting-text">
              <div class="sa-setting-label"><label for="sa-guard-enabled">启用运行时护栏</label></div>
              <p class="sa-hint">关闭后下次启动不再安装钩子；当前进程保持原模式直到重启。</p>
            </div>
            <div class="sa-setting-control"><input class="sa-switch" id="sa-guard-enabled" type="checkbox"></div>
          </div>
          <div class="sa-setting">
            <div class="sa-setting-text">
              <div class="sa-setting-label"><label for="sa-guard-mode">模式</label></div>
              <p class="sa-hint">观察只记录；询问模式下高危操作弹 Windows 确认框，拒绝/超时/弹窗失败都不执行。</p>
            </div>
            <div class="sa-setting-control">
              <select class="sa-input" id="sa-guard-mode">
                <option value="observe">观察（只记录）</option>
                <option value="ask">询问（高危弹框）</option>
              </select>
            </div>
          </div>
          <div class="sa-setting">
            <div class="sa-setting-text">
              <div class="sa-setting-label"><label for="sa-guard-timeout">弹窗超时（秒）</label></div>
              <p class="sa-hint">范围 3–300；超时未点视为拒绝。</p>
            </div>
            <div class="sa-setting-control"><input class="sa-input" id="sa-guard-timeout" type="number" min="3" max="300" step="1"></div>
          </div>
        </div>
        <div class="sa-field">
          <label for="sa-guard-plugins">可信插件（每行或逗号分隔）</label>
          <textarea class="sa-input" id="sa-guard-plugins" rows="3" placeholder="dsh-whale-widget, dsh-noname-kit" autocomplete="off" spellcheck="false"></textarea>
          <p class="sa-hint">填写 profile dependencies 里的包名；列入的第三方插件不再询问/记录。官方与本地自写插件始终豁免。</p>
        </div>
        <div class="sa-field">
          <label for="sa-guard-domains">额外可信域名（每行或逗号分隔）</label>
          <textarea class="sa-input" id="sa-guard-domains" rows="3" placeholder="example.com" autocomplete="off" spellcheck="false"></textarea>
          <p class="sa-hint">写根域即可匹配子域；保存时会规范化为小写主机名。可信网络访问仍记录为 medium，不弹框。</p>
        </div>
        <div class="sa-form-actions">
          <button class="sa-btn" data-variant="primary" type="submit" id="sa-guard-save">保存护栏设置</button>
          <span class="sa-status" id="sa-guard-status"></span>
        </div>
        <p class="sa-hint" id="sa-guard-configpath"></p>
      </form>
    </section>
  </main>

  <div class="sa-toast" id="sa-toast" role="status" aria-live="polite" hidden></div>
  <noscript>安全审查台需要启用 JavaScript 才能读取扫描记录。</noscript>
</div>
<script__SA_NONCE_ATTR__>__SA_CLIENT_JS__</script>
</body>
</html>
`;

/** 只用于服务端注入 nonce / 版本时做 HTML 转义；页面数据一律走 textContent。 */
function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (character) => {
    if (character === '&') return '&amp;';
    if (character === '<') return '&lt;';
    if (character === '>') return '&gt;';
    if (character === '"') return '&quot;';
    return '&#39;';
  });
}

/**
 * 渲染完整的本地审查台 HTML 文档。
 * @param {{ nonce?: string, version?: string }} [options]
 * @returns {string}
 */
export function renderViewHtml(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const nonce = typeof opts.nonce === 'string' ? opts.nonce : '';
  const version = opts.version === undefined || opts.version === null || opts.version === '' ? ENGINE_VERSION : String(opts.version);
  const nonceAttr = nonce === '' ? '' : ' nonce="' + escapeHtml(nonce) + '"';
  const limits = {
    gateTtlMinutes: { min: CONFIG_LIMITS.gateTtlMinutes.min, max: CONFIG_LIMITS.gateTtlMinutes.max, default: DEFAULT_CONFIG.gateTtlMinutes },
    maxFiles: { min: CONFIG_LIMITS.maxFiles.min, max: CONFIG_LIMITS.maxFiles.max, default: DEFAULT_CONFIG.maxFiles },
    keepScans: { min: CONFIG_LIMITS.keepScans.min, max: CONFIG_LIMITS.keepScans.max, default: DEFAULT_CONFIG.keepScans },
    workerThreads: { min: CONFIG_LIMITS.workerThreads.min, max: CONFIG_LIMITS.workerThreads.max, default: DEFAULT_CONFIG.workerThreads },
    allowDomains: { maxLength: CONFIG_LIMITS.allowDomains.maxLength, default: DEFAULT_CONFIG.allowDomains },
  };
  const safeJson = (value) => JSON.stringify(value).replace(/</g, '\\u003c');
  const clientJs = CLIENT_JS
    .split('__SA_CONFIG_LIMITS__').join(safeJson(limits))
    .split('__SA_CONFIG_DEFAULTS__').join(safeJson(DEFAULT_CONFIG));
  const tokens = {
    __SA_STYLE__: STYLE,
    __SA_CLIENT_JS__: clientJs,
    __SA_NONCE_ATTR__: nonceAttr,
    __SA_VERSION__: escapeHtml(version === '' ? '' : 'v' + version),
    __SA_MIN_GATE_TTL__: String(CONFIG_LIMITS.gateTtlMinutes.min),
    __SA_MAX_GATE_TTL__: String(CONFIG_LIMITS.gateTtlMinutes.max),
    __SA_HINT_GATE_TTL__: '范围 ' + CONFIG_LIMITS.gateTtlMinutes.min + '–' + CONFIG_LIMITS.gateTtlMinutes.max + ' 分钟；超时后需要重新扫描。',
    __SA_MIN_MAX_FILES__: String(CONFIG_LIMITS.maxFiles.min),
    __SA_MAX_MAX_FILES__: String(CONFIG_LIMITS.maxFiles.max),
    __SA_HINT_MAX_FILES__: '范围 ' + CONFIG_LIMITS.maxFiles.min + '–' + CONFIG_LIMITS.maxFiles.max + '；超过上限会截断。',
    __SA_MIN_KEEP_SCANS__: String(CONFIG_LIMITS.keepScans.min),
    __SA_MAX_KEEP_SCANS__: String(CONFIG_LIMITS.keepScans.max),
    __SA_HINT_KEEP_SCANS__: '本地审查台最多保留 ' + CONFIG_LIMITS.keepScans.min + '–' + CONFIG_LIMITS.keepScans.max + ' 份历史扫描，超出后清理最旧的。',
    __SA_MIN_WORKER_THREADS__: String(CONFIG_LIMITS.workerThreads.min),
    __SA_MAX_WORKER_THREADS__: String(CONFIG_LIMITS.workerThreads.max),
    __SA_HINT_WORKER_THREADS__: '范围 ' + CONFIG_LIMITS.workerThreads.min + '–' + CONFIG_LIMITS.workerThreads.max + '；1 表示在主线程扫描。',
    __SA_MAX_ALLOW_DOMAINS__: String(CONFIG_LIMITS.allowDomains.maxLength),
  };
  let html = HTML_TEMPLATE;
  for (const [token, value] of Object.entries(tokens)) html = html.split(token).join(value);
  return html;
}
