/**
 * secaudit —— DSH 插件安全审查（Host 入口）
 *
 * 目标：本地目录 / 已安装插件 / GitHub / npm 包。
 * 默认回短摘要；full=true 回完整 markdown；json=true 回精简 JSON，jsonFull=true 回完整 JSON。
 * 安装闸门只拦 plugin_manager 的工具调用，且通行证落盘、一次性、绑定内容。
 */
import Schema from '@deepseek-ai/schemastery';

import { ENGINE_VERSION } from './lib/const.js';
import { audit } from './lib/engine.js';
import { CONFIG_LIMITS, DEFAULT_CONFIG, normalizeConfig } from './lib/options.js';
import { gateCheck } from './lib/gate.js';
import { registerRoutes } from './lib/server.js';
import { jsonSummary, renderSummary } from './lib/report.js';
import { installRuntimeGuard } from './lib/runtime-guard/lib/bootstrap.mjs';

// 桌面 Electron 会过滤 NODE_OPTIONS 的 --import，无法靠启动器 preload；
// 因此护栏在 secaudit 插件模块加载时（早于排在后面的第三方插件）挂上 Node API 钩子。
// 已由 preload 启动时 globalThis 标记会让这里直接复用，不会重复安装。
try { installRuntimeGuard(); } catch (error) {
  console.warn('[secaudit] 运行时护栏启动失败：' + String(error && error.message ? error.message : error).slice(0, 160));
}

export const name = 'secaudit';
export const inject = ['tools'];

/** 设置 -> 插件 -> 安全审查 */
export const Config = Schema.object({
  gateEnabled: Schema.boolean().default(DEFAULT_CONFIG.gateEnabled)
    .description('启用安装闸门：Agent 调 plugin_manager 安装插件前，必须先扫描同一目标'),
  gateTtlMinutes: Schema.number().min(CONFIG_LIMITS.gateTtlMinutes.min).max(CONFIG_LIMITS.gateTtlMinutes.max).default(DEFAULT_CONFIG.gateTtlMinutes)
    .description('安装通行证有效期（分钟）'),
  auditDeps: Schema.boolean().default(DEFAULT_CONFIG.auditDeps)
    .description('默认查询依赖已知漏洞（只查能确定版本的依赖）'),
  showInjectionText: Schema.boolean().default(DEFAULT_CONFIG.showInjectionText)
    .description('默认在报告/JSON 里回显命中的注入原文'),
  maxFiles: Schema.number().min(CONFIG_LIMITS.maxFiles.min).max(CONFIG_LIMITS.maxFiles.max).default(DEFAULT_CONFIG.maxFiles)
    .description('默认最多扫描文件数'),
  keepScans: Schema.number().min(CONFIG_LIMITS.keepScans.min).max(CONFIG_LIMITS.keepScans.max).default(DEFAULT_CONFIG.keepScans)
    .description('审查台保留多少份扫描历史'),
  workerThreads: Schema.number().min(CONFIG_LIMITS.workerThreads.min).max(CONFIG_LIMITS.workerThreads.max).default(DEFAULT_CONFIG.workerThreads)
    .description('扫描线程数（1 表示主线程扫描）'),
  allowDomains: Schema.string().default(DEFAULT_CONFIG.allowDomains)
    .description('默认临时可信域，逗号分隔（只影响单次扫描）'),
});

function viewUrlFor(origin, scanId) {
  if (!origin) return null;
  return origin + '/local-secaudit/view#scan=' + encodeURIComponent(scanId);
}

export function apply(ctx, config) {
  const settings = normalizeConfig(config);
  let webOrigin = String(process.env.DSH_WEB_URL || '').replace(/\/+$/, '');

  const tool = {
    name: 'secaudit_scan',
    description: [
      '安全审查一个插件/仓库/npm 包，产出可解释的中文结论：来路、代码证据、组合风险、供应链、五问五答与风险分级。',
      '只读静态扫描：不安装、不 require、不执行被审代码；远程源码下载到临时目录扫完即删。',
      'target 支持：本地目录（绝对/相对）、已安装插件名（如 @ugoiaxnuhc/dsh-plugin-secaudit、dsh-whale-widget）、GitHub 仓库（owner/repo 或 URL，可带 /tree/<ref>/<subdir>）、npm 包（name、name@version、npm:name）。',
      '默认返回不超过 25 行的短摘要；full=true 返回完整 markdown；json=true 返回精简 JSON（判定、计数、五问五答、前 50 条发现、报告路径），jsonFull=true 返回完整 schema v2 JSON。完整报告与完整 JSON 会写到 ~/secaudit-reports。',
      'decision：blocked=先别装，把原因告诉主人并等待明确确认；needs-approval=没读完整源码不能放行；allowed-by-allowlist=人工白名单放行；warn=有警告但不拦截；allowed=可以继续。工具不会自己放行，也不写 allowlist。',
      '安装闸门：install 类工具调用前必须对同一目标扫描过，通行证落盘、绑定内容哈希、用一次作废。只拦工具调用，不拦 GUI/CLI 安装。',
    ].join(' '),
    parameters: {
      type: 'object',
      properties: {
        target: { type: 'string', description: '本地目录、已安装插件名、GitHub 仓库（owner/repo 或 URL）或 npm 包名（可带 @version）' },
        deep: { type: 'boolean', description: '远程目标是否下载源码静态扫描，默认 true；false 只查来路与元数据（结论会降级）' },
        ref: { type: 'string', description: 'GitHub 分支/标签，或 npm 版本；默认仓库默认分支 / latest' },
        profile: { type: 'string', description: '按已安装插件名审查时指定 profile，默认当前 profile' },
        maxFiles: { type: 'integer', description: '最多扫描多少个文件，默认取插件设置（6000，上限 20000）' },
        skip: { type: 'string', description: '额外跳过的目录名，逗号分隔（例如 vendor,tmp）' },
        allowDomains: { type: 'string', description: '临时视为可信的域名，逗号分隔（只影响本次扫描）' },
        showInjectionText: { type: 'boolean', description: '在报告里回显命中的注入原文，默认取插件设置（关）' },
        auditDeps: { type: 'boolean', description: '是否查依赖已知漏洞，默认取插件设置（开）；只查能确定版本的依赖' },
        full: { type: 'boolean', description: '返回完整 markdown 报告，默认返回短摘要' },
        json: { type: 'boolean', description: '以精简 JSON 返回结构化结果（含前 50 条发现；完整数据见 reportJsonPath）' },
        jsonFull: { type: 'boolean', description: '以 JSON 返回旧版完整结构（全量 findings、domains、notes 等）；优先于 json' },
        summary: { type: 'boolean', description: '兼容旧参数：返回短摘要（现在这是默认行为）' },
      },
      required: ['target'],
      additionalProperties: false,
    },
    output: {
      schema: { type: 'object', additionalProperties: true },
      render: (args, value) => {
        if (args && args.jsonFull) {
          const plain = { ...value };
          delete plain.markdown;
          return [{ type: 'text', text: JSON.stringify(plain, null, 2) }];
        }
        if (args && args.json) {
          return [{ type: 'text', text: JSON.stringify(jsonSummary(value), null, 2) }];
        }
        if (args && args.full) {
          return [{ type: 'text', text: String((value && value.markdown) || renderSummary(value)) }];
        }
        return [{ type: 'text', text: renderSummary(value) }];
      },
    },
    timeoutMs: 240000,
    isConcurrencySafe: () => true,
    async execute(args) {
      const result = await audit(args && args.target, {
        ...args,
        config: settings,
        full: Boolean(args && args.full),
        viewUrlFor: (scanId) => viewUrlFor(webOrigin, scanId),
      });
      if (args && args.full) return result;
      return result;
    },
    presentCall(args) {
      const target = String((args && args.target) || '');
      return {
        card: 'generic',
        kind: 'read',
        title: '安全审查：' + (target.length > 80 ? target.slice(0, 77) + '…' : target),
      };
    },
  };

  ctx.effect(() => ctx.tools.register(tool), 'secaudit: tool');

  if (settings.gateEnabled) {
    try {
      ctx.effect(() => ctx.tools.guard(gateCheck), 'secaudit: install gate');
    } catch (error) {
      ctx.logger?.warn?.('[secaudit] 安装闸门未启用：' + String(error && error.message ? error.message : error));
    }
  }

  ctx.inject(['webServer'], (webCtx) => {
    const entry = ctx.fiber && ctx.fiber.entry;
    const saveConfig = async (patch) => {
      const editor = typeof ctx.get === 'function' ? ctx.get('configEditor') : undefined;
      if (entry === undefined || !editor) throw new Error('config-editor-unavailable');
      await Promise.race([
        editor.edit(entry, (current) => ({ ...current, ...patch })),
        new Promise((resolve, reject) => setTimeout(() => reject(new Error('config-timeout')), 8000)),
      ]);
    };
    try {
      const routes = registerRoutes(webCtx, { ctx, settings, saveConfig, runAudit: audit });
      webOrigin = routes.webOrigin || webOrigin;
    } catch (error) {
      ctx.logger?.warn?.('[secaudit] 审查台路由注册失败：' + String(error && error.message ? error.message : error));
    }
  });
}

export { ENGINE_VERSION };
