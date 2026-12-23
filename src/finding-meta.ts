/**
 * 非正则类信号（组合、二进制、压缩包、覆盖问题）的展示元信息。
 */
import { RULE_MAP, STRUCTURAL_RULES } from './rules.js';
import { SEVERITY_LABEL } from './const.js';
import type { Severity } from './schema.js';

interface FindingMeta {
  family: string;
  severity: Severity;
  title: string;
  detail: string;
  remediation: string;
}

export interface SignalDescription {
  title: string;
  detail: string;
  remediation: string;
  family: string;
}

export const FINDING_META: Record<string, FindingMeta> = {
  'text.hidden-chars': { family: 'injection', severity: 'medium', title: '含不可见/双向控制字符', detail: '可能用于隐藏内容或伪造代码显示（Trojan Source）。', remediation: '在编辑器里打开对应行核对。' },
  'credential.env-committed': { family: 'credential', severity: 'high', title: '提交了环境变量文件', detail: '真实 .env 通常含可直接使用的密钥；报告不展示内容。', remediation: '确认是否真实密钥；是就立即轮换并删除。' },
  'config.env-example': { family: 'supply', severity: 'info', title: '示例环境变量文件', detail: '通常是空模板，不含真实密钥。', remediation: '确认里面没有真值。' },
  'scan.error': { family: 'coverage', severity: 'medium', title: '文件分析失败', detail: '该文件没有完整分析，结论可能有缺口。', remediation: '手动打开该文件核对。' },
  'archive.contents': { family: 'obfuscation', severity: 'info', title: '压缩包内容未解压', detail: '只列出条目，没有执行或解压。', remediation: '需要时手动解压核对。' },
  'archive.nested-executable': { family: 'obfuscation', severity: 'high', title: '压缩包里含可执行文件/脚本', detail: '嵌套的可执行内容无法静态审查。', remediation: '解压后逐个核对来源与哈希。' },
  'archive.scripts': { family: 'obfuscation', severity: 'info', title: '压缩包里含脚本（仅记录）', detail: '脚本在解压/安装后才可能执行；只列出条目，不算直接风险。', remediation: '需要时解压核对。' },
  'exec.dynamic-args': { family: 'exec', severity: 'low', title: '动态参数传给命令', detail: '命令本身写死，参数来自变量或表达式；风险低于动态命令，但仍要确认参数来源。', remediation: '确认参数是否受外部输入控制，必要时做白名单校验。' },
  'network.dynamic-endpoint-config': { family: 'network', severity: 'info', title: '网络目标来自配置变量', detail: 'URL 来自 config/options/env 等配置对象，属于配置驱动；实际目标取决于配置内容。', remediation: '确认配置来源可信，不要把用户输入直接拼进去。' },
  'network.dynamic-endpoint-local': { family: 'network', severity: 'info', title: '请求本机/同源地址', detail: '目标来自 location.origin/host 等页面自身地址，属于同源访问。', remediation: '确认只访问宿主自己的接口。' },
  'network.dynamic-endpoint-var': { family: 'network', severity: 'low', title: '网络目标来自普通变量', detail: '目标来自局部变量或函数返回值，静态无法确定具体地址，按低风险记录。', remediation: '确认变量来源与访问白名单。' },
  'credential.private-key-var': { family: 'credential', severity: 'info', title: '出现私钥变量名', detail: '只命中变量名/配置键，不等于读取了私钥内容。', remediation: '确认是否真的读取私钥文件。' },
  'credential.global-input': { family: 'credential', severity: 'info', title: '使用全局输入/模拟输入能力', detail: 'globalShortcut/robotjs 可以监听热键或模拟键鼠输入。', remediation: '确认只在用户显式操作时使用。' },
  'credential.screen-share': { family: 'credential', severity: 'medium', title: '网页端屏幕共享', detail: 'getDisplayMedia 需要用户授权，和桌面截屏相比风险较低。', remediation: '确认只在用户触发时调用。' },
  'archive.encrypted': { family: 'obfuscation', severity: 'medium', title: '压缩包含加密条目', detail: '加密内容无法审查。', remediation: '要求作者提供明文或说明密码用途。' },
  'archive.huge': { family: 'obfuscation', severity: 'high', title: '压缩包解压体积异常偏大', detail: '声明/解压后的体积远超输入，可能是解压炸弹，完整内容未审查。', remediation: '不要直接解压；确认来源并在隔离环境限制资源后核对。' },
  'archive.path-traversal': { family: 'obfuscation', severity: 'high', title: '压缩包含路径穿越条目', detail: '解压时可能写到目录外。', remediation: '拒绝；这是典型的恶意压缩包手法。' },
  'binary.native': { family: 'obfuscation', severity: 'low', title: '原生二进制（无法静态审查）', detail: '原生扩展/可执行文件无法通过读代码判断行为；未签名或加壳时会升到 medium。', remediation: '核对来源、签名和哈希；必要时沙箱运行。' },
  'binary.compiled': { family: 'obfuscation', severity: 'medium', title: '编译产物', detail: '编译/压缩产物读不出逻辑。', remediation: '对照源码仓库。' },
  'binary.packed': { family: 'obfuscation', severity: 'medium', title: '二进制被加壳/打包', detail: '加壳通常用于隐藏真实逻辑，但不少正常工具也会加壳。', remediation: '核对来源和哈希；必要时沙箱分析。' },
  'binary.unknown': { family: 'obfuscation', severity: 'low', title: '未知二进制', detail: '不是可识别格式，内容未分析。', remediation: '确认文件用途。' },
  'obf.minified': { family: 'obfuscation', severity: 'low', title: '构建产物/压缩代码', detail: '打包后的代码无法逐行阅读。', remediation: '对照源码与构建流程。' },
  'supply.manifest-invalid': { family: 'supply', severity: 'medium', title: 'package.json 解析失败', detail: '清单不是合法 JSON，安装行为可能不可预期。', remediation: '确认文件是否被改坏。' },
  'supply.bin': { family: 'supply', severity: 'medium', title: '会把命令装进 PATH', detail: 'bin 会生成可执行入口。', remediation: '确认这些命令的用途。' },
  'supply.risky-deps': { family: 'supply', severity: 'high', title: '依赖不是从 npm registry 按版本安装', detail: 'git / http / file 依赖的来源和内容不受 registry 完整性保护。', remediation: '改为固定版本 + lockfile。' },
  'supply.deprecated': { family: 'supply', severity: 'high', title: '包已被标记 deprecated', detail: '作者已不推荐使用，通常不再修安全问题。', remediation: '找替代品。' },
  'supply.engines': { family: 'supply', severity: 'low', title: '声明的 Node 版本过低', detail: '旧版本 Node 可能缺少安全修复。', remediation: '升级运行环境或换包。' },
  'supply.lock-nonregistry': { family: 'supply', severity: 'high', title: '锁文件里有非 registry 依赖', detail: '依赖内容来自 git/http/file，哈希和来源都不受 registry 保护。', remediation: '核对来源；改用正式发布版本。' },
  'supply.lock-install-scripts': { family: 'supply', severity: 'medium', title: '依赖会在安装时执行构建脚本', detail: '依赖的 postinstall 也会执行任意代码。', remediation: '逐个确认，必要时 --ignore-scripts。' },
  'supply.lock-missing-integrity': { family: 'supply', severity: 'low', title: '部分依赖缺少 integrity', detail: '无法校验下载内容是否被篡改。', remediation: '重新生成 lockfile。' },
  'supply.no-lockfile': { family: 'supply', severity: 'low', title: '有依赖但没有 lockfile', detail: '每次安装可能拿到不同版本。', remediation: '提交 lockfile。' },
  'supply.hook-and-code': { family: 'supply', severity: 'high', title: '安装钩子 + 高危代码同时存在', detail: '安装阶段会自动执行代码，而代码里已有高危信号。', remediation: '安装前必须看清钩子执行的脚本。' },
  'egress.unknown-domains': { family: 'egress', severity: 'medium', title: '代码里出现非可信域名', detail: '这些域名不在默认可信清单里，需要确认归属。', remediation: '确认是官方 API；不是就断网测试或换实现。' },
  'egress.credential-exfil': { family: 'egress', severity: 'critical', title: '同一模块既读凭据又向非可信域联网', detail: '这是数据外传的典型组合，务必逐行确认。', remediation: '拒绝安装；把证据发给作者并等待解释。' },
  'egress.sensitive-egress': { family: 'egress', severity: 'high', title: '同一模块读敏感数据并向非可信域联网', detail: '不一定恶意，但需要确认发出去的是什么。', remediation: '确认字段；不是业务必需就不要装。' },
  'egress.credential-and-endpoint': { family: 'egress', severity: 'medium', title: '读凭据且出现非可信地址', detail: '地址可能只是配置项，但风险叠加。', remediation: '确认地址是否会被实际请求。' },
  'egress.cross-file-exfil': { family: 'egress', severity: 'high', title: '不同文件分别读凭据和向非可信域联网', detail: '拆到多个文件也可能是外传链路。', remediation: '看模块间调用关系，整体判断。' },
  'obfuscation.eval-combo': { family: 'obfuscation', severity: 'high', title: '混淆编码 + 动态执行组合', detail: '先解码再 eval/加载，是常见的隐藏载荷写法。', remediation: '还原内容后再判断。' },
  'dsh.write-and-egress': { family: 'dsh', severity: 'high', title: '写 DSH 目录 + 非可信外联', detail: '既能改宿主状态又能把数据发出去。', remediation: '拒绝；逐行核对。' },
};

const HOOK_TITLE: Record<string, string> = {
  preinstall: 'preinstall 会在安装前执行命令',
  install: 'install 会在安装时执行命令',
  postinstall: 'postinstall 会在安装后执行命令',
  prepare: 'prepare 会在安装/发布时执行命令',
  prepack: 'prepack 会在打包前执行命令',
  postpack: 'postpack 会在打包后执行命令',
  prepublish: 'prepublish 会在发布前执行命令',
  prepublishOnly: 'prepublishOnly 会在发布前执行命令',
  postpublish: 'postpublish 会在发布后执行命令',
  preuninstall: 'preuninstall 会在卸载前执行命令',
  uninstall: 'uninstall 会在卸载时执行命令',
  postuninstall: 'postuninstall 会在卸载后执行命令',
};

export function describeSignal(ruleId: string, signal?: { family?: string } | null): SignalDescription {
  const rule = RULE_MAP.get(ruleId);
  if (rule) {
    return { title: rule.title, detail: rule.detail, remediation: rule.remediation, family: rule.family };
  }
  const structural = STRUCTURAL_RULES[ruleId];
  if (structural) {
    return { title: structural.title, detail: structural.detail, remediation: structural.remediation, family: structural.family };
  }
  const meta = FINDING_META[ruleId];
  if (meta) {
    return { title: meta.title, detail: meta.detail, remediation: meta.remediation, family: meta.family };
  }
  if (ruleId.startsWith('supply.hook-')) {
    const hook = ruleId.slice('supply.hook-'.length);
    return {
      title: HOOK_TITLE[hook] || ('安装/发布钩子会执行命令：' + hook),
      detail: 'npm 安装/发布阶段会自动执行这条命令。',
      remediation: '看清命令在做什么；必要时用 --ignore-scripts 安装。',
      family: 'supply',
    };
  }
  return {
    title: ruleId,
    detail: signal && signal.family ? '类别：' + signal.family : '',
    remediation: '',
    family: signal && signal.family ? signal.family : 'other',
  };
}

export function severityLabel(severity: string): string {
  const labels: Record<string, string> = SEVERITY_LABEL;
  return labels[severity] || severity;
}
