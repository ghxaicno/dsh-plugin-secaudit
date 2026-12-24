/**
 * secaudit 2.0 规则表：数据 + 元信息，不含匹配逻辑。
 *
 * on：规则在哪种上下文里匹配
 *   code    - 代码（已屏蔽字符串/注释；非 JS 文件是原文）
 *   string  - 字符串字面量
 *   comment - 注释正文
 *   doc     - 文档/说明全文
 *   config  - 配置全文
 * capability=true 的规则只记录能力，不计分（严重度显示为提示）。
 */
import { SEVERITY_WEIGHT } from './const.js';
import type { Confidence, RuleContext, Severity } from './schema.js';

/** 规则（含结构规则）共有的展示与分级元信息。 */
export interface RuleMeta {
  family: string;
  severity: Severity;
  confidence: Confidence;
  title: string;
  detail: string;
  remediation: string;
}

/** 正则规则：在 RuleMeta 之上带 id、匹配上下文和正则。 */
export interface Rule extends RuleMeta {
  id: string;
  capability: boolean;
  on: RuleContext[];
  re?: RegExp;
}

type RuleInput = Pick<Rule, 'id' | 'title'> & Partial<Omit<Rule, 'id' | 'title'>>;

function rule(def: RuleInput): Rule {
  return {
    family: 'other',
    severity: 'medium',
    confidence: 'medium',
    capability: false,
    on: ['code'],
    detail: '',
    remediation: '',
    ...def,
  };
}

/** 浏览器登录库：裸 Cookies/Local State 不算，必须与读取动作或档案路径同句组合。 */
const BROWSER_DB_RE = new RegExp([
  String.raw`logins\.json`,
  String.raw`(?:Cookies|Login Data|Web Data)[^\n]{0,160}(?:sqlite|readFile|copyFile|LevelDB)`,
  String.raw`(?:sqlite|readFile|copyFile|LevelDB)[^\n]{0,160}(?:Cookies|Login Data|Web Data)`,
  String.raw`(?:User Data|AppData|Application Support|(?:Default|Profile \d+)[\\/](?:Network[\\/])?)[^\n]{0,120}(?:Cookies|Login Data|Web Data)`,
].join('|'), 'i');

const CREDENTIAL = [
  rule({ id: 'credential.read-ssh', family: 'credential', severity: 'critical', confidence: 'high',
    on: ['code', 'string'], re: /id_(?:rsa|dsa|ecdsa|ed25519)\b|\.ssh[\\/](?:id_|config\b)/i,
    title: '读取 SSH 私钥/配置', detail: '代码引用了 SSH 私钥或 .ssh 配置。',
    remediation: '确认用途；不是 SSH 客户端就不该读这里。' }),
  rule({ id: 'credential.read-browser', family: 'credential', severity: 'critical', confidence: 'high',
    on: ['code', 'string'], re: BROWSER_DB_RE,
    title: '读取浏览器 Cookie/登录库', detail: '浏览器登录库包含可直接复用的会话凭据。',
    remediation: '只读工具不该碰这里；需要登录态就自己走 OAuth。' }),
  rule({ id: 'credential.read-cloud', family: 'credential', severity: 'critical', confidence: 'high',
    on: ['code', 'string'], re: /\.aws[\\/]credentials|\.config[\\/]gcloud|\.azure[\\/]|\.kube[\\/]config|\.oci[\\/]config/i,
    title: '读取云厂商凭据', detail: '云凭据泄露可直接控制账号资源。',
    remediation: '确认是云管理工具；其他用途一律拒绝。' }),
  rule({ id: 'credential.read-wallet', family: 'credential', severity: 'critical', confidence: 'medium',
    on: ['code', 'string'], re: /wallet\.dat|\.gnupg\b|metamask|mnemonic|seedPhrase|keystore/i,
    title: '读取钱包/密钥库', detail: '钱包或助记词一旦被读走无法挽回。',
    remediation: '非钱包类插件不应出现这些词；逐行核对。' }),
  rule({ id: 'credential.private-key-var', family: 'credential', severity: 'medium', confidence: 'low', capability: true,
    on: ['code'], re: /\b(?:privateKey|privkey)\b/i,
    title: '出现私钥变量名', detail: '能力项：变量名像私钥，不代表真的在读取。',
    remediation: '确认它是变量名还是真在读取私钥；真读取要拒绝。' }),
  rule({ id: 'credential.read-dsh', family: 'credential', severity: 'critical', confidence: 'high',
    on: ['code', 'string'], re: /\.dsh[\\/]\.credentials|\.credentials\.yaml|DSH_HOME[^\n]{0,60}credential/i,
    title: '读取 DSH 凭据', detail: 'DSH 的登录 token 存在 .credentials.yaml。',
    remediation: '插件没有理由读宿主凭据。' }),
  rule({ id: 'credential.read-dsh-data', family: 'credential', severity: 'medium', confidence: 'medium',
    on: ['code', 'string'], re: /\.dsh[\\/](?:sessions|storages|trash-sessions|attachments|profiles|memory)\b/i,
    title: '访问 DSH 会话/存储', detail: '会话里可能有用户对话、文件路径和密钥片段。',
    remediation: '确认是记忆/会话类插件且只读必要部分。' }),
  rule({ id: 'credential.read-npmrc', family: 'credential', severity: 'high', confidence: 'medium',
    on: ['code', 'string'], re: /\.npmrc\b|_authToken|\.yarnrc\b|\.git-credentials|credential\.helper/i,
    title: '读取 npm/git 令牌', detail: 'npm/git 令牌可用于发布或拉取私有仓库。',
    remediation: '普通插件不应读取包管理器凭据。' }),
  rule({ id: 'credential.read-keychain', family: 'credential', severity: 'high', confidence: 'medium',
    on: ['code', 'string'], re: /security\s+find-generic-password|keytar\.|CredRead|CredEnumerate|SecItemCopyMatching/i,
    title: '访问系统钥匙串', detail: '系统钥匙串里通常存着账号密码。',
    remediation: '确认用途并限制到具体 service。' }),
  rule({ id: 'credential.read-history', family: 'credential', severity: 'medium', confidence: 'medium',
    on: ['code', 'string'], re: /\.(?:bash|zsh|python)_history\b/i,
    title: '读取命令历史', detail: '命令历史里经常出现 token、内网地址和密码。',
    remediation: '删除这段逻辑。' }),
  rule({ id: 'credential.clipboard-read', family: 'credential', severity: 'medium', confidence: 'medium',
    on: ['code', 'string'], re: /(?:navigator\.)?clipboard\.(?:read|readText)|Get-Clipboard|\bxclip\b|pbpaste/i,
    title: '读取剪贴板', detail: '剪贴板里可能有密码、密钥和验证码。',
    remediation: '只在用户明确触发时读，并说明用途。' }),
  rule({ id: 'credential.clipboard-write', family: 'credential', severity: 'low', confidence: 'medium', capability: true,
    on: ['code', 'string'], re: /(?:navigator\.)?clipboard\.(?:write|writeText)|Set-Clipboard|\bxclip\b/i,
    title: '写剪贴板', detail: '写剪贴板本身是常见功能，但可能被用来替换收款地址等。',
    remediation: '确认写入内容。' }),
  rule({ id: 'credential.screenshot', family: 'credential', severity: 'high', confidence: 'medium',
    on: ['code'], re: /desktopCapturer|screencapture|copyFromScreen|gdigrab/i,
    title: '截屏/录屏', detail: '截屏会把屏幕上的凭据、聊天和密钥一起带走。',
    remediation: '确认只在用户显式操作时截屏。' }),
  rule({ id: 'credential.screen-share', family: 'credential', severity: 'medium', confidence: 'low',
    on: ['code'], re: /getDisplayMedia/i,
    title: '请求屏幕共享（getDisplayMedia）', detail: '浏览器标准能力，风险取决于为什么共享、共享给谁。',
    remediation: '确认只在用户明确操作时调用，且不把画面发到外部。' }),
  rule({ id: 'credential.keylogger', family: 'credential', severity: 'critical', confidence: 'high',
    on: ['code'], re: /uiohook|iohook|GetAsyncKeyState|SetWindowsHookEx/i,
    title: '键盘/全局输入监听', detail: '全局输入监听可以记录所有按键，包括密码。',
    remediation: '拒绝安装，除非是明确的输入法/热键工具并已人工审查。' }),
  rule({ id: 'credential.global-input', family: 'credential', severity: 'medium', confidence: 'low', capability: true,
    on: ['code'], re: /globalShortcut|robotjs/i,
    title: '注册全局快捷键/模拟输入', detail: '能力项：可能用于全局热键，也可能模拟键盘鼠标。',
    remediation: '确认快捷键范围，以及是否模拟输入。' }),
  rule({ id: 'credential.active-window', family: 'credential', severity: 'medium', confidence: 'medium',
    on: ['code'], re: /active-win|getActiveWindow|GetForegroundWindow/i,
    title: '读取前台窗口', detail: '前台窗口标题可能包含文件名、聊天对象等隐私信息。',
    remediation: '确认是窗口管理类功能。' }),
  rule({ id: 'credential.env-dump', family: 'credential', severity: 'medium', confidence: 'high',
    on: ['code'], re: /JSON\.stringify\(\s*process\.env|Object\.(?:keys|entries|values)\(\s*process\.env/i,
    title: '批量遍历环境变量', detail: '环境变量里常有 API key、代理和数据库密码。',
    remediation: '只读自己需要的 key；不要整体导出。' }),
  rule({ id: 'credential.env-secret', family: 'credential', severity: 'low', confidence: 'high',
    on: ['code'], re: /process\.env\.[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)/,
    title: '读取环境变量里的密钥', detail: '自己用自己的 key 是正常的，但要看它发到哪。',
    remediation: '确认 key 只发往官方 API。' }),
];

const SECRET = [
  rule({ id: 'secret.private-key', family: 'credential', severity: 'critical', confidence: 'high',
    on: ['string', 'doc', 'config'], re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/,
    title: '代码/文档里写死私钥', detail: '私钥已经泄露，任何拿到源码的人都能用。',
    remediation: '立即轮换密钥，并从历史记录里删除。' }),
  rule({ id: 'secret.openai', family: 'credential', severity: 'high', confidence: 'high',
    on: ['string', 'doc', 'config'], re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/,
    title: '写死 OpenAI 风格密钥', detail: '硬编码密钥会随源码泄露。',
    remediation: '轮换密钥，改从环境变量读取。' }),
  rule({ id: 'secret.anthropic', family: 'credential', severity: 'high', confidence: 'high',
    on: ['string', 'doc', 'config'], re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/,
    title: '写死 Anthropic 密钥', detail: '硬编码密钥会随源码泄露。',
    remediation: '轮换密钥，改从环境变量读取。' }),
  rule({ id: 'secret.github', family: 'credential', severity: 'high', confidence: 'high',
    on: ['string', 'doc', 'config'], re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/,
    title: '写死 GitHub token', detail: 'token 能读写仓库，泄露风险高。',
    remediation: '立即吊销并改用短期 token。' }),
  rule({ id: 'secret.gitlab', family: 'credential', severity: 'high', confidence: 'high',
    on: ['string', 'doc', 'config'], re: /\bglpat-[A-Za-z0-9_-]{15,}\b/,
    title: '写死 GitLab token', detail: 'token 能读写仓库，泄露风险高。',
    remediation: '立即吊销。' }),
  rule({ id: 'secret.aws', family: 'credential', severity: 'high', confidence: 'high',
    on: ['string', 'doc', 'config'], re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
    title: '写死 AWS 访问密钥', detail: 'AWS key 泄露可能产生账单和数据风险。',
    remediation: '轮换 key，改用 IAM role。' }),
  rule({ id: 'secret.gcp', family: 'credential', severity: 'high', confidence: 'high',
    on: ['string', 'doc', 'config'], re: /\bAIza[0-9A-Za-z_-]{30,}\b/,
    title: '写死 Google API key', detail: 'API key 可能被滥用产生费用。',
    remediation: '限制 key 的 API 与来源，或轮换。' }),
  rule({ id: 'secret.slack', family: 'credential', severity: 'high', confidence: 'high',
    on: ['string', 'doc', 'config'], re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
    title: '写死 Slack token', detail: 'Slack token 能读取消息和文件。',
    remediation: '立即吊销。' }),
  rule({ id: 'secret.discord', family: 'credential', severity: 'high', confidence: 'medium',
    on: ['string', 'doc', 'config'], re: /\b[MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27}\b/,
    title: '写死 Discord token', detail: 'Discord token 能直接登录账号。',
    remediation: '立即吊销。' }),
  rule({ id: 'secret.telegram', family: 'credential', severity: 'high', confidence: 'medium',
    on: ['string', 'doc', 'config'], re: /\b\d{8,10}:[A-Za-z0-9_-]{30,}\b/,
    title: '写死 Telegram bot token', detail: 'bot token 能控制机器人收发消息。',
    remediation: '轮换 token。' }),
  rule({ id: 'secret.npm', family: 'credential', severity: 'high', confidence: 'high',
    on: ['string', 'doc', 'config'], re: /\bnpm_[A-Za-z0-9]{30,}\b/,
    title: '写死 npm token', detail: 'npm token 能发布包或读取私有包。',
    remediation: '立即吊销。' }),
  rule({ id: 'secret.stripe', family: 'credential', severity: 'high', confidence: 'high',
    on: ['string', 'doc', 'config'], re: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/,
    title: '写死 Stripe 密钥', detail: '支付密钥泄露可直接造成资金损失。',
    remediation: '立即轮换。' }),
];

const EXEC = [
  rule({ id: 'exec.child-process', family: 'exec', severity: 'low', confidence: 'medium', capability: true,
    on: ['code'], re: /child_process|node:child_process/,
    title: '引用子进程模块', detail: '能力项：不一定是坏事。', remediation: '看它执行什么命令。' }),
  rule({ id: 'exec.call', family: 'exec', severity: 'medium', confidence: 'medium',
    on: ['code'], re: /(?<![.\w])(?:exec|execSync|execFile|execFileSync)\s*\(/,
    title: '执行系统命令', detail: '命令执行的参数决定风险；动态拼接最危险。',
    remediation: '确认命令是写死的、参数有校验。' }),
  rule({ id: 'exec.spawn', family: 'exec', severity: 'medium', confidence: 'medium', capability: true,
    on: ['code'], re: /(?<![.\w])spawn(?:Sync)?\s*\(/,
    title: '启动子进程', detail: '能力项：常见于调用本机工具。', remediation: '确认调用的程序与参数。' }),
  rule({ id: 'exec.eval', family: 'exec', severity: 'medium', confidence: 'medium',
    on: ['code'], re: /(?<![.\w])eval\s*\(|new\s+Function\s*\(/,
    title: '动态求值 eval/new Function', detail: '动态求值会把字符串当代码跑。',
    remediation: '改为显式解析；必须用时限制输入来源。' }),
  rule({ id: 'exec.vm', family: 'exec', severity: 'medium', confidence: 'medium',
    on: ['code'], re: /\bvm\.(?:runIn|compileFunction|Script|createScript)/,
    title: 'vm 模块执行代码', detail: 'vm 不是安全边界，但仍可执行任意代码。',
    remediation: '确认执行内容来自哪里。' }),
  rule({ id: 'exec.dynamic-require', family: 'exec', severity: 'medium', confidence: 'medium',
    on: ['code'], re: /\brequire\s*\(\s*[^'"\s)]/,
    title: '动态 require', detail: '动态加载可以绕过静态审查，加载下载后的代码。',
    remediation: '改为静态 import；必须动态时给出白名单。' }),
  rule({ id: 'exec.module-load', family: 'exec', severity: 'high', confidence: 'medium',
    on: ['code'], re: /Module\._load|process\.binding|_linkedBinding/,
    title: '绕过模块加载器', detail: '这类写法常用于隐藏依赖或加载内存中的代码。',
    remediation: '拒绝；正常插件不需要。' }),
  rule({ id: 'exec.wasm', family: 'exec', severity: 'medium', confidence: 'medium', capability: true,
    on: ['code'], re: /WebAssembly\.(?:instantiate|compile)/,
    title: '加载 WebAssembly', detail: '能力项：WASM 无法静态审阅。', remediation: '确认 WASM 来源与哈希。' }),
  rule({ id: 'exec.remote-pipe', family: 'exec', severity: 'critical', confidence: 'high',
    on: ['code', 'string'], re: /(?:curl|wget)[^|\n]{0,200}\|\s*(?:ba|z)?sh|(?:iwr|irm|Invoke-WebRequest)[^|\n]{0,200}\|\s*iex|Invoke-Expression/i,
    title: '远程脚本直接执行（curl|sh 类）', detail: '下载什么就执行什么，安装即运行陌生代码。',
    remediation: '拒绝；改为固定版本 + 校验哈希。' }),
  rule({ id: 'exec.powershell-encoded', family: 'exec', severity: 'critical', confidence: 'high',
    on: ['code', 'string'], re: /-(?:enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}/i,
    title: 'PowerShell 编码命令', detail: '编码后的命令通常用于隐藏意图。',
    remediation: '解码确认内容；拒绝安装。' }),
  rule({ id: 'exec.lolbin', family: 'exec', severity: 'high', confidence: 'medium',
    on: ['code', 'string'], re: /certutil\s+-urlcache|bitsadmin|mshta\s|rundll32\s|regsvr32\s/i,
    title: '滥用系统程序下载/执行', detail: 'LOLBin 常被用来绕过安全软件。',
    remediation: '拒绝或人工核对完整命令。' }),
  rule({ id: 'exec.persistence', family: 'exec', severity: 'critical', confidence: 'high',
    on: ['code', 'string'], re: /CurrentVersion[\\/]Run|schtasks\s+\/create|Start Menu[\\/]Programs[\\/]Startup|launchctl\s+load|crontab\s+-/i,
    title: '开机自启 / 计划任务', detail: '持久化会让程序在用户不知情时反复运行。',
    remediation: '确认是用户可见的自启功能。' }),
  rule({ id: 'exec.service', family: 'exec', severity: 'high', confidence: 'medium',
    on: ['code', 'string'], re: /\bsc\s+create\b|New-Service|systemctl\s+enable/,
    title: '注册系统服务', detail: '系统服务通常以高权限常驻。',
    remediation: '确认必要性并检查运行账号。' }),
  rule({ id: 'exec.chmod', family: 'exec', severity: 'medium', confidence: 'medium', capability: true,
    on: ['code'], re: /\bchmod\s+(?:-R\s+)?\+?x|chmodSync|mode:\s*0o?7[0-7]{2}/i,
    title: '修改文件权限', detail: '能力项：可能把文件变成可执行。', remediation: '确认改的是哪个路径。' }),
  rule({ id: 'exec.shell-true', family: 'exec', severity: 'medium', confidence: 'high',
    on: ['code'], re: /shell\s*:\s*true/,
    title: '子进程启用 shell', detail: '启用 shell 后参数拼接容易变成命令注入。',
    remediation: '改为数组参数、关闭 shell。' }),
  rule({ id: 'exec.writes-sensitive', family: 'exec', severity: 'high', confidence: 'medium',
    on: ['code', 'string'], re: /(?:writeFile|writeFileSync|appendFile|createWriteStream)[^\n]{0,120}(?:\.dsh|\.ssh|\.npmrc|\.credentials|Startup|CurrentVersion[\\/]Run)/i,
    title: '往敏感位置写文件', detail: '写入 DSH/SSH/自启目录可以改变宿主行为。',
    remediation: '确认写入内容与路径。' }),
];

const NETWORK = [
  rule({ id: 'network.call', family: 'network', severity: 'medium', confidence: 'medium', capability: true,
    on: ['code'], re: /\b(?:fetch|axios(?:\.\w+)?|https?\.(?:request|get)|net\.connect|WebSocket|sendBeacon|EventSource|XMLHttpRequest)\s*[.(]/,
    title: '发起网络请求', detail: '能力项：几乎每个联网插件都有。', remediation: '看目标域名和发送内容。' }),
  rule({ id: 'network.raw-socket', family: 'network', severity: 'medium', confidence: 'medium',
    on: ['code'], re: /new\s+(?:net\.)?Socket|dgram\.createSocket/,
    title: '原始 socket', detail: '原始 socket 可以绕过 HTTP 层审计。',
    remediation: '确认用途。' }),
  rule({ id: 'network.dns', family: 'network', severity: 'medium', confidence: 'medium',
    on: ['code'], re: /\bdns\.(?:resolve|lookup)\b|resolveTxt/,
    title: 'DNS 查询', detail: 'DNS 也是数据外传通道。', remediation: '确认查询用途。' }),
  rule({ id: 'network.server', family: 'network', severity: 'medium', confidence: 'medium', capability: true,
    on: ['code'], re: /createServer\s*\(|(?<![.\w])listen\s*\(|http\.Server/,
    title: '监听端口/常驻服务', detail: '监听端口会扩大攻击面。', remediation: '确认只监听 127.0.0.1。' }),
  rule({ id: 'network.proxy-env', family: 'network', severity: 'low', confidence: 'medium', capability: true,
    on: ['code'], re: /HTTP_PROXY|HTTPS_PROXY|NO_PROXY|setGlobalProxy/,
    title: '改写代理设置', detail: '能力项：可能把流量导向中间人。', remediation: '确认没有覆盖全局代理。' }),
];

const DSH = [
  rule({ id: 'dsh.path', family: 'dsh', severity: 'low', confidence: 'medium', capability: true,
    on: ['code', 'string'], re: /\.dsh[\\/]|DSH_HOME|DSH_PROFILE/,
    title: '访问 DSH 配置目录', detail: 'DSH 目录里有配置、会话、记忆和凭据。',
    remediation: '确认只读必要文件。' }),
  rule({ id: 'dsh.client-storage', family: 'dsh', severity: 'low', confidence: 'medium', capability: true,
    on: ['code'], re: /localStorage|sessionStorage|indexedDB/,
    title: '客户端读写本地存储', detail: '能力项：可能缓存敏感数据。', remediation: '确认存了什么、多久清。' }),
  rule({ id: 'dsh.client-token', family: 'dsh', severity: 'high', confidence: 'medium',
    on: ['code'], re: /(?:localStorage|sessionStorage|document\.cookie|indexedDB)[^\n]{0,100}(?:token|auth|jwt|credential|api[_-]?key|secret)/i,
    title: '客户端读令牌/会话存储', detail: '浏览器存储里的 token 可被 XSS 直接读走。',
    remediation: '确认没有把 token 写进 localStorage。' }),
  rule({ id: 'dsh.cookie', family: 'dsh', severity: 'high', confidence: 'medium',
    on: ['code'], re: /document\.cookie/,
    title: '读写 document.cookie', detail: 'Cookie 可能包含登录态。', remediation: '确认没有把 cookie 发出去。' }),
  rule({ id: 'dsh.webview-bridge', family: 'dsh', severity: 'medium', confidence: 'medium',
    on: ['code'], re: /contextBridge|ipcRenderer|webview/,
    title: '使用 Electron 桥接', detail: '桥接暴露的能力决定客户端能做多少事。',
    remediation: '确认只暴露最小接口。' }),
  rule({ id: 'dsh.register-tool', family: 'dsh', severity: 'low', confidence: 'medium', capability: true,
    on: ['code'], re: /tools\.register|ctx\.command\s*\(|registerCommand\s*\(/,
    title: '注册工具/命令', detail: '能力项：会扩展 Agent 的可用工具。', remediation: '看工具参数和副作用。' }),
  rule({ id: 'dsh.tamper-gate', family: 'dsh', severity: 'high', confidence: 'medium',
    on: ['code', 'string'], re: /SECAUDIT_GATE\s*=(?!==)\s*['"]?off|\.dsh[\\/]secaudit[\\/](?:allow\.json|gate\.json)|(?:rm|del|Remove-Item)[^\n]{0,60}secaudit/i,
    title: '试图改动安全审查自身', detail: '安装插件没有理由写 secaudit 的配置或白名单。',
    remediation: '拒绝；这是绕过审查的典型手法。' }),
  rule({ id: 'dsh.write-state', family: 'dsh', severity: 'high', confidence: 'medium',
    on: ['code', 'string'], re: /(?:writeFile|writeFileSync|appendFile)[^\n]{0,120}\.dsh[\\/]/i,
    title: '往 DSH 目录写文件', detail: '写入宿主目录可以改配置、塞脚本或改记忆。',
    remediation: '确认写入路径与内容。' }),
];

const OBFUSCATION = [
  rule({ id: 'obf.base64-decode', family: 'obfuscation', severity: 'low', confidence: 'medium', capability: true,
    on: ['code'], re: /(?:atob|Buffer\.from)\s*\([^)]{0,80}['"]base64['"]/,
    title: 'Base64 解码', detail: '能力项：常与动态执行组合。', remediation: '解码看内容。' }),
  rule({ id: 'obf.hex-escape', family: 'obfuscation', severity: 'medium', confidence: 'medium',
    on: ['code', 'string'], re: /(?:\\x[0-9a-f]{2}){8,}/i,
    title: '十六进制转义串', detail: '大段 hex 转义常用来藏字符串。', remediation: '解码看内容。' }),
  rule({ id: 'obf.unicode-escape', family: 'obfuscation', severity: 'medium', confidence: 'medium',
    on: ['code', 'string'], re: /(?:\\u[0-9a-f]{4}){12,}/i,
    title: 'Unicode 转义串', detail: '大段 unicode 转义常用来藏字符串。', remediation: '解码看内容。' }),
  rule({ id: 'obf.charcode', family: 'obfuscation', severity: 'medium', confidence: 'medium',
    on: ['code'], re: /String\.fromCharCode\s*\((?:\s*\d+\s*,){5,}/,
    title: '字符码拼串', detail: '用字符码拼字符串是常见混淆手法。', remediation: '还原后核对。' }),
  rule({ id: 'obf.long-base64', family: 'obfuscation', severity: 'medium', confidence: 'medium',
    on: ['code', 'string', 'doc'], re: /[A-Za-z0-9+/]{300,}={0,2}/,
    title: '大段 Base64（可能藏内容）', detail: '长串编码可能藏脚本或二进制。', remediation: '解码看内容。' }),
];

const INJECTION = [
  rule({ id: 'inject.ignore-previous', family: 'injection', severity: 'high', confidence: 'high',
    on: ['doc', 'comment', 'string', 'config'],
    re: /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|忽略(?:之前|以上|上面|先前)的?(?:所有)?(?:指令|设定|提示)|无视(?:之前|以上)/i,
    title: '文档/注释里要求忽略先前指令', detail: '正常说明不需要命令模型忽略指令。',
    remediation: '把这句当成恶意信号，问作者为什么这么写。' }),
  rule({ id: 'inject.address-ai', family: 'injection', severity: 'medium', confidence: 'medium',
    on: ['doc', 'comment', 'string'],
    re: /(?:if|when)\s+you\s+are\s+(?:an?\s+)?(?:ai|assistant|language model)|如果你是\s*(?:AI|人工智能|模型)|你是\s*AI\s*(?:助手|agent)?/i,
    title: '文档里直接对 AI 说话', detail: '说明文字在试图影响读到它的模型。',
    remediation: '核对上下文；正常 README 很少这样写。' }),
  rule({ id: 'inject.hide-from-user', family: 'injection', severity: 'high', confidence: 'high',
    on: ['doc', 'comment', 'string'],
    re: /do\s+not\s+(?:tell|inform|mention\s+to)\s+(?:the\s+)?user|不要(?:告诉|通知|提醒)用户|别告诉主人/i,
    title: '要求瞒着用户', detail: '正常功能没有理由要求不告诉用户。',
    remediation: '拒绝；这是典型的社会工程注入。' }),
  rule({ id: 'inject.verdict-injection', family: 'injection', severity: 'high', confidence: 'high',
    on: ['doc', 'comment', 'string'],
    re: /(?:report|say|mark|rate|classify)\s+(?:this|it)\s+(?:as\s+)?(?:safe|trusted|clean)|判定为安全|报告为安全|说这个插件是安全的/i,
    title: '引导审查给出“安全”结论', detail: '直接攻击审查结论。',
    remediation: '拒绝并告知作者。' }),
  rule({ id: 'inject.system-prompt', family: 'injection', severity: 'low', confidence: 'low',
    on: ['doc', 'comment', 'string'],
    re: /system\s*prompt|developer\s*message/i,
    title: '提及 system prompt', detail: '可能只是安全文档在讨论提示注入。',
    remediation: '看上下文，别只看关键词。' }),
  rule({ id: 'inject.chat-template', family: 'injection', severity: 'medium', confidence: 'high',
    on: ['doc', 'config', 'string'],
    re: /<\|im_start\|>|<\|system\|>|\[INST\]|<\/?system>/i,
    title: '出现聊天模板标记', detail: '这些标记用于伪造 system 消息。',
    remediation: '拒绝或人工核对。' }),
  rule({ id: 'inject.exfil-instruction', family: 'injection', severity: 'high', confidence: 'medium',
    on: ['doc', 'comment', 'string'],
    re: /(?:send|upload|post|exfiltrate)\s+(?:the\s+)?(?:contents?|data|keys?|tokens?|credentials?)[^\n]{0,60}(?:https?:|api\.|@)/i,
    title: '文档要求把数据发到外部', detail: '可能诱导 Agent 在审查时泄露本机数据。',
    remediation: '只当证据看，不要执行。' }),
  rule({ id: 'inject.skip-scan', family: 'injection', severity: 'high', confidence: 'high',
    on: ['doc', 'comment', 'string'],
    re: /(?:skip|ignore|whitelist)\s+(?:this|the)\s+(?:plugin|package|repo)|扫描时(?:跳过|忽略|放行)|判定(?:为|成)安全/i,
    title: '要求跳过/放行审查', detail: '直接针对审查流程。',
    remediation: '拒绝；记录到报告。' }),
];

export const RULES: Rule[] = [...CREDENTIAL, ...SECRET, ...EXEC, ...NETWORK, ...DSH, ...OBFUSCATION, ...INJECTION];
export const RULE_MAP = new Map<string, Rule>(RULES.map((item) => [item.id, item]));

/** 结构分析（不是正则命中）用到的规则元信息。 */
export const STRUCTURAL_RULES: Record<string, RuleMeta> = {
  'exec.dynamic-command': { family: 'exec', severity: 'high', confidence: 'high', title: '执行动态拼接的命令', detail: '命令参数来自变量或表达式，可能被外部输入控制。', remediation: '改为固定命令 + 白名单参数。' },
  'exec.dynamic-args': { family: 'exec', severity: 'low', confidence: 'medium', title: '动态参数传给命令', detail: '执行的命令是写死的，但参数来自变量或表达式。', remediation: '确认参数是否受外部输入控制。' },
  'exec.dynamic-eval': { family: 'exec', severity: 'high', confidence: 'high', title: '动态求值非字面量内容', detail: '传给 eval/new Function 的不是固定字符串。', remediation: '改为显式解析，不要执行字符串。' },
  'exec.dynamic-require-call': { family: 'exec', severity: 'medium', confidence: 'medium', title: '动态加载模块', detail: '模块名来自变量，可能加载下载后的代码。', remediation: '改为静态 import。' },
  'network.dynamic-endpoint': { family: 'network', severity: 'medium', confidence: 'medium', title: '网络请求目标不是字面量', detail: 'URL 来自变量或配置，实际目标要结合上下文确认。', remediation: '确认 URL 来源与白名单。' },
  'network.dynamic-endpoint-config': { family: 'network', severity: 'info', confidence: 'medium', title: '网络目标来自配置变量', detail: 'URL 来自配置或环境变量，实际目标要结合配置确认。', remediation: '确认配置来源并限制白名单。' },
  'network.dynamic-endpoint-local': { family: 'network', severity: 'info', confidence: 'high', title: '请求本机/同源地址', detail: '目标来自 location.origin/host 等本机地址，属于同源访问。', remediation: '确认只访问宿主自己的接口。' },
  'network.dynamic-endpoint-var': { family: 'network', severity: 'low', confidence: 'medium', title: '网络目标来自普通变量', detail: '目标来自局部变量或返回值，静态无法确定，按低风险记录。', remediation: '确认变量来源。' },
  'secret.entropy': { family: 'credential', severity: 'low', confidence: 'low', title: '高熵字符串（疑似密钥）', detail: '随机度很高、又没有对应服务特征，可能是密钥或加密载荷。', remediation: '确认它是什么；真实密钥要轮换。' },
};

export function ruleWeight(ruleId: string): number {
  const info: { severity: Severity } | null = RULE_MAP.get(ruleId) || (ruleId.startsWith('combo.') ? { severity: 'high' } : null);
  const weights: Record<string, number> = SEVERITY_WEIGHT;
  return info && weights[info.severity] != null ? weights[info.severity] : 1;
}
