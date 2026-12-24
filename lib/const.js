/**
 * secaudit 2.0 共享常量：版本、权重、上限、扩展名分类、可信域、供应链阈值。
 * 只放数据，不放逻辑（判定逻辑在 domains.js / classify.js / score.js）。
 */
export const ENGINE_VERSION = '1.1.0';
export const SCHEMA_VERSION = 2;
export const RULES_VERSION = '4';
export const SEVERITY_WEIGHT = { critical: 10, high: 5, medium: 2, low: 0.5, info: 0 };
export const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
export const SEVERITY_LABEL = { critical: '严重', high: '高', medium: '中', low: '低', info: '提示' };
export const CONFIDENCE_WEIGHT = { high: 1, medium: 0.6, low: 0.3 };
export const CONFIDENCE_LABEL = { high: '高', medium: '中', low: '低' };
export const FAMILY_CAP = {
    integrity: 20,
    credential: 20,
    egress: 15,
    exec: 15,
    dsh: 12,
    obfuscation: 10,
    supply: 10,
    injection: 8,
    network: 10,
    origin: 6,
    coverage: 6,
};
export const FAMILY_LABEL = {
    integrity: '完整性',
    credential: '凭据',
    egress: '外发',
    exec: '执行',
    dsh: 'DSH',
    obfuscation: '混淆',
    supply: '供应链',
    injection: '提示注入',
    network: '网络',
    origin: '来路',
    coverage: '覆盖',
};
export const VERDICT_DANGER_SCORE = 12;
export const VERDICT_CAUTION_SCORE = 4;
export const LIMITS = {
    maxFiles: 6000,
    maxFilesCap: 20000,
    maxTotalBytes: 64 * 1024 * 1024,
    maxFileBytes: 16 * 1024 * 1024,
    maxReadBytes: 1024 * 1024,
    maxExtractFiles: 30000,
    maxExtractBytes: 300 * 1024 * 1024,
    maxDownloadBytes: 100 * 1024 * 1024,
    maxEvidencePerRule: 50,
    maxFindings: 200,
    maxDeps: 60,
    maxAdvisories: 100,
    maxScans: 200,
    scanRetentionDays: 30,
};
/** 会执行/可分析的源码。JS 系走词法分析，其他语言走文本规则。 */
export const CODE_EXT = new Set([
    '.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.tsx', '.jsx', '.vue', '.svelte',
    '.py', '.pyw', '.sh', '.bash', '.zsh', '.ps1', '.psm1', '.bat', '.cmd',
    '.rs', '.go', '.php', '.rb', '.java', '.kt', '.kts', '.cs',
    '.c', '.cc', '.cpp', '.cxx', '.h', '.hpp', '.lua', '.pl', '.pm', '.r',
    '.swift', '.dart', '.scala', '.sol',
]);
/** 说明文档：提示注入重点。 */
export const DOC_EXT = new Set(['.md', '.mdx', '.markdown', '.txt', '.rst', '.adoc', '.html', '.htm']);
/** 配置/清单文本：也扫注入与可疑字符串，但不按代码规则执行。 */
export const CONFIG_EXT = new Set(['.json', '.jsonc', '.json5', '.yml', '.yaml', '.toml', '.ini', '.cfg', '.conf', '.xml', '.properties']);
/** 媒体资源：只记录，不算二进制风险。 */
export const MEDIA_EXT = new Set([
    '.wav', '.ogg', '.oga', '.flac', '.m4a', '.aac', '.opus', '.mp3',
    '.mp4', '.webm', '.mov', '.avi', '.mkv', '.flv',
    '.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp', '.ico', '.tif', '.tiff', '.svg', '.psd',
    '.woff', '.woff2', '.ttf', '.otf', '.eot', '.pdf', '.epub',
]);
export const NATIVE_EXT = new Set(['.node', '.exe', '.dll', '.so', '.dylib', '.msi', '.sys', '.drv']);
export const COMPILED_EXT = new Set(['.wasm', '.pyc', '.pyo', '.class', '.jar', '.o', '.obj', '.lib', '.a']);
export const ARCHIVE_EXT = new Set(['.zip', '.tar', '.gz', '.tgz', '.7z', '.rar', '.xz', '.bz2', '.zst']);
export const SKIP_EXT = new Set(['.map']);
export const SKIP_DIRS = new Set([
    '.git', '.hg', '.svn', '.bzr', 'node_modules', '.pnpm', '.yarn',
    '.cache', '.parcel-cache', '.turbo', '.nyc_output', 'coverage',
    '__pycache__', '.venv', 'venv', '.tox', '.mypy_cache', '.pytest_cache', '.ruff_cache',
    '.idea', '.vscode',
]);
/** 测试/夹具目录：只降置信度，不再忽略。 */
export const TESTISH_RE = /(^|[\\/])(test|tests|__tests__|spec|fixtures?|examples?|samples?|mocks?)([\\/]|$)|\.(?:test|spec)\.[a-z0-9]+$/i;
/** 开发脚本目录：只降置信度，不再忽略。 */
export const TOOLING_RE = /(^|[\\/])(scripts?|tools?|bench|benchmark|dev|hack)([\\/]|$)/i;
/** 构建产物：只标注，不忽略。 */
export const GENERATED_RE = /(^|[\\/])(dist|build|out|release|bundle)([\\/]|$)|\.min\.(?:js|css|mjs)$/i;
/** 类型声明文件：只有类型信息，没有运行时逻辑。 */
export const DECLARATION_RE = /\.d\.(?:ts|mts|cts)$/i;
/** 第三方/自带代码目录：不是作者手写的逻辑。 */
export const VENDOR_RE = /(^|[\\/])(vendor|vendors|third[_-]?party|external)([\\/]|$)/i;
/** 分发/预编译目录：扩展 GENERATED_RE，覆盖 *-win32-* 这类按平台分发的包。 */
export const DIST_RE = /(^|[\\/])(dist|build|out|release|bundle)([\\/]|$)|(^|[\\/])[^\\/]*-(?:win32|darwin|linux|freebsd|android)-[^\\/]*([\\/]|$)|\.min\.(?:js|css|mjs)$/i;
/**
 * 默认可信域：本机 + 常见发布/文档 + 本机生态常用模型 API。
 * 这是「默认启发式」，不是安全结论；sink + 真凭据读取永远按不可信处理。
 */
export const TRUSTED_DOMAINS = [
    'localhost', '127.0.0.1', '0.0.0.0', '::1',
    'github.com', 'githubusercontent.com', 'github.io', 'raw.githubusercontent.com',
    'codeload.github.com', 'api.github.com',
    'registry.npmjs.org', 'npmjs.com', 'npmjs.org', 'registry.npmmirror.com', 'npmmirror.com',
    'jsdelivr.net', 'unpkg.com', 'esm.sh', 'cdnjs.cloudflare.com',
    'deepseek.com', 'api.deepseek.com', 'platform.deepseek.com',
    'openai.com', 'api.openai.com', 'anthropic.com', 'api.anthropic.com',
    'generativelanguage.googleapis.com', 'openrouter.ai',
    'api.moonshot.cn', 'api.moonshot.ai', 'api.kimi.com',
    'open.bigmodel.cn', 'api.z.ai', 'api.minimaxi.com', 'api.minimax.io',
    'api.siliconflow.cn', 'dashscope.aliyuncs.com', 'volces.com',
    'bilibili.com', 'hdslb.com', 'qq.com', 'qpic.cn', 'gtimg.cn', 'tencent.com', 'myqcloud.com',
    'feishu.cn', 'larksuite.com',
    'w3.org', 'schema.org', 'json-schema.org', 'nodejs.org', 'mozilla.org',
    'typescriptlang.org', 'yarnpkg.com', 'bing.com', 'cn.bing.com', 'wikipedia.org',
];
export const LIFECYCLE_HOOKS = [
    'preinstall', 'install', 'postinstall',
    'prepare', 'prepack', 'postpack',
    'prepublish', 'prepublishOnly', 'postpublish',
    'preuninstall', 'uninstall', 'postuninstall',
];
/** 这些依赖写法把代码来源交给 registry 以外的地方。 */
export const RISKY_DEP_SPEC = /^(?:git\+|git:|github:|gitlab:|bitbucket:|https?:|file:|link:|portal:|workspace:)/i;
export const LOCKFILE_NAMES = ['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lockb', 'npm-shrinkwrap.json'];
/** 命中即硬阻断（人工 allowlist 也需 acceptHard）。 */
export const HARD_RULE_IDS = new Set([
    'integrity.mismatch',
    'dsh.patch-js',
    'secret.private-key',
    'egress.credential-exfil',
    'dsh.disable-security',
    'dsh.override-security',
    'dsh.tamper-gate',
]);
/** 这些扩展名说明「产物无法读」，报告里单独列。 */
export const BINARY_EXT = new Set([...NATIVE_EXT, ...COMPILED_EXT]);
