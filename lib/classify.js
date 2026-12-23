/**
 * 文件分类：code / doc / config / media / native / compiled / archive / manifest / lock / patch / env / skip。
 * 只根据路径与扩展名；真正是不是二进制由内容判断。
 * 上下文标记另见 contextFlags()：testish / tooling / generated / declaration / vendor / dist。
 */
import { CODE_EXT, DOC_EXT, CONFIG_EXT, MEDIA_EXT, NATIVE_EXT, COMPILED_EXT, ARCHIVE_EXT, SKIP_EXT, TESTISH_RE, TOOLING_RE, GENERATED_RE, DECLARATION_RE, VENDOR_RE, DIST_RE, LOCKFILE_NAMES, } from './const.js';
const SPECIAL = new Map([
    ['package.json', 'manifest'],
    ['cordis.patch.yml', 'patch'],
    ['cordis.patch.yaml', 'patch'],
    ['cordis.yml', 'patch'],
    ['package-lock.json', 'lock'],
    ['npm-shrinkwrap.json', 'lock'],
    ['pnpm-lock.yaml', 'lock'],
    ['yarn.lock', 'lock'],
    ['bun.lockb', 'lock'],
]);
/**
 * 路径上下文标记：弱上下文只用于降置信度。
 * dist 并入 generated 语义（分发/预编译产物同样读不出源码逻辑）。
 */
export function contextFlags(rel) {
    const normalized = String(rel || '').split('\\').join('/');
    const dist = DIST_RE.test(normalized);
    return {
        testish: TESTISH_RE.test(normalized),
        tooling: TOOLING_RE.test(normalized),
        generated: dist || GENERATED_RE.test(normalized),
        declaration: DECLARATION_RE.test(normalized),
        vendor: VENDOR_RE.test(normalized),
        dist,
    };
}
export function classifyPath(rel) {
    const normalized = String(rel || '').split('\\').join('/');
    const base = (normalized.split('/').pop() || '').toLowerCase();
    const dot = base.lastIndexOf('.');
    const ext = dot > 0 ? base.slice(dot) : '';
    const flags = contextFlags(normalized);
    let kind = 'unknown';
    const special = SPECIAL.get(base);
    if (special)
        kind = special;
    else if (base === '.env' || base.startsWith('.env.'))
        kind = 'env';
    else if (base === '.npmrc' || base === '.yarnrc' || base === '.git-credentials' || base === '.gitconfig' || base === '.pypirc' || base === '.netrc')
        kind = 'config';
    else if (SKIP_EXT.has(ext))
        kind = 'skip';
    else if (MEDIA_EXT.has(ext))
        kind = 'media';
    else if (NATIVE_EXT.has(ext))
        kind = 'native';
    else if (COMPILED_EXT.has(ext))
        kind = 'compiled';
    else if (ARCHIVE_EXT.has(ext))
        kind = 'archive';
    else if (CODE_EXT.has(ext))
        kind = 'code';
    else if (DOC_EXT.has(ext))
        kind = 'doc';
    else if (CONFIG_EXT.has(ext))
        kind = 'config';
    else if (!ext)
        kind = 'text';
    return {
        kind, ext, base,
        testish: flags.testish,
        tooling: flags.tooling,
        generated: flags.generated,
        declaration: flags.declaration,
        vendor: flags.vendor,
        dist: flags.dist,
        lockName: LOCKFILE_NAMES.includes(base),
    };
}
export function isJsLike(ext) {
    return ext === '.js' || ext === '.mjs' || ext === '.cjs' || ext === '.jsx'
        || ext === '.ts' || ext === '.mts' || ext === '.cts' || ext === '.tsx';
}
