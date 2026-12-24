/**
 * 目录遍历：确定性顺序、不跟随符号链接、上限截断、quickHash。
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { LIMITS, SKIP_DIRS } from './const.js';
import { normalizeRel } from './util.js';
function errorText(error) {
    return String(error && error.message ? error.message : error);
}
/**
 * @returns 文件清单、跳过项、符号链接、截断标记、总字节数、quickHash、错误与缺口
 */
export function walk(root, options = {}) {
    const maxFiles = Number(options.maxFiles) > 0 ? Math.min(Number(options.maxFiles), LIMITS.maxFilesCap) : LIMITS.maxFiles;
    const maxFileBytes = Number(options.maxFileBytes) > 0 ? Number(options.maxFileBytes) : LIMITS.maxFileBytes;
    const maxTotalBytes = Number(options.maxTotalBytes) > 0 ? Number(options.maxTotalBytes) : LIMITS.maxTotalBytes;
    const ignore = new Set((Array.isArray(options.ignore) ? options.ignore : [])
        .map((item) => String(item).trim().replace(/[\\/]+$/, '').replace(/\\/g, '/').toLowerCase())
        .filter(Boolean));
    const files = [];
    const skipped = [];
    const links = [];
    const errors = [];
    const gaps = [];
    const hash = crypto.createHash('sha256');
    let truncated = false;
    let totalBytes = 0;
    let stopped = false;
    const stack = [root];
    while (stack.length && !stopped) {
        const dir = stack.pop();
        if (!dir)
            break;
        let entries;
        try {
            entries = fs.readdirSync(dir, { withFileTypes: true });
        }
        catch (error) {
            errors.push('无法读取目录 ' + normalizeRel(path.relative(root, dir)) + '：' + errorText(error).slice(0, 120));
            continue;
        }
        entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
        for (const entry of entries) {
            const abs = path.join(dir, entry.name);
            const rel = normalizeRel(path.relative(root, abs));
            if (entry.isSymbolicLink()) {
                let target = '';
                try {
                    target = fs.readlinkSync(abs);
                }
                catch { /* ignore */ }
                links.push({ rel, target });
                gaps.push({ kind: 'symlink', rel, reason: '不跟随符号链接/联接点，链接目标未审' });
                continue;
            }
            if (entry.isDirectory()) {
                const lower = entry.name.toLowerCase();
                if (SKIP_DIRS.has(lower) || ignore.has(lower) || ignore.has(rel.toLowerCase())) {
                    skipped.push({ rel, reason: '跳过目录：' + lower });
                    continue;
                }
                stack.push(abs);
                continue;
            }
            if (!entry.isFile())
                continue;
            if (files.length >= maxFiles) {
                truncated = true;
                gaps.push({ kind: 'max-files', rel, reason: '超过文件数量上限，未纳入扫描' });
                stopped = true;
                break;
            }
            let stat;
            try {
                stat = fs.statSync(abs);
            }
            catch (error) {
                errors.push('无法读取文件属性 ' + rel + '：' + errorText(error).slice(0, 120));
                continue;
            }
            if (stat.size > maxFileBytes) {
                skipped.push({ rel, reason: '超过单文件上限 ' + Math.round(maxFileBytes / 1024) + ' KB' });
                gaps.push({ kind: 'file-too-large', rel, reason: '超过单文件上限，未纳入扫描' });
                continue;
            }
            if (totalBytes + stat.size > maxTotalBytes) {
                truncated = true;
                gaps.push({ kind: 'max-total-bytes', rel, reason: '超过扫描总字节上限，未纳入扫描' });
                stopped = true;
                break;
            }
            files.push({ rel, size: stat.size, mtimeMs: stat.mtimeMs });
            totalBytes += stat.size;
            hash.update(rel);
            hash.update('\0');
            hash.update(String(stat.size));
            hash.update('\0');
            hash.update(String(Math.floor(stat.mtimeMs)));
            hash.update('\0');
        }
    }
    files.sort((a, b) => a.rel.localeCompare(b.rel));
    return { files, skipped, links, truncated, totalBytes, quickHash: hash.digest('hex'), errors, gaps };
}
/** 按 limit 并发执行异步 map，保持输入顺序。 */
async function mapLimit(items, limit, mapper) {
    const output = new Array(items.length);
    let cursor = 0;
    const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
        while (cursor < items.length) {
            const index = cursor;
            cursor += 1;
            output[index] = await mapper(items[index], index);
        }
    });
    await Promise.all(workers);
    return output;
}
/**
 * 异步遍历：读目录和 stat 不阻塞主线程。返回结构与 walk 相同；供 audit 主流程使用。
 * 不跟随符号链接；超过文件数/单文件/总字节上限都会写入 gaps 并把 truncated 置真。
 */
export async function walkAsync(root, options = {}) {
    const maxFiles = Number(options.maxFiles) > 0 ? Math.min(Number(options.maxFiles), LIMITS.maxFilesCap) : LIMITS.maxFiles;
    const maxFileBytes = Number(options.maxFileBytes) > 0 ? Number(options.maxFileBytes) : LIMITS.maxFileBytes;
    const maxTotalBytes = Number(options.maxTotalBytes) > 0 ? Number(options.maxTotalBytes) : LIMITS.maxTotalBytes;
    const ignore = new Set((Array.isArray(options.ignore) ? options.ignore : [])
        .map((item) => String(item).trim().replace(/[\\/]+$/, '').replace(/\\/g, '/').toLowerCase())
        .filter(Boolean));
    const signal = options.signal || null;
    const files = [];
    const skipped = [];
    const links = [];
    const errors = [];
    const gaps = [];
    const hash = crypto.createHash('sha256');
    let truncated = false;
    let totalBytes = 0;
    let stopped = false;
    const stack = [root];
    while (stack.length && !stopped) {
        if (signal && signal.aborted)
            throw Object.assign(new Error('aborted'), { name: 'AbortError' });
        const dir = stack.pop();
        if (!dir)
            break;
        let entries;
        try {
            entries = await fs.promises.readdir(dir, { withFileTypes: true });
        }
        catch (error) {
            errors.push('无法读取目录 ' + normalizeRel(path.relative(root, dir)) + '：' + errorText(error).slice(0, 120));
            continue;
        }
        entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
        const directories = [];
        const candidates = [];
        for (const entry of entries) {
            const abs = path.join(dir, entry.name);
            const rel = normalizeRel(path.relative(root, abs));
            if (entry.isSymbolicLink()) {
                let target = '';
                try {
                    target = await fs.promises.readlink(abs);
                }
                catch { /* ignore */ }
                links.push({ rel, target });
                gaps.push({ kind: 'symlink', rel, reason: '不跟随符号链接/联接点，链接目标未审' });
                continue;
            }
            if (entry.isDirectory()) {
                const lower = entry.name.toLowerCase();
                if (SKIP_DIRS.has(lower) || ignore.has(lower) || ignore.has(rel.toLowerCase())) {
                    skipped.push({ rel, reason: '跳过目录：' + lower });
                    continue;
                }
                directories.push(abs);
                continue;
            }
            if (entry.isFile())
                candidates.push({ abs, rel, name: entry.name });
        }
        // 逆序压栈，使弹栈顺序仍为字典序。
        for (let i = directories.length - 1; i >= 0; i -= 1)
            stack.push(directories[i]);
        const stats = await mapLimit(candidates, 16, async (item) => {
            try {
                return { ...item, stat: await fs.promises.stat(item.abs) };
            }
            catch (error) {
                return { ...item, error };
            }
        });
        for (const item of stats) {
            if (signal && signal.aborted)
                throw Object.assign(new Error('aborted'), { name: 'AbortError' });
            if (item.error) {
                errors.push('无法读取文件属性 ' + item.rel + '：' + errorText(item.error).slice(0, 120));
                continue;
            }
            // 没有 error 就一定拿到了 stat；保持原来的取值行为。
            const stat = item.stat;
            if (files.length >= maxFiles) {
                truncated = true;
                gaps.push({ kind: 'max-files', rel: item.rel, reason: '超过文件数量上限，未纳入扫描' });
                stopped = true;
                break;
            }
            if (stat.size > maxFileBytes) {
                skipped.push({ rel: item.rel, reason: '超过单文件上限 ' + Math.round(maxFileBytes / 1024) + ' KB' });
                gaps.push({ kind: 'file-too-large', rel: item.rel, reason: '超过单文件上限，未纳入扫描' });
                continue;
            }
            if (totalBytes + stat.size > maxTotalBytes) {
                truncated = true;
                gaps.push({ kind: 'max-total-bytes', rel: item.rel, reason: '超过扫描总字节上限，未纳入扫描' });
                stopped = true;
                break;
            }
            files.push({ rel: item.rel, size: stat.size, mtimeMs: stat.mtimeMs });
            totalBytes += stat.size;
            hash.update(item.rel);
            hash.update('\0');
            hash.update(String(stat.size));
            hash.update('\0');
            hash.update(String(Math.floor(stat.mtimeMs)));
            hash.update('\0');
        }
    }
    files.sort((a, b) => a.rel.localeCompare(b.rel));
    return { files, skipped, links, truncated, totalBytes, quickHash: hash.digest('hex'), errors, gaps };
}
