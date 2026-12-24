/**
 * 完整内容树摘要：给 allowlist / 安装闸门绑定“被审的字节”，与单文件分析截断无关。
 *
 * 规则：
 * - 不跟随符号链接；普通文件计入“相对路径 + 完整字节 SHA-256 + 字节数”；
 * - 符号链接计入“相对路径 + 链接目标”；跳过与 walk 相同的默认目录；
 * - 按相对路径排序后做带长度/类型分隔的 SHA-256，目录遍历顺序不影响结果；
 * - 任一文件读失败、超预算、目录读失败都会进入 gaps，此时 hash=null，不能用来签票。
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { LIMITS, SKIP_DIRS } from './const.js';
export const CONTENT_DIGEST_VERSION = 1;
export const CONTENT_DIGEST_PREFIX = 'secaudit-content-v1\0';
function errorMessage(error) {
    return String(error && error.message ? error.message : error);
}
function digestOne(buffer) {
    return crypto.createHash('sha256').update(buffer).digest('hex');
}
function updateField(hash, value) {
    const buffer = Buffer.from(String(value), 'utf8');
    hash.update(String(buffer.length));
    hash.update(':');
    hash.update(buffer);
    hash.update('\0');
}
/**
 * 对目录做完整内容摘要。同步实现，供 gateCheck 与扫描前快照共用。
 * @param {string} root
 * @param {{maxFiles?: number, maxTotalBytes?: number, maxFileBytes?: number}} options
 * @returns {{version: number, hash: string|null, files: number, links: number, bytes: number, gaps: Array<object>, complete: boolean}}
 */
export function digestDirectory(root, options = {}) {
    const base = path.resolve(String(root || ''));
    const maxFiles = Number(options.maxFiles) > 0 ? Math.min(Number(options.maxFiles), LIMITS.maxFilesCap) : LIMITS.maxFilesCap;
    const maxTotalBytes = Number(options.maxTotalBytes) > 0 ? Number(options.maxTotalBytes) : LIMITS.maxTotalBytes;
    const maxFileBytes = Number(options.maxFileBytes) > 0 ? Number(options.maxFileBytes) : LIMITS.maxFileBytes;
    const records = [];
    const gaps = [];
    let files = 0;
    let links = 0;
    let bytes = 0;
    let stopped = false;
    const stack = [{ abs: base, rel: '' }];
    while (stack.length && !stopped) {
        const dir = stack.pop();
        if (!dir)
            break;
        let entries;
        try {
            entries = fs.readdirSync(dir.abs, { withFileTypes: true });
        }
        catch (error) {
            gaps.push({ kind: 'read-error', path: dir.rel || '.', reason: errorMessage(error).slice(0, 160) });
            continue;
        }
        entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
        for (const entry of entries) {
            if (stopped)
                break;
            const abs = path.join(dir.abs, entry.name);
            const rel = dir.rel ? dir.rel + '/' + entry.name : entry.name;
            if (entry.isSymbolicLink()) {
                if (links + files >= maxFiles) {
                    gaps.push({ kind: 'max-files', path: rel, reason: '超过摘要文件数上限' });
                    stopped = true;
                    break;
                }
                let target = '';
                try {
                    target = fs.readlinkSync(abs);
                }
                catch (error) {
                    gaps.push({ kind: 'read-error', path: rel, reason: '无法读取链接：' + errorMessage(error).slice(0, 120) });
                    continue;
                }
                records.push({ type: 'link', rel, target: String(target).replace(/\\/g, '/') });
                links += 1;
                continue;
            }
            if (entry.isDirectory()) {
                const lower = entry.name.toLowerCase();
                if (SKIP_DIRS.has(lower))
                    continue;
                stack.push({ abs, rel });
                continue;
            }
            if (!entry.isFile()) {
                gaps.push({ kind: 'unsupported-entry', path: rel, reason: '不是普通文件/目录/软链' });
                continue;
            }
            if (files + links >= maxFiles) {
                gaps.push({ kind: 'max-files', path: rel, reason: '超过摘要文件数上限' });
                stopped = true;
                break;
            }
            let buffer;
            try {
                const stat = fs.statSync(abs);
                if (!stat.isFile()) {
                    gaps.push({ kind: 'unsupported-entry', path: rel, reason: '目标已不是普通文件' });
                    continue;
                }
                if (stat.size > maxFileBytes) {
                    gaps.push({ kind: 'file-too-large', path: rel, size: stat.size, reason: '超过单文件摘要上限' });
                    continue;
                }
                if (bytes + stat.size > maxTotalBytes) {
                    gaps.push({ kind: 'max-total-bytes', path: rel, reason: '超过摘要总字节上限' });
                    stopped = true;
                    break;
                }
                buffer = fs.readFileSync(abs);
            }
            catch (error) {
                gaps.push({ kind: 'read-error', path: rel, reason: errorMessage(error).slice(0, 160) });
                continue;
            }
            if (buffer.length > maxFileBytes) {
                gaps.push({ kind: 'file-too-large', path: rel, size: buffer.length, reason: '超过单文件摘要上限' });
                continue;
            }
            if (bytes + buffer.length > maxTotalBytes) {
                gaps.push({ kind: 'max-total-bytes', path: rel, reason: '超过摘要总字节上限' });
                stopped = true;
                break;
            }
            records.push({ type: 'file', rel, size: buffer.length, sha256: digestOne(buffer) });
            files += 1;
            bytes += buffer.length;
        }
    }
    let hash = null;
    if (!gaps.length) {
        records.sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));
        const digest = crypto.createHash('sha256');
        digest.update(CONTENT_DIGEST_PREFIX, 'utf8');
        for (const record of records) {
            updateField(digest, record.type);
            updateField(digest, record.rel);
            if (record.type === 'file') {
                updateField(digest, String(record.size));
                updateField(digest, record.sha256);
            }
            else {
                updateField(digest, record.target);
            }
        }
        hash = digest.digest('hex');
    }
    return { version: CONTENT_DIGEST_VERSION, hash, files, links, bytes, gaps, complete: gaps.length === 0 };
}
export function isContentHash(value) {
    return typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
}
