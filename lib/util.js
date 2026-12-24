/**
 * secaudit 2.0 通用工具：哈希、行号、证据、域名、原子写。
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
export function sha256(buffer) {
    return crypto.createHash('sha256').update(buffer).digest('hex');
}
export function sha512Base64(buffer) {
    return 'sha512-' + crypto.createHash('sha512').update(buffer).digest('base64');
}
/** 预建行首偏移；同一文本被多次查行号时用它，避免每次从 0 扫到 offset。 */
export function lineIndex(text) {
    const starts = [0];
    const source = String(text || '');
    for (let i = 0; i < source.length; i += 1)
        if (source.charCodeAt(i) === 10)
            starts.push(i + 1);
    return starts;
}
/** 行首索引 -> 1-based 行号。 */
export function lineFromIndex(starts, offset) {
    const target = Math.max(0, Number(offset) || 0);
    let low = 0;
    let high = starts.length - 1;
    while (low <= high) {
        const mid = (low + high) >> 1;
        if (starts[mid] <= target)
            low = mid + 1;
        else
            high = mid - 1;
    }
    return Math.max(1, high + 1);
}
/** 1-based 行号（单次查找；热点路径请用 lineIndex/lineFromIndex）。 */
export function lineAt(text, offset) {
    if (!text || offset <= 0)
        return 1;
    return lineFromIndex(lineIndex(text), Math.min(offset, text.length));
}
export function lineOf(text, needle) {
    const source = String(text);
    const index = source.indexOf(needle);
    return index < 0 ? 0 : lineAt(source, index);
}
export function trimEvidence(text, max = 220) {
    return String(text == null ? '' : text).trim().replace(/\s+/g, ' ').slice(0, max);
}
/** 只接受 ASCII 主机名；IDN 转成 punycode 的也算合法但保留原样。 */
export function hostOf(url) {
    try {
        const host = new URL(url).hostname.toLowerCase();
        if (!host || host.length > 253)
            return '';
        return /^[a-z0-9.-]+$/.test(host) || host.startsWith('xn--') ? host : '';
    }
    catch {
        return '';
    }
}
export function normalizeRel(rel) {
    return String(rel == null ? '' : rel).split(path.sep).join('/');
}
export function sameRepo(a, b) {
    const norm = (value) => String(value || '')
        .toLowerCase()
        .replace(/\.git$/, '')
        .replace(/^git@([^:]+):/, 'https://$1/')
        .replace(/^ssh:\/\/git@/, 'https://')
        .replace(/^https?:\/\//, '')
        .replace(/\/+$/, '');
    const left = norm(a);
    const right = norm(b);
    if (!left || !right)
        return false;
    return left === right || left.endsWith('/' + right) || right.endsWith('/' + left);
}
/** 读取 JSON；解析失败返回 fallback。文件内容是不可信边界，默认按 unknown 交给调用方守卫。 */
export function readJsonSafe(file, fallback = null) {
    try {
        return JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, ''));
    }
    catch {
        return fallback;
    }
}
export function readTextSlice(file, max) {
    const fd = fs.openSync(file, 'r');
    try {
        const size = fs.fstatSync(fd).size;
        const buffer = Buffer.allocUnsafe(Math.max(0, Math.min(max, size)));
        const read = fs.readSync(fd, buffer, 0, buffer.length, 0);
        return buffer.subarray(0, read).toString('utf8');
    }
    catch {
        return '';
    }
    finally {
        try {
            fs.closeSync(fd);
        }
        catch { /* ignore */ }
    }
}
export function atomicWrite(file, text) {
    const dir = path.dirname(file);
    fs.mkdirSync(dir, { recursive: true });
    const tmp = file + '.tmp-' + process.pid + '-' + Date.now() + '-' + Math.random().toString(36).slice(2, 8);
    fs.writeFileSync(tmp, text, 'utf8');
    fs.renameSync(tmp, file);
}
export function atomicWriteJson(file, value) {
    atomicWrite(file, JSON.stringify(value, null, 2));
}
export function clamp(value, min, max) {
    const number = Number(value);
    if (!Number.isFinite(number))
        return min;
    return Math.min(max, Math.max(min, number));
}
export function formatBytes(bytes) {
    const value = Number(bytes) || 0;
    if (value < 1024)
        return value + ' B';
    if (value < 1024 * 1024)
        return Math.round(value / 1024) + ' KB';
    return (value / 1024 / 1024).toFixed(1) + ' MB';
}
export function nowIso() {
    return new Date().toISOString();
}
export function unique(list) {
    return [...new Set(list)];
}
export function isObject(value) {
    return value !== null && typeof value === 'object' && !Array.isArray(value);
}
/** 稳定排序：严重度优先，其次文件行。接受数组，返回新数组。 */
export function sortFindings(list) {
    const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    return [...(list || [])].filter(Boolean).sort((a, b) => {
        const sa = order[String(a.severity)] == null ? 9 : order[String(a.severity)];
        const sb = order[String(b.severity)] == null ? 9 : order[String(b.severity)];
        if (sa !== sb)
            return sa - sb;
        const fa = String(a.file || '');
        const fb = String(b.file || '');
        if (fa !== fb)
            return fa.localeCompare(fb);
        return (Number(a.line) || 0) - (Number(b.line) || 0);
    });
}
export function timestampId(date = new Date()) {
    const pad = (n, w = 2) => String(n).padStart(w, '0');
    return date.getFullYear()
        + pad(date.getMonth() + 1) + pad(date.getDate()) + 'T'
        + pad(date.getHours()) + pad(date.getMinutes()) + pad(date.getSeconds())
        + '-' + pad(Math.floor(Math.random() * 0x10000).toString(16), 4);
}
