/**
 * 跨进程短文件锁：用于 gate.json / allow.json / scans 索引这类同步读改写。
 *
 * 锁文件用 O_EXCL 创建；拿不到先短暂同步等待，超过 staleMs 视为残留锁。
 * 只适合短临界区（毫秒级到几秒），不要用它保护长扫描本身。
 */
import fs from 'node:fs';
import path from 'node:path';
function sleepSync(ms) {
    const value = Math.max(1, Math.floor(ms));
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, value);
}
export function lockPathFor(file) {
    return String(file) + '.lock';
}
/**
 * @template T
 * @param {string} lockFile 锁文件绝对路径
 * @param {() => T} fn 临界区
 * @returns {T}
 */
export function withFileLock(lockFile, fn, options = {}) {
    const timeoutMs = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : 3000;
    const staleMs = Number(options.staleMs) > 0 ? Number(options.staleMs) : 120000;
    const pollMs = Number(options.pollMs) > 0 ? Number(options.pollMs) : 25;
    const started = Date.now();
    let fd = null;
    fs.mkdirSync(path.dirname(lockFile), { recursive: true });
    while (fd === null) {
        try {
            fd = fs.openSync(lockFile, 'wx');
            try {
                fs.writeFileSync(fd, JSON.stringify({ pid: process.pid, at: Date.now() }), 'utf8');
            }
            catch { /* 锁文件内容仅诊断 */ }
        }
        catch (error) {
            if (!error || error.code !== 'EEXIST')
                throw error;
            try {
                const stat = fs.statSync(lockFile);
                if (Date.now() - stat.mtimeMs > staleMs) {
                    try {
                        fs.unlinkSync(lockFile);
                    }
                    catch { /* 可能被其他等待者清掉 */ }
                    continue;
                }
            }
            catch (statError) {
                if (statError && statError.code === 'ENOENT')
                    continue;
            }
            const elapsed = Date.now() - started;
            if (elapsed >= timeoutMs) {
                const lockError = new Error('等待文件锁超时：' + lockFile);
                lockError.code = 'ELOCKED';
                throw lockError;
            }
            sleepSync(Math.min(pollMs, Math.max(1, timeoutMs - elapsed)));
        }
    }
    try {
        return fn();
    }
    finally {
        try {
            fs.closeSync(fd);
        }
        catch { /* ignore */ }
        try {
            fs.unlinkSync(lockFile);
        }
        catch { /* ignore */ }
    }
}
