/**
 * 扫描调度：动态任务队列的 worker 线程池 + 主线程兜底，支持进度与取消。
 */
import { Worker } from 'node:worker_threads';
import { scanFile } from './scan.js';
function abortError() {
    return Object.assign(new Error('aborted'), { name: 'AbortError' });
}
function throwIfAborted(signal) {
    if (signal?.aborted)
        throw abortError();
}
function errorText(error) {
    const message = error && typeof error === 'object' ? error.message : undefined;
    return String(message ? message : error);
}
function asError(error, fallback) {
    return error instanceof Error ? error : error ? new Error(String(error)) : new Error(fallback);
}
function toScanEntry(entry) {
    return { rel: entry.rel, size: entry.size };
}
/** worker 消息来自另一个线程，先按结构收窄，不能直接信 `message.id/result`。 */
function parseWorkerReply(message) {
    if (!message || typeof message !== 'object')
        return null;
    const record = message;
    if (record.type !== 'result' && record.type !== 'error')
        return null;
    if (typeof record.id !== 'number')
        return null;
    if (record.type === 'error') {
        return { type: 'error', id: record.id, error: typeof record.error === 'string' ? record.error : undefined };
    }
    return { type: 'result', id: record.id, result: record.result };
}
/** 保留导出：按轮转分组（旧调用方/测试兼容）。新调度不再静态分片。 */
export function chunkFiles(files, count) {
    const chunks = Array.from({ length: count }, () => []);
    files.forEach((file, index) => { chunks[index % count].push(file); });
    return chunks.filter((chunk) => chunk.length);
}
async function scanInline(root, files, options, onProgress, signal) {
    const results = [];
    for (let index = 0; index < files.length; index += 1) {
        throwIfAborted(signal);
        results.push(scanFile(root, toScanEntry(files[index]), options));
        if (index % 25 === 24)
            await new Promise((resolve) => setImmediate(resolve));
        if (typeof onProgress === 'function') {
            onProgress({ phase: 'scan', done: index + 1, total: files.length, message: '已扫描 ' + (index + 1) + '/' + files.length + ' 个文件' });
        }
    }
    return results;
}
/**
 * 动态 worker 池：每个 worker 同时只处理一个文件，做完再领下一个。
 * - 单个 worker 崩溃只影响当前文件：当前文件在主线程重扫，其余 worker 继续领新任务；
 * - signal 取消时立即 terminate 所有 worker，audit 不会把半成品当完整结果；
 * - 每完成一个文件就上报进度，替代旧版“一个 chunk 一次”的粗粒度进度。
 */
async function scanWorkerPool(root, files, options, threads, onProgress, signal) {
    const notes = [];
    const results = [];
    const failures = [];
    const count = Math.max(1, Math.min(8, threads, files.length));
    let nextIndex = 0;
    let done = 0;
    let stopped = false;
    const workers = [];
    let rejectAbort;
    const aborted = new Promise((_, reject) => { rejectAbort = reject; });
    aborted.catch(() => { });
    const onAbort = () => {
        stopped = true;
        rejectAbort(abortError());
        for (const worker of workers) {
            try {
                worker.terminate();
            }
            catch { /* ignore */ }
        }
    };
    if (signal) {
        if (signal.aborted)
            throw abortError();
        signal.addEventListener('abort', onAbort, { once: true });
    }
    const report = () => {
        if (typeof onProgress === 'function') {
            onProgress({ phase: 'scan', done, total: files.length, message: '已扫描 ' + done + '/' + files.length + ' 个文件' });
        }
    };
    try {
        const workerLists = await Promise.all(Array.from({ length: count }, async () => {
            const worker = new Worker(new URL('./worker-entry.js', import.meta.url), {
                workerData: { root, options: { showInjectionText: options.showInjectionText === true } },
                execArgv: [],
            });
            workers.push(worker);
            const pending = new Map();
            let seq = 0;
            let dead = false;
            let deadError = null;
            const failAll = (error) => {
                dead = true;
                deadError = asError(error, 'worker stopped');
                for (const [, pendingItem] of pending)
                    pendingItem.reject(deadError);
                pending.clear();
            };
            worker.on('message', (message) => {
                const reply = parseWorkerReply(message);
                if (!reply)
                    return;
                const item = pending.get(reply.id);
                if (!item)
                    return;
                pending.delete(reply.id);
                if (reply.type === 'error')
                    item.reject(new Error(reply.error || 'worker error'));
                else
                    item.resolve(reply.result);
            });
            worker.on('error', failAll);
            worker.on('exit', (code) => { if (code !== 0 || !dead)
                failAll(new Error('worker 退出码 ' + code)); });
            const send = (entry) => new Promise((resolve, reject) => {
                if (dead) {
                    reject(deadError || new Error('worker stopped'));
                    return;
                }
                const id = ++seq;
                pending.set(id, { resolve, reject });
                const request = { type: 'scan', id, entry };
                worker.postMessage(request);
            });
            return { worker, send, isDead: () => dead };
        }));
        const runWorker = async (client) => {
            while (!stopped) {
                throwIfAborted(signal);
                const index = nextIndex;
                if (index >= files.length)
                    break;
                nextIndex += 1;
                const entry = files[index];
                try {
                    const result = await client.send(entry);
                    results.push(result);
                    done += 1;
                    report();
                }
                catch (error) {
                    if (signal && signal.aborted)
                        throw abortError();
                    // 只把这个失败 worker 的当前文件交给主线程；其余文件继续由其他 worker 动态领取。
                    failures.push({ entry, error });
                    try {
                        await client.worker.terminate();
                    }
                    catch { /* ignore */ }
                    throwIfAborted(signal);
                    results.push(scanFile(root, toScanEntry(entry), options));
                    done += 1;
                    report();
                    return;
                }
            }
        };
        await Promise.race([Promise.all(workerLists.map((client) => runWorker(client))), aborted]);
        throwIfAborted(signal);
        // 所有 worker 都崩溃时，尚未被领取的文件仍在 nextIndex 之后。
        while (!stopped && nextIndex < files.length) {
            throwIfAborted(signal);
            const index = nextIndex;
            nextIndex += 1;
            results.push(scanFile(root, toScanEntry(files[index]), options));
            done += 1;
            report();
            if (done % 25 === 0)
                await new Promise((resolve) => setImmediate(resolve));
        }
        if (failures.length) {
            const detail = errorText(failures[0].error).slice(0, 120);
            notes.push(failures.length + ' 个 worker 文件任务失败，已在主线程重扫（' + detail + '）');
        }
        const seen = new Set();
        const uniqueResults = [];
        for (const item of results) {
            if (!item || seen.has(item.file))
                continue;
            seen.add(item.file);
            uniqueResults.push(item);
        }
        uniqueResults.sort((a, b) => a.file.localeCompare(b.file));
        return { files: uniqueResults, notes };
    }
    finally {
        if (signal)
            signal.removeEventListener('abort', onAbort);
        for (const worker of workers) {
            try {
                await worker.terminate();
            }
            catch { /* ignore */ }
        }
    }
}
/**
 * @returns {Promise<{files: object[], notes: string[]}>}
 */
export async function scanFiles({ root, files, options = {}, threads = 4, onProgress, signal = null, }) {
    const notes = [];
    if (!files || !files.length)
        return { files: [], notes };
    throwIfAborted(signal);
    const count = Math.max(1, Math.min(8, Number(threads) || 1));
    if (count === 1 || files.length < 40) {
        const inline = await scanInline(root, files, options, onProgress, signal);
        return { files: inline, notes };
    }
    return scanWorkerPool(root, files, options, count, onProgress, signal);
}
