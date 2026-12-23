/**
 * HTTP 工具：超时、大小上限、统一 UA。只读 GET/POST，不执行任何东西。
 *
 * 外部 AbortSignal（取消）与本次超时合并；响应按流累计，超过 maxBytes 立即停止，
 * 不把未知长度的巨型响应先读进内存。
 */
const UA = 'secaudit/1.1';

interface FetchBufferOptions {
  timeoutMs?: unknown;
  maxBytes?: unknown;
  signal?: AbortSignal | null;
  fetchImpl?: typeof fetch;
  method?: string;
  headers?: Record<string, string>;
  body?: BodyInit | null;
  redirect?: RequestRedirect;
}

function readLength(res: Response): number {
  const value = Number(res.headers.get('content-length') || 0);
  return Number.isFinite(value) && value > 0 ? value : 0;
}

function abortReason(signal: AbortSignal | null | undefined): unknown {
  if (signal && signal.reason !== undefined) return signal.reason;
  return new DOMException('操作已取消', 'AbortError');
}

async function readLimited(res: Response, maxBytes: number): Promise<Buffer> {
  if (!res.body || typeof res.body.getReader !== 'function') {
    const buffer = Buffer.from(await res.arrayBuffer());
    if (buffer.length > maxBytes) throw new Error('响应过大（' + buffer.length + ' 字节）');
    return buffer;
  }
  const reader = res.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        try { await reader.cancel(); } catch { /* 取消失败不覆盖大小错误 */ }
        throw new Error('响应过大（超过 ' + maxBytes + ' 字节）');
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    try { reader.releaseLock(); } catch { /* ignore */ }
  }
  return Buffer.concat(chunks, total);
}

export async function fetchBuffer(url: string, options: FetchBufferOptions = {}): Promise<Buffer> {
  const timeoutMs = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : 120000;
  const maxBytes = Number(options.maxBytes) > 0 ? Number(options.maxBytes) : 100 * 1024 * 1024;
  const external = options.signal || undefined;
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  if (typeof fetchImpl !== 'function') throw new Error('当前环境没有 fetch');
  if (external && external.aborted) throw abortReason(external);
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  const signal = external ? AbortSignal.any([external, timeoutSignal]) : timeoutSignal;
  const res = await fetchImpl(url, {
    method: options.method || 'GET',
    headers: { 'user-agent': UA, accept: '*/*', ...(options.headers || {}) },
    body: options.body,
    redirect: options.redirect || 'follow',
    signal,
  });
  if (!res.ok) {
    try { await res.body?.cancel(); } catch { /* ignore */ }
    if (res.status === 403 && res.headers.get('x-ratelimit-remaining') === '0') {
      throw new Error('GitHub API 限流（可设置 GITHUB_TOKEN 提高额度）');
    }
    throw new Error('HTTP ' + res.status + ' ' + (res.statusText || ''));
  }
  const length = readLength(res);
  if (length && length > maxBytes) {
    try { await res.body?.cancel(); } catch { /* ignore */ }
    throw new Error('响应过大（' + length + ' 字节）');
  }
  const buffer = await readLimited(res, maxBytes);
  if (buffer.length > maxBytes) throw new Error('响应过大（' + buffer.length + ' 字节）');
  return buffer;
}

export async function fetchJson<T = unknown>(url: string, options: FetchBufferOptions = {}): Promise<T> {
  const buffer = await fetchBuffer(url, { ...options, maxBytes: options.maxBytes || 8 * 1024 * 1024 });
  try {
    return JSON.parse(buffer.toString('utf8')) as T;
  } catch {
    throw new Error('响应不是 JSON');
  }
}

export const USER_AGENT = UA;
