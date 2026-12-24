/**
 * 依赖审查：解析确定版本，查 OSV（失败退回 npm advisory），检查安装脚本。
 * 只发网络请求，不安装、不执行依赖。
 *
 * 预算：版本查询、OSV 批量结果补详情、npm fallback 共用一个总截止时间（默认 8 秒）。
 * 取消：接受外部 AbortSignal；外部取消抛 AbortError，预算到期只降级/标记未完成。
 */
import fs from 'node:fs';
import path from 'node:path';
import { LIMITS } from './const.js';
import { fetchJson } from './fetch.js';
import { createFinding } from './schema.js';
import { readJsonSafe } from './util.js';
const OSV_URL = 'https://api.osv.dev/v1/querybatch';
const OSV_VULN_URL = 'https://api.osv.dev/v1/vulns/';
const NPM_BULK_URL = 'https://registry.npmjs.org/-/npm/v1/security/advisories/bulk';
const RANK = { low: 1, medium: 2, high: 3, critical: 4 };
const CN = { critical: '严重', high: '高', medium: '中', low: '低' };
// CVSS 向量里的指标取值表；外部文本里查不到对应键时按 undefined 处理。
const CVSS3_AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const CVSS3_AC = { L: 0.77, H: 0.44 };
const CVSS3_UI = { N: 0.85, R: 0.62 };
const CVSS3_PR_UNCHANGED = { N: 0.85, L: 0.62, H: 0.27 };
const CVSS3_PR_CHANGED = { N: 0.85, L: 0.68, H: 0.5 };
const CVSS3_CIA = { H: 0.56, L: 0.22, N: 0 };
const CVSS2_AV = { N: 1.0, A: 0.646, L: 0.395 };
const CVSS2_AC = { L: 0.71, M: 0.61, H: 0.35 };
const CVSS2_AU = { N: 0.704, S: 0.56, M: 0.45 };
const CVSS2_CIA = { N: 0, P: 0.275, C: 0.66 };
export const DEPS_TIMEOUT_MS = 8000;
const DETAIL_CONCURRENCY = 4;
const DETAIL_CACHE_TTL_MS = 60 * 60 * 1000;
const DETAIL_CACHE_MAX = 500;
/** 外部 JSON 的对象视图（含数组）；字段仍需逐项校验。 */
function recordOf(value) {
    return value !== null && typeof value === 'object' ? value : null;
}
function arrayOf(value) {
    return Array.isArray(value) ? value : null;
}
const detailCache = new Map();
/** 测试/隔离用：清空进程内 OSV 详情缓存。 */
export function clearDependencyCache() {
    detailCache.clear();
}
function cachedDetail(id) {
    const hit = detailCache.get(id);
    if (!hit)
        return null;
    if (hit.expiresAt <= Date.now()) {
        detailCache.delete(id);
        return null;
    }
    // Map 的插入顺序即 LRU 顺序。
    detailCache.delete(id);
    detailCache.set(id, hit);
    return hit.value;
}
function cacheDetail(id, value) {
    if (detailCache.has(id))
        detailCache.delete(id);
    if (detailCache.size >= DETAIL_CACHE_MAX) {
        const oldest = detailCache.keys().next().value;
        if (oldest !== undefined)
            detailCache.delete(oldest);
    }
    detailCache.set(id, { value, expiresAt: Date.now() + DETAIL_CACHE_TTL_MS });
}
function abortReason(signal) {
    if (signal && signal.reason !== undefined)
        return signal.reason;
    return new DOMException('依赖审查已取消', 'AbortError');
}
function throwIfAborted(signal) {
    if (signal && signal.aborted)
        throw abortReason(signal);
}
function makeBudget(externalSignal, timeoutMs) {
    throwIfAborted(externalSignal);
    const controller = new AbortController();
    const deadline = Date.now() + timeoutMs;
    let timedOut = false;
    const timer = setTimeout(() => {
        if (controller.signal.aborted)
            return;
        timedOut = true;
        controller.abort(new DOMException('依赖审计超时', 'TimeoutError'));
    }, timeoutMs);
    const onAbort = () => controller.abort(abortReason(externalSignal));
    if (externalSignal)
        externalSignal.addEventListener('abort', onAbort, { once: true });
    return {
        signal: controller.signal,
        remaining: () => Math.max(0, deadline - Date.now()),
        expired: () => timedOut || Date.now() >= deadline,
        externalAborted: () => Boolean(externalSignal && externalSignal.aborted),
        close: () => {
            clearTimeout(timer);
            if (externalSignal)
                externalSignal.removeEventListener('abort', onAbort);
        },
    };
}
function errorText(error, max = 120) {
    const message = recordOf(error)?.message;
    return String(message ? message : error).slice(0, max);
}
function isTimeoutError(error) {
    const name = recordOf(error)?.name;
    return name === 'TimeoutError' || name === 'AbortError' || /超时|timeout|aborted/i.test(errorText(error, 200));
}
export function exactVersion(spec) {
    const match = /^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$/.exec(String(spec == null ? '' : spec).trim());
    return match ? match[1] : null;
}
/** 每个依赖只读一次 package.json；版本和安装脚本一起返回。 */
export function readInstalledPackage(root, name) {
    try {
        if (root == null)
            return { version: null, scripts: null };
        const pkg = recordOf(JSON.parse(fs.readFileSync(path.join(root, 'node_modules', name, 'package.json'), 'utf8')));
        const version = pkg && typeof pkg.version === 'string' ? pkg.version : null;
        const scripts = {};
        const rawScripts = pkg ? recordOf(pkg.scripts) : null;
        for (const hook of ['preinstall', 'install', 'postinstall']) {
            if (rawScripts && rawScripts[hook])
                scripts[hook] = String(rawScripts[hook]);
        }
        return { version, scripts: Object.keys(scripts).length ? scripts : null };
    }
    catch {
        return { version: null, scripts: null };
    }
}
export function readInstalledVersion(root, name) {
    return readInstalledPackage(root, name).version;
}
export function readInstalledScripts(root, name) {
    return readInstalledPackage(root, name).scripts;
}
export function readLockVersions(root) {
    const versions = Object.create(null);
    const lock = recordOf(readJsonSafe(path.join(root, 'package-lock.json')));
    const packages = lock ? recordOf(lock.packages) : null;
    if (packages) {
        for (const [key, value] of Object.entries(packages)) {
            const match = /^node_modules\/(.+)$/.exec(key);
            const entry = recordOf(value);
            if (match && entry && typeof entry.version === 'string')
                versions[match[1]] = entry.version;
        }
    }
    const dependencies = lock ? recordOf(lock.dependencies) : null;
    if (dependencies) {
        for (const [name, value] of Object.entries(dependencies)) {
            const entry = recordOf(value);
            if (entry && typeof entry.version === 'string' && !versions[name])
                versions[name] = entry.version;
        }
    }
    try {
        const text = fs.readFileSync(path.join(root, 'pnpm-lock.yaml'), 'utf8');
        for (const match of text.matchAll(/^\s{2}\/?((?:@[^/\s]+\/)?[^:\s]+)@([^:\s]+):\s*$/gm)) {
            if (!versions[match[1]])
                versions[match[1]] = match[2];
        }
    }
    catch { /* no pnpm lock */ }
    return versions;
}
function normalizeVersionMap(value) {
    if (!value || typeof value !== 'object')
        return null;
    const result = Object.create(null);
    if (value instanceof Map) {
        for (const [name, version] of value) {
            if (typeof version === 'string' && version)
                result[String(name)] = version;
        }
    }
    else {
        for (const [name, version] of Object.entries(value)) {
            if (typeof version === 'string' && version)
                result[name] = version;
        }
    }
    return result;
}
function isDependencySeverity(value) {
    return value === 'critical' || value === 'high' || value === 'medium' || value === 'low';
}
function severityLabel(value) {
    const severity = String(value == null ? '' : value).trim().toLowerCase();
    if (severity === 'moderate')
        return 'medium';
    if (severity === 'important')
        return 'high';
    if (severity === 'negligible' || severity === 'none')
        return 'low';
    if (isDependencySeverity(severity))
        return severity;
    return null;
}
export function normalizeSeverity(value) {
    return severityLabel(value) || 'medium';
}
function ratingOf(score) {
    if (score == null || !Number.isFinite(score))
        return null;
    if (score >= 9)
        return 'critical';
    if (score >= 7)
        return 'high';
    if (score >= 4)
        return 'medium';
    return 'low';
}
function metric(metrics, name) {
    return Object.prototype.hasOwnProperty.call(metrics, name) ? metrics[name] : null;
}
/** CVSS v3.0/v3.1 base score；只用于从 OSV 向量恢复严重度，不参与扫描打分。 */
function cvss3Base(vector) {
    const text = String(vector || '').trim();
    if (!/^CVSS:3\.[01]\//i.test(text))
        return null;
    const metrics = Object.create(null);
    for (const part of text.split('/').slice(1)) {
        const index = part.indexOf(':');
        if (index <= 0)
            continue;
        metrics[part.slice(0, index)] = part.slice(index + 1);
    }
    const av = CVSS3_AV[metric(metrics, 'AV') || ''];
    const ac = CVSS3_AC[metric(metrics, 'AC') || ''];
    const ui = CVSS3_UI[metric(metrics, 'UI') || ''];
    const scope = metric(metrics, 'S');
    if ((scope !== 'U' && scope !== 'C') || !av || !ac || !ui)
        return null;
    const prTable = scope === 'C' ? CVSS3_PR_CHANGED : CVSS3_PR_UNCHANGED;
    const pr = prTable[metric(metrics, 'PR') || ''];
    const c = CVSS3_CIA[metric(metrics, 'C') || ''];
    const i = CVSS3_CIA[metric(metrics, 'I') || ''];
    const a = CVSS3_CIA[metric(metrics, 'A') || ''];
    if (!pr || c === undefined || i === undefined || a === undefined)
        return null;
    const exploitability = 8.22 * av * ac * pr * ui;
    const iss = 1 - (1 - c) * (1 - i) * (1 - a);
    const impact = scope === 'C'
        ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
        : 6.42 * iss;
    if (impact <= 0)
        return 0;
    const raw = scope === 'C'
        ? Math.min(1.08 * (impact + exploitability), 10)
        : Math.min(impact + exploitability, 10);
    // CVSS v3 规范的 Roundup：避免 4.000000001 变成 4.1，也避免 4.000000000 变成 4.1。
    const intInput = Math.round(raw * 100000);
    const rounded = intInput % 10000 === 0 ? intInput / 100000 : (Math.floor(intInput / 10000) + 1) / 10;
    return Math.min(10, rounded);
}
function cvss2Base(vector) {
    const text = String(vector || '').trim();
    if (!/^AV:/.test(text) || !/\/(AU|C):/.test(text))
        return null;
    const metrics = Object.create(null);
    for (const part of text.split('/')) {
        const index = part.indexOf(':');
        if (index <= 0)
            continue;
        metrics[part.slice(0, index)] = part.slice(index + 1);
    }
    const av = CVSS2_AV[metric(metrics, 'AV') || ''];
    const ac = CVSS2_AC[metric(metrics, 'AC') || ''];
    const au = CVSS2_AU[metric(metrics, 'Au') || metric(metrics, 'AU') || ''];
    const c = CVSS2_CIA[metric(metrics, 'C') || ''];
    const i = CVSS2_CIA[metric(metrics, 'I') || ''];
    const a = CVSS2_CIA[metric(metrics, 'A') || ''];
    if (!av || !ac || !au || c === undefined || i === undefined || a === undefined)
        return null;
    const impact = 10.41 * (1 - (1 - c) * (1 - i) * (1 - a));
    const exploitability = 20 * av * ac * au;
    const f = impact === 0 ? 0 : 1.176;
    return Math.round(((0.6 * impact) + (0.4 * exploitability) - 1.5) * f * 10) / 10;
}
function scoreFromCvss(value, type = '') {
    if (typeof value === 'number' && Number.isFinite(value))
        return value;
    const text = String(value == null ? '' : value).trim();
    if (!text)
        return null;
    if (/^\d+(?:\.\d+)?$/.test(text))
        return Number(text);
    const kind = String(type || '').toUpperCase();
    if (kind.includes('V2') || (/^AV:/.test(text) && !/^CVSS:/i.test(text)))
        return cvss2Base(text);
    return cvss3Base(text);
}
function severityFromRecord(record) {
    const root = recordOf(record);
    if (!root)
        return { severity: 'medium', known: false };
    const holders = [];
    for (const key of ['database_specific', 'ecosystem_specific']) {
        const holder = recordOf(root[key]);
        if (holder)
            holders.push(holder);
    }
    for (const affected of arrayOf(root.affected) || []) {
        const affectedRecord = recordOf(affected);
        if (!affectedRecord)
            continue;
        for (const key of ['database_specific', 'ecosystem_specific']) {
            const holder = recordOf(affectedRecord[key]);
            if (holder)
                holders.push(holder);
        }
    }
    for (const holder of holders) {
        for (const key of ['severity', 'cvss_severity', 'cvssSeverity']) {
            const label = severityLabel(holder[key]);
            if (label)
                return { severity: label, known: true };
        }
        const cvss = recordOf(holder.cvss);
        if (cvss) {
            const label = severityLabel(cvss.severity);
            if (label)
                return { severity: label, known: true };
            const score = Number(cvss.score);
            const rating = ratingOf(score);
            if (rating)
                return { severity: rating, known: true };
        }
    }
    for (const entry of arrayOf(root.severity) || []) {
        const item = recordOf(entry);
        if (!item)
            continue;
        const label = severityLabel(item.severity);
        if (label)
            return { severity: label, known: true };
        const score = scoreFromCvss(item.score, item.type);
        const rating = ratingOf(score);
        if (rating)
            return { severity: rating, known: true };
    }
    return { severity: 'medium', known: false };
}
function normalizeVuln(record, id) {
    const raw = recordOf(record) ?? {};
    const severity = severityFromRecord(raw);
    const summary = String(raw.summary || raw.details || '').replace(/\s+/g, ' ').trim().slice(0, 500);
    const rawAliases = arrayOf(raw.aliases);
    const aliases = rawAliases ? rawAliases.map(String).slice(0, 20) : [];
    return {
        id: String(raw.id || id || ''),
        summary,
        severity: severity.severity,
        severityKnown: severity.known,
        aliases,
    };
}
function worstOf(list) {
    let worst = 'low';
    for (const item of list) {
        const severity = normalizeSeverity(item.severity);
        if (RANK[severity] > RANK[worst])
            worst = severity;
    }
    return worst;
}
function osvQuery(request, fetchOptions) {
    return fetchJson(OSV_URL, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ queries: request }),
        timeoutMs: fetchOptions.timeoutMs,
        signal: fetchOptions.signal,
        fetchImpl: fetchOptions.fetchImpl,
    });
}
function osvVuln(id, fetchOptions) {
    return fetchJson(OSV_VULN_URL + encodeURIComponent(id), {
        method: 'GET',
        timeoutMs: fetchOptions.timeoutMs,
        signal: fetchOptions.signal,
        fetchImpl: fetchOptions.fetchImpl,
    });
}
function npmBulk(versions, fetchOptions) {
    const body = {};
    for (const [name, version] of Object.entries(versions))
        body[name] = [version];
    return fetchJson(NPM_BULK_URL, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
        timeoutMs: fetchOptions.timeoutMs,
        signal: fetchOptions.signal,
        fetchImpl: fetchOptions.fetchImpl,
    });
}
async function mapLimit(items, limit, worker) {
    const results = new Array(items.length);
    let next = 0;
    async function run() {
        for (;;) {
            const index = next;
            next += 1;
            if (index >= items.length)
                return;
            results[index] = await worker(items[index], index);
        }
    }
    const count = Math.min(limit, items.length);
    await Promise.all(Array.from({ length: count }, () => run()));
    return results;
}
const SCRIPT_HOOKS = ['preinstall', 'install', 'postinstall'];
export async function auditDependencies(input = {}) {
    const { manifest, lock, root, options = {} } = input;
    const externalSignal = input.signal || options.signal || null;
    const fetchImpl = input.fetchImpl || options.fetchImpl;
    const requestedTimeout = Number(input.depsTimeoutMs ?? options.depsTimeoutMs);
    const timeoutMs = Number.isFinite(requestedTimeout) && requestedTimeout > 0 ? requestedTimeout : DEPS_TIMEOUT_MS;
    throwIfAborted(externalSignal);
    const findings = [];
    const notes = [];
    const advisories = [];
    const maxAdvisories = Math.max(1, Number(LIMITS.maxAdvisories) || 100);
    let advisoriesTruncated = false;
    function addAdvisoryLine(line) {
        if (advisories.length < maxAdvisories)
            advisories.push(line);
        else
            advisoriesTruncated = true;
    }
    if (!manifest || !manifest.runtimeDeps) {
        return { findings, notes, advisories, status: 'off', source: null, checked: 0, unresolved: 0 };
    }
    const entries = Object.entries(manifest.runtimeDeps).slice(0, LIMITS.maxDeps);
    if (!entries.length) {
        return { findings, notes, advisories, status: 'off', source: null, checked: 0, unresolved: 0 };
    }
    // 预先给好的 map 优先；只有没给版本表时才回退读盘。
    // 老 lock 对象只有 installScripts、没有版本表，因此仍会读 root 的 lock 文件。
    const lockRecord = recordOf(lock);
    const supplied = normalizeVersionMap(input.lockVersions)
        || normalizeVersionMap(options.lockVersions)
        || normalizeVersionMap(lockRecord && (lockRecord.versions || lockRecord.lockVersions));
    let rootLockVersions = null;
    function lockVersionOf(name) {
        if (supplied)
            return supplied[name] || null;
        if (!root)
            return null;
        if (!rootLockVersions)
            rootLockVersions = readLockVersions(root);
        return rootLockVersions[name] || null;
    }
    const versions = Object.create(null);
    const scriptsByName = Object.create(null);
    const unresolved = [];
    for (const [name, spec] of entries) {
        // 每个已安装依赖只读一次 package.json，版本和脚本共用。
        const installed = readInstalledPackage(root, name);
        if (installed.scripts)
            scriptsByName[name] = installed.scripts;
        const version = installed.version || lockVersionOf(name) || exactVersion(spec);
        if (version)
            versions[name] = version;
        else
            unresolved.push(name);
    }
    if (unresolved.length) {
        notes.push(unresolved.length + ' 个依赖版本无法确定（范围/别名/git 依赖），未查漏洞：'
            + unresolved.slice(0, 6).join('、') + (unresolved.length > 6 ? '…' : ''));
    }
    for (const [name, scripts] of Object.entries(scriptsByName)) {
        for (const [hook, command] of Object.entries(scripts)) {
            if (!SCRIPT_HOOKS.includes(hook))
                continue;
            findings.push(createFinding({
                id: 'dep-install-script:' + name,
                ruleId: 'supply.dep-install-script',
                family: 'supply',
                severity: /https?:\/\//i.test(command) || /(?:curl|wget|iwr|Invoke-Expression)/i.test(command) ? 'high' : 'medium',
                confidence: 'high',
                category: 'supply',
                title: '依赖 ' + name + ' 会在 ' + hook + ' 时执行命令',
                detail: '依赖的安装脚本也会执行任意代码；未执行，仅静态读取。',
                remediation: '逐个确认，必要时 --ignore-scripts。',
                file: 'node_modules/' + name + '/package.json',
                line: 0,
                count: 1,
                evidence: [{ text: hook + ': ' + command.slice(0, 200), kind: 'config' }],
            }));
        }
    }
    const checked = Object.keys(versions).length;
    function summary(extra = {}) {
        if (advisoriesTruncated)
            notes.push('依赖漏洞摘要超过上限，只保留前 ' + maxAdvisories + ' 条');
        notes.push('依赖审查：确定版本 ' + checked + ' 个，未解析 ' + unresolved.length + ' 个');
        return {
            findings,
            notes,
            advisories,
            advisoriesTruncated,
            checked,
            unresolved: unresolved.length,
            ...extra,
        };
    }
    if (!checked) {
        notes.push('没有可确定版本的依赖，未查询漏洞库');
        return summary({ status: 'unavailable', source: null });
    }
    const budget = makeBudget(externalSignal, timeoutMs);
    try {
        const request = Object.entries(versions).map(([name, version]) => ({ package: { name, ecosystem: 'npm' }, version }));
        const budgeted = () => ({
            timeoutMs: Math.max(1, budget.remaining()),
            signal: budget.signal,
            fetchImpl,
        });
        let source = null;
        let status = 'unavailable';
        let querySucceeded = false;
        let batchSucceeded = false;
        let hydrationFailed = 0;
        let unknownSeverity = 0;
        let totalVulns = 0;
        let nextPage = false;
        let lastError = null;
        try {
            throwIfAborted(externalSignal);
            if (budget.remaining() <= 0)
                throw new DOMException('依赖审计超时', 'TimeoutError');
            const batch = recordOf(await osvQuery(request, budgeted()));
            const results = batch ? arrayOf(batch.results) : null;
            if (!batch || !results || results.length !== request.length) {
                throw new Error('OSV 批量响应格式不完整');
            }
            batchSucceeded = true;
            for (const item of results) {
                const entry = recordOf(item);
                if (entry && entry.next_page_token)
                    nextPage = true;
            }
            if (batch.next_page_token)
                nextPage = true;
            const inlineById = new Map();
            const orderByIndex = [];
            for (const item of results) {
                const entry = recordOf(item);
                const refs = (entry && arrayOf(entry.vulns)) || [];
                const ids = [];
                for (const ref of refs) {
                    const refRecord = recordOf(ref);
                    const id = refRecord && refRecord.id != null ? String(refRecord.id) : '';
                    if (!id)
                        continue;
                    if (!inlineById.has(id))
                        inlineById.set(id, ref);
                    if (!ids.includes(id))
                        ids.push(id);
                }
                orderByIndex.push(ids);
            }
            const uniqueIds = [...inlineById.keys()];
            const details = new Map();
            const hydrateResults = await mapLimit(uniqueIds, DETAIL_CONCURRENCY, async (id) => {
                if (budget.externalAborted())
                    throw abortReason(externalSignal);
                const cached = cachedDetail(id);
                if (cached)
                    return { id, value: cached, ok: true };
                if (budget.expired())
                    return { id, ok: false };
                try {
                    const record = await osvVuln(id, budgeted());
                    const normalized = normalizeVuln(record, id);
                    cacheDetail(id, normalized);
                    return { id, value: normalized, ok: true };
                }
                catch (error) {
                    if (budget.externalAborted())
                        throw abortReason(externalSignal);
                    return { id, ok: false, error };
                }
            });
            hydrationFailed = 0;
            for (const entry of hydrateResults) {
                if (entry.ok)
                    details.set(entry.id, entry.value);
                else
                    hydrationFailed += 1;
            }
            for (let index = 0; index < request.length; index += 1) {
                const name = request[index].package.name;
                const version = request[index].version;
                const ids = orderByIndex[index];
                if (!ids.length)
                    continue;
                const list = ids.map((id) => details.get(id) ?? normalizeVuln(inlineById.get(id), id))
                    .sort((a, b) => RANK[b.severity] - RANK[a.severity] || String(a.id).localeCompare(String(b.id)));
                totalVulns += list.length;
                for (const item of list)
                    if (!item.severityKnown)
                        unknownSeverity += 1;
                const worst = worstOf(list);
                findings.push(createFinding({
                    id: 'dep-vuln:' + name,
                    ruleId: 'supply.dep-vuln',
                    family: 'supply',
                    severity: worst,
                    confidence: 'high',
                    category: 'supply',
                    title: '依赖 ' + name + '@' + version + ' 有 ' + list.length + ' 条已知漏洞（最高' + CN[worst] + '）',
                    detail: '来自 OSV 数据库；只查了版本，没有执行依赖代码。',
                    remediation: '升级到修复版本或替换依赖。',
                    file: 'package.json',
                    line: 0,
                    count: 1,
                    evidence: list.slice(0, 6).map((item) => '[' + CN[item.severity] + '] ' + item.id + ' '
                        + (item.summary ? String(item.summary).slice(0, 120) : '（无摘要）')),
                }));
                addAdvisoryLine(name + '@' + version + '：' + worst + '（' + list.length + '）');
            }
            source = 'osv';
            querySucceeded = true;
            status = hydrationFailed > 0 || nextPage || unresolved.length ? 'partial' : 'ok';
            if (hydrationFailed) {
                notes.push(hydrationFailed + ' 个 OSV 漏洞详情未取到，已退回批量结果中的字段；'
                    + (unknownSeverity ? '严重度未知的按中等计，需要人工核对。' : '严重度可能不完整。'));
            }
            if (nextPage)
                notes.push('OSV 结果还有下一页，未查询的漏洞未包含在本次结论中。');
            if (unknownSeverity) {
                notes.push(unknownSeverity + ' 个漏洞缺少可用严重度（只给了 CVSS v4 等无法解析的向量），按中等记录。');
            }
        }
        catch (osvError) {
            if (externalSignal && externalSignal.aborted)
                throw abortReason(externalSignal);
            lastError = osvError;
            if (!batchSucceeded) {
                if (budget.expired() || isTimeoutError(osvError)) {
                    notes.push('OSV 查询超时（总预算 ' + timeoutMs + ' ms），没有足够时间再查 npm advisory：' + errorText(osvError));
                    return summary({ status: 'unavailable', source: null });
                }
                notes.push('OSV 查询失败，尝试 npm advisory：' + errorText(osvError));
                try {
                    throwIfAborted(externalSignal);
                    if (budget.remaining() <= 0)
                        throw new DOMException('依赖审计超时', 'TimeoutError');
                    const data = await npmBulk(versions, budgeted());
                    if (!data || typeof data !== 'object' || Array.isArray(data))
                        throw new Error('npm advisory 响应格式异常');
                    for (const [name, rawList] of Object.entries(data)) {
                        if (!Object.prototype.hasOwnProperty.call(versions, name))
                            continue;
                        const rawAdvisories = arrayOf(rawList);
                        if (!rawAdvisories || !rawAdvisories.length)
                            continue;
                        const list = rawAdvisories
                            .map((item) => recordOf(item))
                            .filter((item) => item !== null)
                            .map((item) => ({
                            title: String(item.title || item.id || item.url || '（无摘要）'),
                            severity: normalizeSeverity(item.severity),
                        }))
                            .sort((a, b) => RANK[b.severity] - RANK[a.severity]);
                        if (!list.length)
                            continue;
                        const worst = worstOf(list);
                        findings.push(createFinding({
                            id: 'dep-vuln:' + name,
                            ruleId: 'supply.dep-vuln',
                            family: 'supply',
                            severity: worst,
                            confidence: 'high',
                            category: 'supply',
                            title: '依赖 ' + name + '@' + versions[name] + ' 有 ' + list.length + ' 条已知漏洞（最高' + CN[worst] + '）',
                            detail: '来自 npm advisory 数据库；只查了版本。',
                            remediation: '升级到修复版本或替换依赖。',
                            file: 'package.json', line: 0, count: 1,
                            evidence: list.slice(0, 6).map((item) => '[' + CN[item.severity] + '] ' + item.title),
                        }));
                        addAdvisoryLine(name + '@' + versions[name] + '：' + worst + '（' + list.length + '）');
                    }
                    source = 'npm';
                    querySucceeded = true;
                    status = unresolved.length ? 'partial' : 'ok';
                }
                catch (fallbackError) {
                    if (externalSignal && externalSignal.aborted)
                        throw abortReason(externalSignal);
                    notes.push('依赖漏洞查询失败（OSV 与 npm advisory 均未完成）：' + errorText(fallbackError));
                    return summary({ status: 'unavailable', source: null });
                }
            }
            else {
                // 批查询成功、后续处理或补详情阶段出错：保留已得到的结果，不误报为完整。
                notes.push('OSV 漏洞详情处理未完成：' + errorText(osvError));
                status = 'partial';
            }
        }
        if (source === 'osv') {
            if (totalVulns) {
                notes.push('OSV 补详情：' + Math.max(0, totalVulns - unknownSeverity) + '/' + totalVulns + ' 条严重度已识别'
                    + (hydrationFailed ? '，' + hydrationFailed + ' 个详情失败' : ''));
            }
        }
        else if (source === 'npm') {
            notes.push('漏洞查询来源：npm advisory（OSV 未完成）');
        }
        if (!querySucceeded)
            status = 'unavailable';
        return summary({ status, source, lastError: lastError ? errorText(lastError, 160) : undefined });
    }
    finally {
        budget.close();
    }
}
export function lockInstallScripts(lock) {
    const record = recordOf(lock);
    const scripts = record ? record.installScripts : null;
    return Array.isArray(scripts) ? scripts : [];
}
