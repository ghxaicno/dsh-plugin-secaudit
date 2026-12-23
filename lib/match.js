/**
 * 规则匹配：把规则表落到文本上，产出 Signal。
 */
import { LIMITS } from './const.js';
import { RULES, STRUCTURAL_RULES } from './rules.js';
import { createSignal } from './schema.js';
import { lineFromIndex, lineIndex, trimEvidence } from './util.js';
const DOWNGRADE = { high: 'medium', medium: 'low', low: 'low' };
// 每条规则只编译一次，按上下文分组；每次匹配前重置 lastIndex，避免跨文件状态泄漏。
const COMPILED_RULES = RULES.flatMap((rule) => {
    const source = rule.re;
    if (!source)
        return [];
    const flags = source.flags.includes('g') ? source.flags : source.flags + 'g';
    return [{ rule, re: new RegExp(source.source, flags), kinds: Array.isArray(rule.on) ? rule.on : [] }];
});
const RULES_BY_KIND = new Map();
for (const entry of COMPILED_RULES) {
    for (const kind of entry.kinds) {
        let bucket = RULES_BY_KIND.get(kind);
        if (!bucket) {
            bucket = [];
            RULES_BY_KIND.set(kind, bucket);
        }
        bucket.push(entry);
    }
}
/**
 * 弱上下文（测试/工具脚本/构建产物/类型声明/第三方代码）只降一档，最低 low；
 * 多个弱上下文同时成立也只降一次。
 */
export function downgradeConfidence(confidence, flags, severity = '') {
    // 路径上下文只降低 high/medium/low 的判断把握；critical 不因放在 dist/vendor 而降档。
    if (severity === 'critical')
        return confidence;
    if (!flags)
        return confidence;
    if (flags.testish || flags.tooling || flags.generated || flags.declaration || flags.vendor) {
        return DOWNGRADE[confidence] || 'low';
    }
    return confidence;
}
/**
 * @returns {{rule: object, line: number, evidence: string}[]}
 */
export function collectMatches(text, kinds, limit = 20, accept = null) {
    const findings = [];
    const kindList = Array.isArray(kinds) ? kinds : [kinds];
    let candidates;
    if (kindList.length === 1)
        candidates = RULES_BY_KIND.get(kindList[0]) || [];
    else {
        const seen = new Set();
        candidates = [];
        for (const kind of kindList) {
            for (const entry of RULES_BY_KIND.get(kind) || []) {
                if (seen.has(entry))
                    continue;
                seen.add(entry);
                candidates.push(entry);
            }
        }
        candidates.sort((a, b) => COMPILED_RULES.indexOf(a) - COMPILED_RULES.indexOf(b));
    }
    let lines = null;
    for (const { rule, re } of candidates) {
        if (typeof accept === 'function' && !accept(rule))
            continue;
        let match;
        let count = 0;
        re.lastIndex = 0;
        while ((match = re.exec(text)) !== null) {
            if (match[0].length === 0) {
                re.lastIndex += 1;
                continue;
            }
            if (!lines)
                lines = lineIndex(text);
            findings.push({ rule, line: lineFromIndex(lines, match.index), evidence: trimEvidence(match[0]) });
            count += 1;
            if (count >= limit)
                break;
        }
        re.lastIndex = 0;
    }
    return findings;
}
export function signalForMatch(rule, file, line, evidence, flags, kind = 'code') {
    const severity = rule.capability ? 'info' : rule.severity;
    return createSignal({
        ruleId: rule.id,
        family: rule.family,
        severity,
        confidence: downgradeConfidence(rule.confidence, flags, severity),
        file,
        line,
        evidence: { text: trimEvidence(evidence), kind },
        context: flags,
    });
}
export function structuralSignal(ruleId, file, line, evidence, flags) {
    const meta = STRUCTURAL_RULES[ruleId];
    if (!meta)
        return null;
    return createSignal({
        ruleId,
        family: meta.family,
        severity: meta.severity,
        confidence: downgradeConfidence(meta.confidence, flags, meta.severity),
        file,
        line,
        evidence: { text: trimEvidence(evidence), kind: 'code' },
        context: flags,
    });
}
/** 通用 finding 元信息（非规则表里的固定项）。 */
export function metaSignal(ruleId, file, line, evidence, flags, meta) {
    const severity = meta.severity || 'medium';
    return createSignal({
        ruleId,
        family: meta.family || 'other',
        severity,
        confidence: downgradeConfidence(meta.confidence || 'medium', flags, severity),
        file,
        line,
        evidence: { text: trimEvidence(evidence), kind: meta.kind || 'code' },
        context: flags,
    });
}
export const MAX_SIGNALS_PER_FILE = 400;
export const MAX_MATCHES_PER_RULE = Math.min(20, LIMITS.maxEvidencePerRule);
