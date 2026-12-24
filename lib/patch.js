const SECURITY_TARGET_RE = /secaudit|security[-_ ]?audit|auditor|security[-_ ]?guard|安装闸门|安全审查/i;
function unquote(value) {
    const text = String(value || '').trim();
    if ((text.startsWith('"') && text.endsWith('"')) || (text.startsWith("'") && text.endsWith("'"))) {
        return text.slice(1, -1);
    }
    return text.split(/\s+#/)[0].trim();
}
function fieldValue(text, name) {
    const match = new RegExp('^\\s*(?:-\\s*)?' + name + '\\s*:\\s*(.+)$').exec(String(text || ''));
    return match ? unquote(match[1]) : '';
}
function flowId(text) {
    const match = /(?:^|[{,\s])id\s*:\s*(?:"([^"]+)"|'([^']+)'|([^,\s}]+))/.exec(String(text || ''));
    return match ? (match[1] || match[2] || match[3] || '') : '';
}
export function scanPatch(text) {
    const facts = { hasJs: false, jsLine: 0, overrides: [], disables: [], inserts: [], removes: [] };
    const lines = String(text || '').split(/\r?\n/);
    let mode = null;
    let lastId = '';
    let itemHasId = false;
    for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i];
        const lineNo = i + 1;
        if (/!!js/.test(line)) {
            facts.hasJs = true;
            if (!facts.jsLine)
                facts.jsLine = lineNo;
        }
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#'))
            continue;
        const indent = (/^\s*/.exec(line) || [''])[0].length;
        const isSeq = /^-\s+/.test(trimmed);
        // 顶层 `- ...` 开始一个新条目；DSH 的真实 override 正是 `- id: <target>`。
        if (indent === 0 && isSeq) {
            const payload = trimmed.replace(/^-\s+/, '').trim();
            mode = null;
            lastId = '';
            itemHasId = false;
            if (/^(?:insert|override|remove)\s*:/.test(payload)) {
                const kindMatch = /^(insert|override|remove)/.exec(payload);
                const kind = (kindMatch ? kindMatch[1] : '');
                mode = kind === 'override' ? 'override-legacy' : kind;
                if (payload.includes('{') && payload.includes('disabled') && /disabled\s*:\s*true\b/.test(payload)) {
                    // 例如 `- override: {id: secaudit, disabled: true}`
                    const inline = flowId(payload);
                    if (inline) {
                        lastId = inline;
                        if (kind === 'override')
                            facts.overrides.push({ id: inline, line: lineNo });
                        if (kind === 'remove')
                            facts.removes.push({ id: inline, line: lineNo });
                    }
                }
            }
            else if (payload.startsWith('{')) {
                const id = flowId(payload);
                if (id) {
                    lastId = id;
                    itemHasId = true;
                    mode = 'override-item';
                    facts.overrides.push({ id, line: lineNo });
                }
            }
            else {
                const id = fieldValue(payload, 'id');
                if (id) {
                    lastId = id;
                    itemHasId = true;
                    mode = 'override-item';
                    facts.overrides.push({ id, line: lineNo });
                }
                else {
                    const name = fieldValue(payload, 'name');
                    if (name)
                        facts.inserts.push({ id: name, line: lineNo });
                    const disable = fieldValue(payload, 'disable');
                    if (disable)
                        facts.disables.push({ id: disable, line: lineNo });
                }
            }
        }
        else if (indent === 0) {
            // 非数组顶层键：兼容旧的 override:/remove:/insert: 包裹写法。
            if (/^\s*insert\s*:/.test(line)) {
                mode = 'insert';
                continue;
            }
            if (/^\s*override\s*:/.test(line)) {
                mode = 'override-legacy';
                lastId = '';
                itemHasId = false;
                continue;
            }
            if (/^\s*remove\s*:/.test(line)) {
                mode = 'remove';
                lastId = '';
                itemHasId = false;
                continue;
            }
        }
        else if ((mode === 'override-legacy' && !itemHasId) || mode === 'remove' || mode === 'insert') {
            const id = fieldValue(trimmed, 'id');
            if (id) {
                lastId = id;
                itemHasId = true;
                if (mode === 'override-legacy')
                    facts.overrides.push({ id, line: lineNo });
                else if (mode === 'remove')
                    facts.removes.push({ id, line: lineNo });
                else
                    facts.inserts.push({ id, line: lineNo });
            }
            if (mode === 'insert') {
                const name = fieldValue(trimmed, 'name');
                if (name)
                    facts.inserts.push({ id: name, line: lineNo });
            }
            const disable = fieldValue(trimmed, 'disable');
            if (disable)
                facts.disables.push({ id: disable, line: lineNo });
        }
        // disabled: true 只作用于当前 override；insert 列表里的新节点不算禁用现有安全插件。
        if (/^\s*disabled\s*:\s*true\b/.test(line) || /disabled\s*:\s*true\b/.test(line)) {
            if ((mode === 'override-item' || mode === 'override-legacy') && lastId) {
                facts.disables.push({ id: lastId, line: lineNo });
            }
        }
    }
    return facts;
}
export function patchSignals(facts, file, flags, signal) {
    const signals = [];
    if (facts.hasJs) {
        signals.push(signal('dsh.patch-js', file, facts.jsLine, '!!js', flags));
    }
    for (const item of facts.overrides) {
        if (SECURITY_TARGET_RE.test(item.id))
            signals.push(signal('dsh.override-security', file, item.line, item.id, flags));
    }
    for (const item of facts.disables) {
        if (SECURITY_TARGET_RE.test(item.id))
            signals.push(signal('dsh.disable-security', file, item.line, item.id, flags));
    }
    if (facts.overrides.length)
        signals.push(signal('dsh.patch-override', file, facts.overrides[0].line, facts.overrides.length + ' 处 override', flags));
    if (facts.disables.length)
        signals.push(signal('dsh.patch-disable', file, facts.disables[0].line, facts.disables.length + ' 处 disable', flags));
    return signals.filter((item) => Boolean(item));
}
export const PATCH_META = {
    'dsh.patch-js': { family: 'dsh', severity: 'critical', confidence: 'high', kind: 'config' },
    'dsh.override-security': { family: 'dsh', severity: 'critical', confidence: 'high', kind: 'config' },
    'dsh.disable-security': { family: 'dsh', severity: 'critical', confidence: 'high', kind: 'config' },
    'dsh.patch-override': { family: 'dsh', severity: 'high', confidence: 'high', kind: 'config' },
    'dsh.patch-disable': { family: 'dsh', severity: 'medium', confidence: 'high', kind: 'config' },
};
