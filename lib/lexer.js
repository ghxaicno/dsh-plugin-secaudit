/**
 * secaudit 2.0 JS 词法器。
 *
 * 目标：不依赖第三方解析器，把 JS/TS 源码切成 token，并生成与源码等长的
 * masked 文本——注释/字符串/模板/正则的整段内容替换成空格（换行保留），
 * 其余代码原样。上层扫描器可以只在 masked 上跑代码正则，再用 offset 回查
 * 原文，避免「注释里的 fetch(」这类误报。
 *
 * 词法错误不抛异常：未闭合的字符串/注释/模板/正则记到 errors，尽量返回
 * 可用 token。正则与除号的歧义按前一个有意义 token 的常见规则判断。
 */
/** 这些关键字后面的 '/' 是正则字面量，不是除号。 */
const REGEX_AFTER_KEYWORDS = new Set([
    'await', 'case', 'delete', 'do', 'else', 'in', 'instanceof', 'new', 'of',
    'return', 'throw', 'typeof', 'void', 'yield',
]);
/** 所有多字符/单字符标点，按长度从长到短分组，保证最长匹配。 */
const PUNCTUATORS = [
    '>>>=', '===', '!==', '**=', '>>>', '<<=', '>>=', '&&=', '||=', '??=', '...',
    '=>', '==', '!=', '<=', '>=', '&&', '||', '??', '?.', '++', '--',
    '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '**', '<<', '>>',
    '{', '}', '(', ')', '[', ']', ';', ',', '<', '>', '+', '-', '*', '%',
    '&', '|', '^', '!', '~', '?', ':', '=', '.', '/', '#',
];
const PUNCT_BY_FIRST = new Map();
for (const op of [...PUNCTUATORS].sort((a, b) => b.length - a.length)) {
    const first = op.charAt(0);
    let list = PUNCT_BY_FIRST.get(first);
    if (!list) {
        list = [];
        PUNCT_BY_FIRST.set(first, list);
    }
    list.push(op);
}
const UNICODE_ID_START = /[\p{ID_Start}$_]/u;
const UNICODE_ID_CONTINUE = /[\p{ID_Continue}$_\u200C\u200D]/u;
const MASK_RE = /[^\r\n\u2028\u2029]/g;
function isLineBreakCode(code) {
    return code === 10 || code === 13 || code === 0x2028 || code === 0x2029;
}
function isWhitespaceCode(code) {
    if (code === 32 || (code >= 9 && code <= 13))
        return true;
    if (code === 0xA0 || code === 0xFEFF || code === 0x1680)
        return true;
    if (code >= 0x2000 && code <= 0x200A)
        return true;
    return code === 0x2028 || code === 0x2029 || code === 0x202F || code === 0x205F || code === 0x3000;
}
function isDigitCode(code) {
    return code >= 48 && code <= 57;
}
function isHexDigitCode(code) {
    return (code >= 48 && code <= 57) || (code >= 65 && code <= 70) || (code >= 97 && code <= 102);
}
function isAsciiLetterCode(code) {
    return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}
function isIdentStartCode(code) {
    if ((code >= 65 && code <= 90) || (code >= 97 && code <= 122))
        return true;
    if (code === 36 || code === 95)
        return true;
    if (code > 127)
        return UNICODE_ID_START.test(String.fromCharCode(code));
    return false;
}
function isIdentContinueCode(code) {
    if ((code >= 65 && code <= 90) || (code >= 97 && code <= 122))
        return true;
    if (isDigitCode(code) || code === 36 || code === 95)
        return true;
    if (code > 127)
        return UNICODE_ID_CONTINUE.test(String.fromCharCode(code));
    return false;
}
function blankNonNewlines(chunk) {
    return chunk.replace(MASK_RE, ' ');
}
/**
 * 切词并生成 masked。
 * @param {string} source
 * @returns {LexResult}
 */
export function tokenize(source) {
    const text = typeof source === 'string' ? source : String(source == null ? '' : source);
    const len = text.length;
    const tokens = [];
    const errors = [];
    // 先收集所有换行位置，行号用单调游标 + 二分（错误位置用）计算。
    const breaks = [];
    for (let i = 0; i < len; i += 1) {
        const code = text.charCodeAt(i);
        if (code === 10) {
            breaks.push(i);
        }
        else if (code === 13) {
            breaks.push(i);
            if (text.charCodeAt(i + 1) === 10)
                i += 1;
        }
        else if (code === 0x2028 || code === 0x2029) {
            breaks.push(i);
        }
    }
    let breakCursor = 0;
    function lineAt(offset) {
        while (breakCursor < breaks.length && breaks[breakCursor] < offset)
            breakCursor += 1;
        return breakCursor + 1;
    }
    function lineAtBinary(offset) {
        let lo = 0;
        let hi = breaks.length;
        while (lo < hi) {
            const mid = (lo + hi) >> 1;
            if (breaks[mid] < offset)
                lo = mid + 1;
            else
                hi = mid;
        }
        return lo + 1;
    }
    function pushError(code, message, offset) {
        errors.push({ code, message, line: lineAtBinary(offset), offset });
    }
    function pushToken(type, start, end, value) {
        const raw = text.slice(start, end);
        const line = lineAt(start);
        const endLine = lineAt(end > start ? end - 1 : start);
        const token = { type, value: value === undefined ? raw : value, raw, start, end, line, endLine };
        tokens.push(token);
        return token;
    }
    /** 给模板 token 附上本层表达式区间和“把表达式替换为空格的准字符串”。 */
    function attachTemplateExpressions(token, collected, closedEnd) {
        if (!collected.length)
            return;
        const valueStart = token.start + 1;
        const expressions = collected.map((item) => ({
            start: item.start,
            end: item.end,
            outerStart: item.outerStart,
            outerEnd: Math.min(closedEnd > 0 ? closedEnd - 1 : token.end, item.outerEnd),
            line: lineAtBinary(item.start),
        }));
        token.expressions = expressions;
        const value = token.value;
        const parts = [];
        let cursor = 0;
        for (const item of expressions) {
            const from = Math.max(cursor, Math.min(value.length, item.outerStart - valueStart));
            const to = Math.max(from, Math.min(value.length, item.outerEnd - valueStart));
            if (from > cursor)
                parts.push(value.slice(cursor, from));
            parts.push(' '.repeat(to - from));
            cursor = to;
        }
        if (cursor < value.length)
            parts.push(value.slice(cursor));
        token.quasi = parts.join('');
    }
    /** 读转义序列，返回 { value, end }。 */
    function readEscape(start) {
        const next = start + 1;
        if (next >= len)
            return { end: next, value: '' };
        const code = text.charCodeAt(next);
        if (code === 110)
            return { end: next + 1, value: '\n' };
        if (code === 114)
            return { end: next + 1, value: '\r' };
        if (code === 116)
            return { end: next + 1, value: '\t' };
        if (code === 98)
            return { end: next + 1, value: '\b' };
        if (code === 102)
            return { end: next + 1, value: '\f' };
        if (code === 118)
            return { end: next + 1, value: '\v' };
        if (code >= 48 && code <= 55) {
            // 旧式八进制转义（\012 → 换行、\101 → 'A'）；单独的 \0 是 NUL。
            let j = next;
            let octal = '';
            while (j < len && octal.length < 3) {
                const oc = text.charCodeAt(j);
                if (oc >= 48 && oc <= 55) {
                    octal += text[j];
                    j += 1;
                }
                else {
                    break;
                }
            }
            const value = octal.length > 1 ? String.fromCharCode(parseInt(octal, 8)) : '\u0000';
            return { end: j, value };
        }
        if (code === 120) {
            const hex = text.slice(next + 1, next + 3);
            if (hex.length === 2 && /^[0-9a-fA-F]{2}$/.test(hex)) {
                return { end: next + 3, value: String.fromCharCode(parseInt(hex, 16)) };
            }
            return { end: next + 1, value: 'x' };
        }
        if (code === 117) {
            if (text.charCodeAt(next + 1) === 123) {
                const close = text.indexOf('}', next + 2);
                if (close > next + 2) {
                    const hex = text.slice(next + 2, close);
                    if (/^[0-9a-fA-F]{1,6}$/.test(hex)) {
                        const point = parseInt(hex, 16);
                        if (point >= 0 && point <= 0x10FFFF) {
                            return { end: close + 1, value: String.fromCodePoint(point) };
                        }
                    }
                }
                return { end: next + 1, value: 'u' };
            }
            const hex = text.slice(next + 1, next + 5);
            if (hex.length === 4 && /^[0-9a-fA-F]{4}$/.test(hex)) {
                return { end: next + 5, value: String.fromCharCode(parseInt(hex, 16)) };
            }
            return { end: next + 1, value: 'u' };
        }
        if (code === 10)
            return { end: next + 1, value: '' };
        if (code === 13) {
            let j = next + 1;
            if (text.charCodeAt(j) === 10)
                j += 1;
            return { end: j, value: '' };
        }
        if (code === 0x2028 || code === 0x2029)
            return { end: next + 1, value: '' };
        return { end: next + 1, value: text.slice(next, next + 1) };
    }
    /** 读字符串字面量（开始位置是引号），未闭合时 end 指向换行/EOF。 */
    function readString(start) {
        const quote = text.charCodeAt(start);
        let i = start + 1;
        let value = '';
        let chunkStart = i;
        while (i < len) {
            const code = text.charCodeAt(i);
            if (code === quote) {
                value += text.slice(chunkStart, i);
                return { end: i + 1, value, closed: true };
            }
            if (code === 92) {
                value += text.slice(chunkStart, i);
                const esc = readEscape(i);
                value += esc.value;
                i = esc.end;
                chunkStart = i;
                continue;
            }
            if (code === 10 || code === 13) {
                value += text.slice(chunkStart, i);
                return { end: i, value, closed: false };
            }
            i += 1;
        }
        value += text.slice(chunkStart, len);
        return { end: len, value, closed: false };
    }
    function readNumberEnd(start) {
        const first = text.charCodeAt(start);
        const second = text.charCodeAt(start + 1);
        let i = start;
        if (first === 48 && (second === 120 || second === 88)) {
            i = start + 2;
            while (i < len && (isHexDigitCode(text.charCodeAt(i)) || text.charCodeAt(i) === 95))
                i += 1;
            if (text.charCodeAt(i) === 110)
                i += 1;
            return i;
        }
        if (first === 48 && (second === 98 || second === 66)) {
            i = start + 2;
            while (i < len) {
                const code = text.charCodeAt(i);
                if (code === 48 || code === 49 || code === 95)
                    i += 1;
                else
                    break;
            }
            if (text.charCodeAt(i) === 110)
                i += 1;
            return i;
        }
        if (first === 48 && (second === 111 || second === 79)) {
            i = start + 2;
            while (i < len) {
                const code = text.charCodeAt(i);
                if ((code >= 48 && code <= 55) || code === 95)
                    i += 1;
                else
                    break;
            }
            if (text.charCodeAt(i) === 110)
                i += 1;
            return i;
        }
        while (i < len && (isDigitCode(text.charCodeAt(i)) || text.charCodeAt(i) === 95))
            i += 1;
        if (text.charCodeAt(i) === 46) {
            i += 1;
            while (i < len && (isDigitCode(text.charCodeAt(i)) || text.charCodeAt(i) === 95))
                i += 1;
        }
        const exp = text.charCodeAt(i);
        if (exp === 101 || exp === 69) {
            let j = i + 1;
            const sign = text.charCodeAt(j);
            if (sign === 43 || sign === 45)
                j += 1;
            if (isDigitCode(text.charCodeAt(j))) {
                i = j;
                while (i < len && isDigitCode(text.charCodeAt(i)))
                    i += 1;
            }
        }
        if (text.charCodeAt(i) === 110)
            i += 1;
        return i;
    }
    function readIdentEnd(start) {
        let i = start + 1;
        while (i < len) {
            const code = text.charCodeAt(i);
            if (code < 128) {
                if (isIdentContinueCode(code)) {
                    i += 1;
                    continue;
                }
                break;
            }
            if (isIdentContinueCode(code)) {
                i += 1;
                continue;
            }
            break;
        }
        return i;
    }
    /** /regex/flags 的结束位置；失败返回 0（换行/EOF 前没有闭合）。 */
    function readRegexEnd(start) {
        let i = start + 1;
        let inClass = false;
        while (i < len) {
            const code = text.charCodeAt(i);
            if (code === 92) {
                i += 2;
                continue;
            }
            if (isLineBreakCode(code))
                return 0;
            if (code === 91) {
                inClass = true;
            }
            else if (code === 93) {
                inClass = false;
            }
            else if (code === 47 && !inClass) {
                i += 1;
                while (i < len && isAsciiLetterCode(text.charCodeAt(i)))
                    i += 1;
                return i;
            }
            i += 1;
        }
        return 0;
    }
    /**
     * 模板字面量结束位置（含结尾反引号）；失败返回 -1。
     * expressions 非空时收集本层 ${...} 表达式体区间（不递归收嵌套模板）。
     */
    function readTemplateEnd(start, expressions = null) {
        let i = start + 1;
        while (i < len) {
            const code = text.charCodeAt(i);
            if (code === 92) {
                i += 2;
                continue;
            }
            if (code === 96)
                return i + 1;
            if (code === 36 && text.charCodeAt(i + 1) === 123) {
                const after = skipTemplateExpression(i + 2);
                if (after < 0)
                    return -1;
                if (expressions) {
                    expressions.push({
                        start: i + 2,
                        end: after - 1,
                        outerStart: i,
                        outerEnd: after,
                    });
                }
                i = after;
                continue;
            }
            i += 1;
        }
        return -1;
    }
    /** 跳过一个 ${...} 表达式体（开始位置在 '{' 之后），返回闭括号后的位置；失败 -1。 */
    function skipTemplateExpression(start) {
        let depth = 1;
        let regexAllowed = true;
        let i = start;
        while (i < len) {
            const code = text.charCodeAt(i);
            if (isWhitespaceCode(code)) {
                i += 1;
                continue;
            }
            if (code === 125) {
                depth -= 1;
                i += 1;
                if (depth === 0)
                    return i;
                regexAllowed = false;
                continue;
            }
            if (code === 123) {
                depth += 1;
                i += 1;
                regexAllowed = true;
                continue;
            }
            if (code === 39 || code === 34) {
                const str = readString(i);
                if (!str.closed)
                    return -1;
                i = str.end;
                regexAllowed = false;
                continue;
            }
            if (code === 96) {
                const end = readTemplateEnd(i);
                if (end < 0)
                    return -1;
                i = end;
                regexAllowed = false;
                continue;
            }
            if (code === 47) {
                const nextCode = text.charCodeAt(i + 1);
                if (nextCode === 47) {
                    i += 2;
                    while (i < len && !isLineBreakCode(text.charCodeAt(i)))
                        i += 1;
                    continue;
                }
                if (nextCode === 42) {
                    const close = text.indexOf('*/', i + 2);
                    if (close < 0)
                        return -1;
                    i = close + 2;
                    continue;
                }
                if (regexAllowed) {
                    const end = readRegexEnd(i);
                    if (end > 0) {
                        i = end;
                        regexAllowed = false;
                        continue;
                    }
                }
                i += 1;
                regexAllowed = true;
                continue;
            }
            if (isDigitCode(code) || (code === 46 && isDigitCode(text.charCodeAt(i + 1)))) {
                i = readNumberEnd(i);
                regexAllowed = false;
                continue;
            }
            if (isIdentStartCode(code)) {
                const end = readIdentEnd(i);
                const word = text.slice(i, end);
                i = end;
                regexAllowed = REGEX_AFTER_KEYWORDS.has(word);
                continue;
            }
            if (code === 41 || code === 93 || code === 46) {
                i += 1;
                regexAllowed = false;
                continue;
            }
            i += 1;
            regexAllowed = true;
        }
        return -1;
    }
    function regexAllowedAfter(previous) {
        if (!previous)
            return true;
        if (previous.type === 'ident')
            return REGEX_AFTER_KEYWORDS.has(previous.value);
        if (previous.type === 'punct') {
            return !(previous.value === ')' || previous.value === ']' || previous.value === '}' || previous.value === '++' || previous.value === '--');
        }
        return false;
    }
    function readPunct(start) {
        const list = PUNCT_BY_FIRST.get(text.charAt(start));
        if (list) {
            for (let k = 0; k < list.length; k += 1) {
                if (text.startsWith(list[k], start))
                    return list[k];
            }
        }
        return text.slice(start, start + 1);
    }
    let previous = null;
    let i = 0;
    while (i < len) {
        const code = text.charCodeAt(i);
        if (isWhitespaceCode(code)) {
            i += 1;
            continue;
        }
        // shebang：只在开头（允许 UTF-8 BOM 前缀）当注释。
        if (code === 35 && text.charCodeAt(i + 1) === 33 && (i === 0 || (i === 1 && text.charCodeAt(0) === 0xFEFF))) {
            let end = i + 2;
            while (end < len && !isLineBreakCode(text.charCodeAt(end)))
                end += 1;
            pushToken('comment', i, end, text.slice(i + 2, end));
            i = end;
            continue;
        }
        if (code === 47) {
            const nextCode = text.charCodeAt(i + 1);
            if (nextCode === 47) {
                let end = i + 2;
                while (end < len && !isLineBreakCode(text.charCodeAt(end)))
                    end += 1;
                pushToken('comment', i, end, text.slice(i + 2, end));
                i = end;
                continue;
            }
            if (nextCode === 42) {
                const close = text.indexOf('*/', i + 2);
                if (close < 0) {
                    pushError('unterminated-comment', '块注释没有闭合', i);
                    pushToken('comment', i, len, text.slice(i + 2));
                    i = len;
                    continue;
                }
                pushToken('comment', i, close + 2, text.slice(i + 2, close));
                i = close + 2;
                continue;
            }
            if (regexAllowedAfter(previous)) {
                const end = readRegexEnd(i);
                if (end > 0) {
                    previous = pushToken('regex', i, end);
                    i = end;
                    continue;
                }
                // 正则候选到行尾都没闭合：按除号处理，尽量继续切词。
                if (i + 1 >= len)
                    pushError('unterminated-regex', '正则字面量没有闭合', i);
            }
            const op = nextCode === 61 ? '/=' : '/';
            previous = pushToken('punct', i, i + op.length);
            i += op.length;
            continue;
        }
        if (code === 39 || code === 34) {
            const str = readString(i);
            if (!str.closed)
                pushError('unterminated-string', '字符串没有闭合', i);
            previous = pushToken('string', i, str.end, str.value);
            i = str.end;
            continue;
        }
        if (code === 96) {
            const expressions = [];
            const end = readTemplateEnd(i, expressions);
            if (end < 0) {
                pushError('unterminated-template', '模板字符串没有闭合', i);
                const token = pushToken('template', i, len, text.slice(i + 1));
                attachTemplateExpressions(token, expressions, end);
                previous = token;
                i = len;
                continue;
            }
            const token = pushToken('template', i, end, text.slice(i + 1, end - 1));
            attachTemplateExpressions(token, expressions, end);
            previous = token;
            i = end;
            continue;
        }
        if (isDigitCode(code) || (code === 46 && isDigitCode(text.charCodeAt(i + 1)))) {
            const end = readNumberEnd(i);
            previous = pushToken('number', i, end);
            i = end;
            continue;
        }
        if (isIdentStartCode(code)) {
            const end = readIdentEnd(i);
            previous = pushToken('ident', i, end);
            i = end;
            continue;
        }
        const op = readPunct(i);
        previous = pushToken('punct', i, i + op.length);
        i += op.length;
    }
    const parts = [];
    let pos = 0;
    for (const token of tokens) {
        if (token.start > pos)
            parts.push(text.slice(pos, token.start));
        // 只有非代码 token 需要打码；标识符/数字/标点原样保留（直接复用 raw，省一次 slice）。
        if (token.type === 'comment' || token.type === 'string' || token.type === 'template' || token.type === 'regex') {
            parts.push(blankNonNewlines(token.raw));
        }
        else {
            parts.push(token.raw);
        }
        pos = token.end;
    }
    if (pos < len)
        parts.push(text.slice(pos));
    const masked = parts.join('');
    return { tokens, masked, errors };
}
/**
 * 只取 masked 文本（与源码等长，非代码区间为空格，换行保留）。
 * @param {string} source
 * @returns {string}
 */
export function maskSource(source) {
    return tokenize(source).masked;
}
