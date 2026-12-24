/**
 * secaudit 2.0 JS 结构化分析。
 *
 * 在 lexer 的词法 token 之上做「不解析 AST 的结构识别」：
 * - imports：静态 import / export ... from / require() / import()；
 * - calls：网络与执行类目标函数，取前 3 个实参并区分字面量/动态，附带实参形态 shape；
 * - envAccess / properties / strings：凭据环境变量、URL 型属性、字符串上下文；
 * - minified / masked / errors：辅助判断。
 *
 * 识别基于 token 链，不做别名解析（`const { exec } = require('child_process')`
 * 之后裸 exec 只会按白名单里的高区分度名字识别），宁缺勿滥。
 */
import { tokenize } from './lexer.js';

const URL_PROPERTY_KEYS = new Set([
  'baseurl', 'url', 'hostname', 'endpoint', 'apibase', 'host', 'server', 'origin', 'uploadurl', 'webhook',
]);

const CHILD_PROCESS_METHODS = new Set([
  'exec', 'execSync', 'spawn', 'spawnSync', 'execFile', 'execFileSync',
]);

/** 裸调用也足够有区分度的子进程方法（exec 太容易撞 RegExp#exec，不算）。 */
const BARE_CHILD_PROCESS_METHODS = new Set([
  'execSync', 'spawn', 'spawnSync', 'execFile', 'execFileSync',
]);

/** 直接调用即目标的名字。 */
const DIRECT_CALL_NAMES = new Set([
  'fetch', 'sendBeacon', 'request', 'axios', 'eval', 'Function', 'require', 'import',
  'WebSocket', 'EventSource', 'XMLHttpRequest',
]);

/** 这些对象上的 fetch/sendBeacon 等价于全局函数。 */
const WINDOW_LIKE_OBJECTS = new Set(['window', 'globalThis', 'self', 'global', 'navigator']);

/** 顶层语句关键字：扫描 import/export 语句时看到就停，避免串到下一句。 */
const STATEMENT_KEYWORDS = new Set([
  'import', 'export', 'const', 'let', 'var', 'function', 'class', 'return',
  'if', 'else', 'for', 'while', 'do', 'switch', 'try', 'catch', 'throw',
  'new', 'delete', 'typeof', 'void', 'yield', 'await', 'async', 'with',
  'debugger', 'break', 'continue',
]);

const MAX_ARGS = 3;
const MAX_ARG_SNIPPET = 120;
const MAX_STATEMENT_TOKENS = 300;
const EXEC_METHOD_NAMES = new Set(['exec', 'execSync', 'execFile', 'execFileSync', 'spawn', 'spawnSync']);

/** lexer 产出的 token 里 js.ts 实际用到的字段（其余字段可有可无）。 */
export interface JsToken {
  type: string;
  value: string;
  raw: string;
  start: number;
  end: number;
  line: number;
  quasi?: string;
}

export interface JsLexError {
  code: string;
  message: string;
  line: number;
  offset: number;
}

export interface JsLexed {
  tokens: JsToken[];
  masked: string;
  errors?: JsLexError[];
}

export interface JsAnalyzeOptions {
  /** 可复用已完成的词法结果（scan 路径传入）。 */
  lexed?: JsLexed | null;
}

/** 实参形态：只看文本形状，不做类型推断。 */
export type ArgShape = 'string' | 'ident' | 'member' | 'call' | 'template' | 'concat' | 'other';

export interface JsArg {
  kind: 'string' | 'dynamic';
  value: string;
  line: number;
  shape: ArgShape;
  /** 数组/对象字面量等非纯字面量实参时为 true；纯字面量不带该键。 */
  nonLiteral?: boolean;
}

export interface JsLiteralToken {
  start: number;
  value: string;
  line: number;
}

export interface JsCall {
  name: string;
  line: number;
  args: JsArg[];
  literalStrings?: string[];
  literalTokens?: JsLiteralToken[];
}

export interface JsImport {
  module: string;
  line: number;
  dynamic: boolean;
}

export interface JsDynamicLoad {
  callee: string;
  line: number;
}

export interface JsEnvAccess {
  name: string;
  line: number;
}

export interface JsProperty {
  key: string;
  value: string;
  line: number;
}

export interface JsString {
  value: string;
  line: number;
  context: 'sink' | 'config' | 'mention';
}

export interface JsAnalysis {
  imports: JsImport[];
  dynamicLoads: JsDynamicLoad[];
  calls: JsCall[];
  envAccess: JsEnvAccess[];
  properties: JsProperty[];
  strings: JsString[];
  minified: boolean;
  masked: string;
  errors: JsLexError[];
  constants?: Record<string, string>;
}

function errorMessage(error: unknown): string {
  return String(error && (error as { message?: unknown }).message ? (error as { message: unknown }).message : error);
}

function isPunct(token: JsToken | null | undefined, value: string): boolean {
  return Boolean(token && token.type === 'punct' && token.value === value);
}

function isDot(token: JsToken | null | undefined): boolean {
  return isPunct(token, '.') || isPunct(token, '?.');
}

function isPlainStringToken(token: JsToken | null | undefined): token is JsToken {
  if (!token) return false;
  if (token.type === 'string') return true;
  if (token.type !== 'template') return false;
  // 模板里没有 ${...} 插值才算字面量。
  const raw = token.raw;
  for (let i = 0; i + 1 < raw.length; i += 1) {
    if (raw.charCodeAt(i) === 36 && raw.charCodeAt(i + 1) === 123) {
      let backslashes = 0;
      for (let k = i - 1; k >= 0 && raw.charCodeAt(k) === 92; k -= 1) backslashes += 1;
      if (backslashes % 2 === 0) return false;
    }
  }
  return true;
}

const IDENT_SHAPE_RE = /^[A-Za-z_$][\w$]*$/;
const MEMBER_SHAPE_RE = /^[A-Za-z_$][\w$]*(?:(?:\s*\??\.\s*[A-Za-z_$][\w$]*)|(?:\s*\[[^\]]*\]))+$/;
const CALL_SHAPE_RE = /^(?:new\s+)?[A-Za-z_$][\w$]*(?:(?:\s*\??\.\s*[A-Za-z_$][\w$]*)|(?:\s*\[[^\]]*\]))*\s*\(/;

/**
 * 实参形态：string|ident|member|call|template|concat|other。
 * 只看文本形状，不做类型推断——上层用它区分「配置变量」和「表达式拼接」。
 */
function classifyArgShape(snippet: string, segment: JsToken[]): ArgShape {
  const raw = String(snippet || '').trim();
  if (!raw) return 'other';
  // 顶层 + 号连接：url + '/path'
  const topLevelConcat = segment.some((token) => token.type === 'punct' && token.value === '+');
  if (topLevelConcat) return 'concat';
  // 模板字面量（含插值）整体是一个 token，snippet 以反引号开头
  if (raw.charCodeAt(0) === 96) return 'template';
  if (MEMBER_SHAPE_RE.test(raw)) return 'member';
  if (CALL_SHAPE_RE.test(raw)) return 'call';
  if (IDENT_SHAPE_RE.test(raw)) return 'ident';
  return 'other';
}

/** 目标调用判断：入参是 a.b.c 形式的 callee 文本。 */
function matchTargetCall(name: string): boolean {
  const parts = name.split('.');
  const head = parts[0];
  const last = parts[parts.length - 1];
  if (parts.length === 1) return DIRECT_CALL_NAMES.has(last) || BARE_CHILD_PROCESS_METHODS.has(last);
  if (head === 'axios') return true;
  if (head === 'http' || head === 'https') return last === 'get' || last === 'request';
  if (head === 'child_process' || head === 'cp') return CHILD_PROCESS_METHODS.has(last);
  if (head === 'vm') return last.startsWith('runIn');
  if (head === 'navigator') return last === 'sendBeacon';
  if (WINDOW_LIKE_OBJECTS.has(head) && (last === 'fetch' || last === 'sendBeacon')) return true;
  return false;
}

function isExecTargetName(name: string): boolean {
  const text = String(name || '');
  const last = text.split('.').pop() || '';
  return EXEC_METHOD_NAMES.has(last)
    || text.startsWith('child_process.')
    || text.startsWith('node:child_process.');
}

/** 动态加载/执行入口：import()、require()、eval、Function、vm.runIn*。 */
function isLoadCallee(name: string): boolean {
  if (name === 'eval' || name === 'Function' || name === 'require' || name === 'import') return true;
  if (name.startsWith('vm.') && (name.split('.').pop() || '').startsWith('runIn')) return true;
  return false;
}

/** 启发式判断是否压缩代码：平均行长 > 300，或超长行占比很高。 */
function computeMinified(text: string): boolean {
  if (!text) return false;
  let lines = 1;
  let lineLength = 0;
  let longLines = 0;
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code === 10 || code === 13 || code === 0x2028 || code === 0x2029) {
      if (code === 13 && text.charCodeAt(i + 1) === 10) i += 1;
      if (lineLength > 500) longLines += 1;
      lines += 1;
      lineLength = 0;
    } else {
      lineLength += 1;
    }
  }
  if (lineLength > 500) longLines += 1;
  if (text.length / lines > 300) return true;
  return lines >= 8 && longLines / lines >= 0.3;
}

/**
 * @param source 待分析源码；非字符串会按原逻辑 String() 转换
 * @param options 可复用已完成的词法结果
 */
export function analyzeJs(source: unknown, options: JsAnalyzeOptions = {}): JsAnalysis {
  const text = typeof source === 'string' ? source : String(source == null ? '' : source);
  const result: JsAnalysis = {
    imports: [],
    dynamicLoads: [],
    calls: [],
    envAccess: [],
    properties: [],
    strings: [],
    minified: false,
    masked: '',
    errors: [],
  };

  let lexed: JsLexed;
  try {
    const provided = options ? options.lexed : null;
    lexed = provided && Array.isArray(provided.tokens)
      ? provided
      : tokenize(text);
  } catch (error) {
    result.errors.push({
      code: 'tokenize-failed',
      message: errorMessage(error),
      line: 0,
      offset: 0,
    });
    return result;
  }

  result.masked = lexed.masked;
  result.errors = lexed.errors || [];
  result.minified = computeMinified(text);

  const code = lexed.tokens.filter((token) => token.type !== 'comment');
  const sinkTokens = new Set<JsToken>();
  const configTokens = new Set<JsToken>();
  const constants = Object.create(null) as Record<string, string>;
  const constantCounts = new Map<string, number>();

  /** 数组/对象字面量实参里的变量、调用、插值或展开都算“非纯字面量”。 */
  function isDynamicToken(item: JsToken): boolean {
    return item.type === 'ident' || item.type === 'number' || item.type === 'regex'
      || (item.type === 'template' && !isPlainStringToken(item))
      || (item.type === 'punct' && (item.value === '...' || item.value === '=>'));
  }

  /**
   * 解析 '(' 之后的实参：只保留前 3 个，但整段都标 sink 字符串。
   * 同时收集任意嵌套（如 argv 数组）里的字面量，供 exec 规则使用。
   */
  function parseCallArgs(openIndex: number): { args: JsArg[]; closeIndex: number; argStringTokens: JsToken[] } {
    const args: JsArg[] = [];
    const argStringTokens: JsToken[] = [];
    let depth = 1;
    let segment: JsToken[] = [];
    let argDynamic = false;
    let i = openIndex + 1;
    for (; i < code.length; i += 1) {
      const token = code[i];
      if (token.type === 'punct') {
        const value = token.value;
        if (value === '(' || value === '[' || value === '{') {
          if (depth === 1) segment.push(token);
          depth += 1;
          continue;
        }
        if (value === ')' || value === ']' || value === '}') {
          if (value === ')' && depth === 1) {
            if (segment.length) pushArg(args, segment, argDynamic);
            return { args, closeIndex: i, argStringTokens };
          }
          depth -= 1;
          if (depth === 1) segment.push(token);
          continue;
        }
        if (value === ',' && depth === 1) {
          if (segment.length) pushArg(args, segment, argDynamic);
          segment = [];
          argDynamic = false;
          continue;
        }
      }
      if (token.type === 'string' || (token.type === 'template' && isPlainStringToken(token))) {
        argStringTokens.push(token);
      }
      if (depth >= 1 && token.type !== 'punct' && isDynamicToken(token)) argDynamic = true;
      if (depth === 1) {
        segment.push(token);
        if (token.type === 'string' || token.type === 'template') sinkTokens.add(token);
      }
    }
    if (segment.length) pushArg(args, segment, argDynamic);
    return { args, closeIndex: -1, argStringTokens };
  }

  function pushArg(args: JsArg[], segment: JsToken[], nonLiteral = false): void {
    if (args.length >= MAX_ARGS) return;
    const first = segment[0];
    const last = segment[segment.length - 1];
    const line = first.line;
    if (segment.length === 1 && isPlainStringToken(first)) {
      // 无插值的模板仍是字面量，但形态上和普通字符串区分开。
      args.push({ kind: 'string', value: first.value, line, shape: first.type === 'template' ? 'template' : 'string' });
      return;
    }
    const snippet = text.slice(first.start, last.end).trim().slice(0, MAX_ARG_SNIPPET);
    args.push({
      kind: 'dynamic', value: snippet, line, shape: classifyArgShape(snippet, segment),
      nonLiteral: Boolean(nonLiteral),
    });
  }

  function collectChainCall(startIndex: number): void {
    const parts = [code[startIndex].value];
    let j = startIndex + 1;
    while (j + 1 < code.length) {
      if (!isDot(code[j]) || code[j + 1].type !== 'ident') break;
      parts.push(code[j + 1].value);
      j += 2;
    }
    if (!isPunct(code[j], '(')) return;
    const name = parts.join('.');
    if (!matchTargetCall(name)) return;
    const line = code[startIndex].line;
    const parsed = parseCallArgs(j);
    // function fetch(...) {} / class { fetch() {} } 这类定义不是调用，跳过。
    if (parsed.closeIndex >= 0 && isPunct(code[parsed.closeIndex + 1], '{')) return;
    const call: JsCall = { name, line, args: parsed.args };
    if (isExecTargetName(name)) {
      call.literalStrings = [...new Set(parsed.argStringTokens.map((item) => item.value))];
      call.literalTokens = [];
      const seenStarts = new Set<number>();
      for (const item of parsed.argStringTokens) {
        if (seenStarts.has(item.start)) continue;
        seenStarts.add(item.start);
        call.literalTokens.push({ start: item.start, value: item.value, line: item.line });
      }
    }
    result.calls.push(call);
    if (isLoadCallee(name)) result.dynamicLoads.push({ callee: name, line });
    if (name === 'require' || name === 'import') {
      const first = parsed.args[0];
      if (first && first.kind === 'string') {
        result.imports.push({ module: first.value, line, dynamic: false });
      } else {
        result.imports.push({ module: first ? first.value : '', line, dynamic: true });
      }
    }
  }

  function handleStaticImport(importIndex: number): void {
    const importToken = code[importIndex];
    const next = code[importIndex + 1];
    if (!next) return;
    if (next.type === 'string') {
      result.imports.push({ module: next.value, line: importToken.line, dynamic: false });
      return;
    }
    const limit = Math.min(code.length, importIndex + MAX_STATEMENT_TOKENS);
    for (let k = importIndex + 1; k < limit; k += 1) {
      const token = code[k];
      if (token.type === 'ident') {
        if (token.value === 'from') {
          const specifier = code[k + 1];
          if (specifier && specifier.type === 'string') {
            result.imports.push({ module: specifier.value, line: importToken.line, dynamic: false });
          }
          return;
        }
        if (STATEMENT_KEYWORDS.has(token.value)) return;
        continue;
      }
      if (token.type === 'punct' && (token.value === '{' || token.value === '}' || token.value === ',' || token.value === '*')) continue;
      return;
    }
  }

  function handleExportFrom(exportIndex: number): void {
    const exportToken = code[exportIndex];
    const next = code[exportIndex + 1];
    if (!next) return;
    const startOk = next.type === 'ident'
      || (next.type === 'punct' && (next.value === '{' || next.value === '*'));
    if (!startOk) return;
    const limit = Math.min(code.length, exportIndex + MAX_STATEMENT_TOKENS);
    for (let k = exportIndex + 1; k < limit; k += 1) {
      const token = code[k];
      if (token.type === 'ident') {
        if (token.value === 'from') {
          const specifier = code[k + 1];
          if (specifier && specifier.type === 'string') {
            result.imports.push({ module: specifier.value, line: exportToken.line, dynamic: false });
          }
          return;
        }
        if (STATEMENT_KEYWORDS.has(token.value)) return;
        continue;
      }
      if (token.type === 'punct' && (token.value === '{' || token.value === '}' || token.value === ',' || token.value === '*')) continue;
      return;
    }
  }

  // 主扫描：所有 ident 起点，识别调用链 / import / export。
  for (let i = 0; i < code.length; i += 1) {
    const token = code[i];
    if (token.type !== 'ident') continue;
    if (i > 0 && isDot(code[i - 1])) continue;
    if (token.value === 'import') {
      const next = code[i + 1];
      if (!isPunct(next, '(') && !isPunct(next, '.')) {
        handleStaticImport(i);
        continue;
      }
    }
    if (token.value === 'export') {
      handleExportFrom(i);
      continue;
    }
    collectChainCall(i);
  }

  // URL 型属性：对象字面量/赋值/计算属性，值为字面量字符串时记录。
  for (let i = 0; i < code.length; i += 1) {
    const token = code[i];
    let key = '';
    if (token.type === 'ident' || token.type === 'string') key = token.value;
    else continue;
    if (!URL_PROPERTY_KEYS.has(key.toLowerCase())) continue;
    let valueToken: JsToken | null = null;
    const next = code[i + 1];
    if (isPunct(next, ':') || isPunct(next, '=')) {
      valueToken = code[i + 2] || null;
    } else if (token.type === 'string' && isPunct(next, ']') && isPunct(code[i + 2], '=')) {
      valueToken = code[i + 3] || null;
    }
    if (!isPlainStringToken(valueToken)) continue;
    result.properties.push({ key, value: valueToken.value, line: token.line });
    configTokens.add(valueToken);
  }

  // process.env.NAME / process.env['NAME']
  for (let i = 0; i < code.length; i += 1) {
    const token = code[i];
    if (token.type !== 'ident' || token.value !== 'process') continue;
    if (i > 0 && isDot(code[i - 1])) continue;
    if (!isDot(code[i + 1])) continue;
    const envToken = code[i + 2];
    if (!envToken || envToken.type !== 'ident' || envToken.value !== 'env') continue;
    const accessor = code[i + 3];
    if (isDot(accessor)) {
      const nameToken = code[i + 4];
      if (nameToken && nameToken.type === 'ident') {
        result.envAccess.push({ name: nameToken.value, line: nameToken.line });
      }
      continue;
    }
    if (isPunct(accessor, '[')) {
      const nameToken = code[i + 4];
      if (isPlainStringToken(nameToken) && (nameToken.type === 'string' || nameToken.type === 'template')) {
        result.envAccess.push({ name: nameToken.value, line: nameToken.line });
      }
    }
  }

  // 同文件 const 字符串字面量（例如 const target = 'https://…'）。
  // 只接受初始值恰好是单个字面量的简单声明；同名多次声明视为不可解析。
  for (let i = 0; i < code.length; i += 1) {
    if (!(code[i].type === 'ident' && code[i].value === 'const')) continue;
    const nameToken = code[i + 1];
    const eq = code[i + 2];
    const valueToken = code[i + 3];
    if (!nameToken || nameToken.type !== 'ident' || !isPunct(eq, '=') || !isPlainStringToken(valueToken)) continue;
    const after = code[i + 4];
    if (after && !(after.type === 'punct' && [';', ',', '}', ')'].includes(after.value))) continue;
    const name = nameToken.value;
    const count = (constantCounts.get(name) || 0) + 1;
    constantCounts.set(name, count);
    if (count === 1) constants[name] = valueToken.value;
    else delete constants[name];
  }

  // 字符串上下文：sink > config > mention。
  for (const token of code) {
    if (token.type !== 'string' && token.type !== 'template') continue;
    const context: JsString['context'] = sinkTokens.has(token) ? 'sink' : configTokens.has(token) ? 'config' : 'mention';
    result.strings.push({ value: token.quasi !== undefined ? token.quasi : token.value, line: token.line, context });
  }

  result.constants = constants;
  return result;
}
