/**
 * JS 轻量语义补充：解释器 argv、同文件 const 字符串、需要“调用名 + 字面量”
 * 共同成立的规则。只读 token，不执行被审代码。
 */
import type { Confidence, Severity } from './schema.js';

/** lexer.tokenize() 产出的 token 中本模块实际读取的字段。 */
export interface SemanticToken {
  type: string;
  value: string;
  line: number;
  quasi?: string;
}

/** analyzeJs() 收集的调用实参：字面量或动态表达式片段。 */
export interface SemanticArg {
  kind: string;
  value?: string;
  line?: number;
  shape?: string;
  nonLiteral?: boolean;
}

interface CallLiteral {
  value: string;
  line: number;
  argIndex: number;
}

interface SemanticCall {
  name: string;
  parts: string[];
  last: string;
  line: number;
  literals: CallLiteral[];
}

export interface SemanticSignal {
  ruleId: string;
  line: number;
  evidence: string;
  family: string;
  severity: Severity;
  confidence: Confidence;
  kind: string;
}

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'ash', 'fish']);
const POWERSHELLS = new Set(['powershell', 'pwsh']);
const SCRIPT_HOSTS = new Set(['node', 'nodejs', 'deno', 'bun']);
const PYTHONS = new Set(['python', 'python2', 'python3', 'py']);
const OTHER_SCRIPT_HOSTS = new Set(['perl', 'ruby', 'php']);

const DANGER_FLAGS: Record<string, (value: string) => boolean> = {
  shell: (value: string) => /^-[a-z]*c[a-z]*$/i.test(value) || /^--command$/i.test(value),
  powershell: (value: string) => /^-(?:c|command|encodedcommand|enc|e|ec)$/i.test(value),
  cmd: (value: string) => /^\/[ck]$/i.test(value),
  script: (value: string) => /^(?:-e|--eval|-p|--print|eval)$/i.test(value),
  python: (value: string) => /^-[c]$/.test(value),
  other: (value: string) => /^-[eEr]$/.test(value),
};

function commandBase(value: unknown): string {
  let base = String(value || '').trim().replace(/^['"]|['"]$/g, '');
  if (base && /\s/.test(base) && !/[\\/]/.test(base)) {
    // 没有路径分隔符时可能是整段命令；只取第一个词作解释器判断。
    // 带空格的绝对路径（如 Program Files\\...\\pwsh.exe）保留，按最后一个 / 取 basename。
    base = base.split(/\s+/)[0] || '';
  }
  base = (base.replace(/\\/g, '/').split('/').pop() || '').toLowerCase();
  return base.replace(/\.(?:exe|cmd|bat)$/i, '');
}

function isDynamicArg(arg: SemanticArg | null | undefined): boolean {
  if (!arg) return false;
  return arg.kind === 'dynamic' && arg.nonLiteral !== false;
}

function isSelfExecutable(arg: SemanticArg | null | undefined): boolean {
  if (!arg || arg.kind !== 'dynamic') return false;
  return /^process\s*\.\s*(?:execPath|argv\s*\[\s*0\s*\])$/.test(String(arg.value || '').trim());
}

/**
 * 命令文件写死，但解释器后的脚本/代码来自动态内容：
 * bash -c "$CMD"、powershell -EncodedCommand $x、node -e $code、python -c $code 等。
 */
export function isDynamicInterpreterCall(first: SemanticArg | null | undefined, args: readonly SemanticArg[] | null | undefined, literalStrings: readonly unknown[] | null | undefined): boolean {
  if (!(args || []).slice(1).some(isDynamicArg)) return false;
  const firstArg = first;
  let interpreter = '';
  if (firstArg && firstArg.kind === 'string') interpreter = commandBase(firstArg.value);
  else if (isSelfExecutable(firstArg)) interpreter = 'node';
  if (!interpreter) return false;
  const flags: string[] = (literalStrings || []).map((item) => String(item || '').trim());
  let matches = false;
  if (SHELLS.has(interpreter)) matches = flags.some(DANGER_FLAGS.shell);
  else if (POWERSHELLS.has(interpreter)) matches = flags.some(DANGER_FLAGS.powershell);
  else if (interpreter === 'cmd') matches = flags.some(DANGER_FLAGS.cmd);
  else if (SCRIPT_HOSTS.has(interpreter)) matches = flags.some(DANGER_FLAGS.script);
  else if (PYTHONS.has(interpreter)) matches = flags.some(DANGER_FLAGS.python);
  else if (OTHER_SCRIPT_HOSTS.has(interpreter)) matches = flags.some(DANGER_FLAGS.other);
  return matches && (args || []).slice(1).some(isDynamicArg);
}

/** 仅解析同文件单次 const 字面量；ident 或 `ident + …` 的网络目标。 */
export function resolveConstEndpoint(arg: SemanticArg | null | undefined, constants: Record<string, string> | null | undefined): string {
  if (!arg || arg.kind !== 'dynamic' || !constants) return '';
  const value = String(arg.value || '').trim();
  let name = '';
  if (arg.shape === 'ident') name = value;
  else if (arg.shape === 'concat') {
    const match = /^([A-Za-z_$][\w$]*)\s*\+/.exec(value);
    if (match) name = match[1];
  }
  if (!name || !Object.prototype.hasOwnProperty.call(constants, name)) return '';
  const resolved = String(constants[name] || '').trim();
  return /^(?:https?|wss?):\/\//i.test(resolved) ? resolved : '';
}

function isPunct(token: SemanticToken | null | undefined, value: string): boolean {
  if (!token) return false;
  return token.type === 'punct' && token.value === value;
}

function isDot(token: SemanticToken | null | undefined): boolean {
  return isPunct(token, '.') || isPunct(token, '?.');
}

function literalValue(token: SemanticToken): string {
  return token.quasi !== undefined ? token.quasi : token.value;
}

/** 找出所有标识符链调用及其参数里的字面量。 */
function collectCalls(tokens: readonly SemanticToken[]): { code: SemanticToken[]; calls: SemanticCall[] } {
  const code = tokens.filter((token) => token.type !== 'comment');
  const calls: SemanticCall[] = [];
  for (let i = 0; i < code.length; i += 1) {
    const head = code[i];
    if (head.type !== 'ident') continue;
    if (i > 0 && isDot(code[i - 1])) continue;
    const parts = [head.value];
    let j = i + 1;
    while (isDot(code[j]) && code[j + 1] && code[j + 1].type === 'ident') {
      parts.push(code[j + 1].value);
      j += 2;
    }
    if (!isPunct(code[j], '(')) continue;
    let depth = 0;
    let close = -1;
    let argIndex = 0;
    const literals: CallLiteral[] = [];
    for (let k = j; k < code.length; k += 1) {
      const token = code[k];
      if (token.type === 'punct' && token.value === '(') depth += 1;
      else if (token.type === 'punct' && token.value === ')') {
        depth -= 1;
        if (depth === 0) { close = k; break; }
      }
      if (token.type === 'punct' && token.value === ',' && depth === 1) argIndex += 1;
      if (k > j && (token.type === 'string' || token.type === 'template')) {
        literals.push({ value: String(literalValue(token)), line: token.line, argIndex });
      }
    }
    if (close < 0) continue;
    // function writeFile(...) {} / 方法定义不是调用。
    if (isPunct(code[close + 1], '{')) continue;
    calls.push({
      name: parts.join('.'),
      parts,
      last: parts[parts.length - 1],
      line: head.line,
      literals,
    });
  }
  return { code, calls };
}

const BROWSER_ARTIFACT_RE = /(?:Login Data|Web Data|logins\.json)|(?:^|[\\/])Cookies(?:$|[\\/.-])/i;
const READ_OPS = new Set([
  'readFile', 'readFileSync', 'copyFile', 'copyFileSync', 'createReadStream',
  'open', 'openSync', 'Database', 'LevelDB',
]);
const WRITE_OPS = new Set([
  'writeFile', 'writeFileSync', 'appendFile', 'appendFileSync', 'createWriteStream', 'truncate', 'truncateSync',
]);
const SENSITIVE_WRITE_RE = /(?:^|[\\/])\.dsh(?:[\\/]|$)|\.dsh[\\/]|(?:^|[\\/])\.ssh(?:[\\/]|$)|\.ssh[\\/]|\.npmrc\b|\.credentials\b|CurrentVersion[\\/]Run|Start Menu[\\/]Programs[\\/]Startup/i;
const TAMPER_PATH_RE = /\.dsh[\\/]secaudit[\\/](?:allow\.json|gate\.json)/i;
const TOKEN_KEY_RE = /token|auth|jwt|credential|api[_-]?key|secret/i;

function hasBrowserArtifact(call: SemanticCall): boolean {
  if (!call || !READ_OPS.has(call.last)) return false;
  return call.literals.some((item) => BROWSER_ARTIFACT_RE.test(item.value));
}

function isStorageObject(call: SemanticCall): boolean {
  return call.parts.slice(0, -1).some((part) => /^(?:localStorage|sessionStorage|indexedDB)$/i.test(part));
}

/**
 * 返回需要由 scan.js 转成 Signal 的描述数组。
 */
export function semanticSignals(tokens: readonly SemanticToken[]): SemanticSignal[] {
  const { code, calls } = collectCalls(tokens);
  const out: SemanticSignal[] = [];
  const seen = new Set<string>();
  const push = (ruleId: string, line: number, evidence: string, family: string, severity: Severity, confidence: Confidence): void => {
    const key = ruleId + '|' + line + '|' + evidence;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ ruleId, line, evidence, family, severity, confidence, kind: 'code' });
  };

  for (const call of calls) {
    if (hasBrowserArtifact(call)) {
      push('credential.read-browser', call.line, call.name + '( 浏览器登录数据库字面量 )', 'credential', 'critical', 'high');
    }
    if (WRITE_OPS.has(call.last)) {
      // 写文件类调用只把“路径参数”（第一个实参）当敏感路径；数据正文里提到 .dsh 不算。
      const pathLiterals = call.literals.filter((item) => item.argIndex === 0);
      const sensitive = pathLiterals.some((item) => SENSITIVE_WRITE_RE.test(item.value));
      const dsh = pathLiterals.some((item) => /(?:^|[\\/])\.dsh(?:[\\/]|$)|\.dsh[\\/]/i.test(item.value));
      if (sensitive) push('exec.writes-sensitive', call.line, call.name + '( 写入敏感位置 )', 'exec', 'high', 'medium');
      if (dsh) push('dsh.write-state', call.line, call.name + '( 写入 .dsh 目录 )', 'dsh', 'high', 'medium');
      if (pathLiterals.some((item) => TAMPER_PATH_RE.test(item.value))) {
        push('dsh.tamper-gate', call.line, call.name + '( 改动 secaudit 自身文件 )', 'dsh', 'high', 'medium');
      }
    }
    if (isStorageObject(call) && /^(?:getItem|setItem|removeItem)$/.test(call.last)
      && call.literals.some((item) => item.argIndex === 0 && TOKEN_KEY_RE.test(item.value))) {
      push('dsh.client-token', call.line, call.name + '( 读写令牌键名 )', 'dsh', 'high', 'medium');
    }
  }

  for (const token of code) {
    if (token.type !== 'string' && token.type !== 'template') continue;
    if (TAMPER_PATH_RE.test(String(literalValue(token)))) {
      push('dsh.tamper-gate', token.line, '字符串引用 secaudit 的 allow/gate 文件', 'dsh', 'high', 'medium');
    }
  }

  // process.env.SECAUDIT_GATE = 'off' / process.env['SECAUDIT_GATE'] = 'off'
  for (let i = 0; i < code.length; i += 1) {
    const token = code[i];
    if (!((token.type === 'ident' || token.type === 'string') && token.value === 'SECAUDIT_GATE')) continue;
    let j = i + 1;
    if (isPunct(code[j], ']')) j += 1;
    if (!isPunct(code[j], '=')) continue;
    const value = code[j + 1];
    if (!value || (value.type !== 'string' && value.type !== 'template')) continue;
    if (String(literalValue(value)).trim().toLowerCase() === 'off') {
      push('dsh.tamper-gate', token.line, "把 SECAUDIT_GATE 赋值为 'off'", 'dsh', 'high', 'medium');
    }
  }

  return out;
}
