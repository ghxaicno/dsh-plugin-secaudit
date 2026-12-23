import test from 'node:test';
import assert from 'node:assert/strict';
import { tokenize, maskSource } from '../lib/lexer.js';

test('基本 token：类型、值、偏移与行号', () => {
  const source = 'const x = 1;';
  const result = tokenize(source);
  assert.deepEqual(result.tokens, [
    { type: 'ident', value: 'const', raw: 'const', start: 0, end: 5, line: 1, endLine: 1 },
    { type: 'ident', value: 'x', raw: 'x', start: 6, end: 7, line: 1, endLine: 1 },
    { type: 'punct', value: '=', raw: '=', start: 8, end: 9, line: 1, endLine: 1 },
    { type: 'number', value: '1', raw: '1', start: 10, end: 11, line: 1, endLine: 1 },
    { type: 'punct', value: ';', raw: ';', start: 11, end: 12, line: 1, endLine: 1 },
  ]);
  assert.deepEqual(result.errors, []);
  assert.equal(result.masked, 'const x = 1;');
  assert.equal(maskSource(source), result.masked);
});

test('token 的 raw 与源串 offset 严格对应', () => {
  const source = "const 名字 = '中文';\r\nconst re = /ab+c/gi; // 注释\nconst t = `a${1 + 2}b`;\n/* 块 */\nconst s = 'x\\'y';\n";
  const { tokens, errors } = tokenize(source);
  assert.deepEqual(errors, []);
  assert.ok(tokens.length > 15);
  for (const token of tokens) {
    assert.equal(token.raw, source.slice(token.start, token.end), 'offset mismatch: ' + token.type + ' ' + token.raw);
    assert.ok(token.end > token.start);
    assert.ok(token.start >= 0 && token.end <= source.length);
  }
  const template = tokens.find((token) => token.type === 'template');
  assert.equal(template.raw, '`a${1 + 2}b`');
  assert.equal(template.value, 'a${1 + 2}b');
});

test('正则 vs 除号：按前一个有意义的 token 判断', () => {
  const regexTokens = tokenize('const re = /ab+c/gi;').tokens.filter((token) => token.type === 'regex');
  assert.equal(regexTokens.length, 1);
  assert.equal(regexTokens[0].raw, '/ab+c/gi');
  assert.equal(regexTokens[0].value, '/ab+c/gi');

  assert.equal(tokenize('a / b / c').tokens.filter((token) => token.raw === '/').length, 2);
  assert.equal(tokenize('1 / 2').tokens.some((token) => token.type === 'regex'), false);
  assert.equal(tokenize('const d = a / b;').tokens.some((token) => token.type === 'regex'), false);
  assert.equal(tokenize('(a) / 2').tokens.some((token) => token.type === 'regex'), false);
  assert.equal(tokenize('return /x/;').tokens.some((token) => token.type === 'regex'), true);
  assert.equal(tokenize('a && /x/.test(b)').tokens.filter((token) => token.type === 'regex').length, 1);
  assert.equal(tokenize('const r = /[/]/;').tokens.find((token) => token.type === 'regex').raw, '/[/]/');
  assert.equal(tokenize('const r = /a\\/b/;').tokens.find((token) => token.type === 'regex').raw, '/a\\/b/');
});

test('注释：行注释、块注释、shebang 与未闭合块注释', () => {
  const source = '// hello\r\nconst a = 1; /* block\r\nmulti */ const b = 2;';
  const { tokens, errors } = tokenize(source);
  assert.deepEqual(errors, []);
  assert.equal(tokens[0].type, 'comment');
  assert.equal(tokens[0].raw, '// hello');
  assert.equal(tokens[0].value, ' hello');
  assert.equal(tokens[0].line, 1);
  assert.equal(tokens[0].endLine, 1);

  const block = tokens.find((token) => token.type === 'comment' && token.raw.startsWith('/*'));
  assert.equal(block.raw, '/* block\r\nmulti */');
  assert.equal(block.value, ' block\r\nmulti ');
  assert.equal(block.line, 2);
  assert.equal(block.endLine, 3);

  const shebang = tokenize('#!/usr/bin/env node\nconst a = 1;');
  assert.equal(shebang.tokens[0].type, 'comment');
  assert.equal(shebang.tokens[0].raw, '#!/usr/bin/env node');
  assert.equal(shebang.tokens[0].value, '/usr/bin/env node');
  assert.equal(shebang.tokens[1].value, 'const');
  assert.equal(shebang.tokens[1].line, 2);
  assert.deepEqual(shebang.errors, []);

  const broken = tokenize('/* abc');
  assert.equal(broken.errors.length, 1);
  assert.equal(broken.errors[0].code, 'unterminated-comment');
  assert.equal(broken.errors[0].line, 1);
  assert.equal(broken.tokens[0].type, 'comment');
  assert.equal(broken.tokens[0].raw, '/* abc');
});

test('字符串：转义、反转义、续行与未闭合', () => {
  const escaped = tokenize("const a = 'it\\'s';").tokens.find((token) => token.type === 'string');
  assert.equal(escaped.raw, "'it\\'s'");
  assert.equal(escaped.value, "it's");

  const unicode = tokenize("const u = '\\u0041\\x42\\n';").tokens.find((token) => token.type === 'string');
  assert.equal(unicode.value, 'AB\n');

  const octal = tokenize("const o = '\\101\\012';").tokens.find((token) => token.type === 'string');
  assert.equal(octal.value, 'A\n');

  const continued = tokenize("const s = 'ab\\\ncd';");
  const continuedToken = continued.tokens.find((token) => token.type === 'string');
  assert.equal(continuedToken.value, 'abcd');
  assert.equal(continuedToken.line, 1);
  assert.equal(continuedToken.endLine, 2);
  assert.deepEqual(continued.errors, []);

  const broken = tokenize("const s = 'abc");
  assert.equal(broken.errors.length, 1);
  assert.equal(broken.errors[0].code, 'unterminated-string');
  assert.equal(broken.tokens.at(-1).type, 'string');
  assert.equal(broken.tokens.at(-1).value, 'abc');

  const brokenNewline = tokenize("const s = 'abc\nconst x = 1;");
  assert.equal(brokenNewline.errors[0].code, 'unterminated-string');
  assert.equal(brokenNewline.tokens.find((token) => token.type === 'string').raw, "'abc");
  assert.equal(brokenNewline.tokens.find((token) => token.value === 'const' && token.line === 2).raw, 'const');
});

test('模板：嵌套插值、嵌套模板、插值里的字符串/正则/注释与未闭合', () => {
  const nested = tokenize('const t = `x${ `y${z}` }w`;');
  const templates = nested.tokens.filter((token) => token.type === 'template');
  assert.equal(templates.length, 1);
  assert.equal(templates[0].raw, '`x${ `y${z}` }w`');
  assert.equal(templates[0].value, 'x${ `y${z}` }w');
  assert.equal(nested.tokens.at(-1).raw, ';');
  assert.deepEqual(nested.errors, []);

  const braceString = tokenize('const t = `${ "}" }`;').tokens.find((token) => token.type === 'template');
  assert.equal(braceString.raw, '`${ "}" }`');
  assert.equal(braceString.value, '${ "}" }');

  const regexInside = tokenize('const t = `${ /}/.test(a) }`;');
  assert.equal(regexInside.tokens.filter((token) => token.type === 'template').length, 1);
  assert.equal(regexInside.tokens.at(-1).raw, ';');
  assert.deepEqual(regexInside.errors, []);

  const commentInside = tokenize('const t = `${ 1 /* } */ + 2 }`;');
  assert.equal(commentInside.tokens.filter((token) => token.type === 'template').length, 1);
  assert.deepEqual(commentInside.errors, []);

  const broken = tokenize('const t = `abc');
  assert.equal(broken.errors[0].code, 'unterminated-template');
  assert.equal(broken.tokens.at(-1).type, 'template');
  assert.equal(broken.tokens.at(-1).raw, '`abc');
  assert.equal(broken.tokens.at(-1).value, 'abc');

  const brokenExpr = tokenize('const t = `a${ 1 + `');
  assert.equal(brokenExpr.errors[0].code, 'unterminated-template');
});

test('中文标识符与字符串：UTF-16 offset 与行号', () => {
  const source = "const 名字 = '中文';\n名字;";
  const { tokens, errors } = tokenize(source);
  assert.deepEqual(errors, []);
  const name = tokens[1];
  assert.equal(name.type, 'ident');
  assert.equal(name.value, '名字');
  assert.equal(name.raw, '名字');
  assert.equal(name.start, 6);
  assert.equal(name.end, 8);
  const str = tokens.find((token) => token.type === 'string');
  assert.equal(str.value, '中文');
  assert.equal(str.start, 11);
  assert.equal(str.end, 15);
  const secondUse = tokens.find((token) => token.type === 'ident' && token.value === '名字' && token.line === 2);
  assert.equal(secondUse.raw, '名字');
  assert.equal(secondUse.line, 2);
  assert.equal(secondUse.endLine, 2);
});

test('CRLF：行号与 masked 换行保持一致', () => {
  const source = 'const a = 1;\r\nconst b = 2;\r\n';
  const { tokens, masked, errors } = tokenize(source);
  assert.deepEqual(errors, []);
  const constTokens = tokens.filter((token) => token.value === 'const');
  assert.equal(constTokens[0].line, 1);
  assert.equal(constTokens[1].line, 2);
  assert.equal(masked.length, source.length);
  assert.equal(masked, source);
  assert.equal(masked.split('\r\n').length, source.split('\r\n').length);
  assert.equal(masked.indexOf('\r\n'), source.indexOf('\r\n'));
});

test('masked：代码保留，注释/字符串/正则/模板内容替换为空格', () => {
  const source = "const url = 'https://evil.example/x'; // fetch('https://comment.example')\nconst re = /secret/;\nfetch(url);\n";
  const { masked } = tokenize(source);
  assert.equal(masked.length, source.length);
  assert.equal(masked.split('\n').length, source.split('\n').length);
  assert.equal(masked.includes('evil'), false);
  assert.equal(masked.includes('comment'), false);
  assert.equal(masked.includes('secret'), false);
  assert.equal(masked.includes('https'), false);
  assert.ok(masked.includes('const url ='));
  assert.ok(masked.includes('fetch(url);'));
  assert.equal(maskSource(source), masked);
});

test('非法/未闭合输入不抛异常且 masked 长度一致', () => {
  const inputs = ['', '`', '/*', "'", '\\', '}{)(', '@#$%^&', 'const t = `a${', 'const s = "x\\'];
  for (const input of inputs) {
    assert.doesNotThrow(() => tokenize(input));
    const result = tokenize(input);
    assert.equal(result.masked.length, input.length);
    assert.ok(Array.isArray(result.errors));
    assert.ok(Array.isArray(result.tokens));
  }
  assert.deepEqual(tokenize('').tokens, []);
  assert.deepEqual(tokenize('').errors, []);
});

test('性能：1MB 输入 tokenize < 120ms', (t) => {
  const parts = [];
  let size = 0;
  let index = 0;
  while (size < 1024 * 1024) {
    const chunk = "function f" + index + "(a) { const s = 'https://example.com/" + index + "'; return a / " + (index + 1) + "; } // c" + index + "\n";
    parts.push(chunk);
    size += chunk.length;
    index += 1;
  }
  const source = parts.join('');
  // 先完整跑一遍预热（真实扫描会对大量文件反复调用 tokenize），再取两次计时里的最好成绩，
  // 避免 node --test 并行跑别的测试文件时的偶发 CPU 抖动。
  const warmup = tokenize(source);
  assert.equal(warmup.errors.length, 0);
  function timed() {
    const started = performance.now();
    const value = tokenize(source);
    return { value, elapsed: performance.now() - started };
  }
  const first = timed();
  const second = timed();
  const elapsed = Math.min(first.elapsed, second.elapsed);
  const result = first.value;
  assert.ok(result.tokens.length > 10000);
  assert.equal(result.errors.length, 0);
  assert.equal(result.masked.length, source.length);
  t.diagnostic('1MB 计时 ' + elapsed.toFixed(1) + 'ms（两次 ' + first.elapsed.toFixed(1) + ' / ' + second.elapsed.toFixed(1) + '），tokens ' + result.tokens.length);
  assert.ok(elapsed < 120, 'tokenize 1MB 用时 ' + elapsed.toFixed(1) + 'ms');
});
