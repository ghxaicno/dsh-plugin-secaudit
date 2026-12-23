// 固定模板表达式：参数和函数体都是写死的字面量，不拼接外部输入。
const DOUBLE = new Function('value', 'return value * 2;');

/** 用固定的 Function 模板做一次简单计算。 */
export function double(value) {
  return DOUBLE(value);
}
