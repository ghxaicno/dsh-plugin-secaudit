// 自定义图标字体的码位映射：私用区（U+E000-F8FF）是图标字体的常规做法，不是隐藏指令。
export const ICON_CODEPOINTS = {
  whale: '',
  gear: '',
  alert: '',
  check: ''
};

export function iconOf(name) {
  return ICON_CODEPOINTS[name] || '';
}
