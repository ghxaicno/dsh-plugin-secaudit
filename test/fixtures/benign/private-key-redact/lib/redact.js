// 只做脱敏：把日志里可能出现的私钥块替换成占位符，不读取也不使用任何真实密钥。
const PRIVATE_KEY_BLOCK = /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/;

const FIELD_NAME = /privateKey/gi;

/**
 * 把文本里的 PEM 私钥块和字段名替换掉。
 */
export function redactSecrets(text) {
  const source = String(text == null ? '' : text);
  return source.replace(PRIVATE_KEY_BLOCK, '[redacted-private-key]').replace(FIELD_NAME, 'privateKeyField');
}
