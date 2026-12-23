// 演示用的 PEM 头夹具：不是密钥，不含任何真实密钥材料。
const SIGNING_KEY = `-----BEGIN RSA PRIVATE KEY-----
test-fixture-only-not-a-real-key
-----END RSA PRIVATE KEY-----`;

export function signPayload(payload) {
  return { payload, algorithm: 'RS256', key: SIGNING_KEY };
}
