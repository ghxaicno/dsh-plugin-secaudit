/**
 * 请求地址来自配置对象：这是插件 SDK 的常规写法。
 */
export async function requestJson(config) {
  const response = await fetch(config.url, {
    method: config.method || 'GET',
    headers: { accept: 'application/json' }
  });
  if (!response.ok) throw new Error('HTTP ' + response.status);
  return response.json();
}
