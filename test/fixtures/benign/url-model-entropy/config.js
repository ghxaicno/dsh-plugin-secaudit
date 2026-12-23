// 模型与接口配置：模型 ID、签名 URL 都是高熵字符串，但不是密钥。
export const API_BASE = 'https://api.deepseek.com/v1/chat/completions';

export const MODEL_ID = 'DeepSeek-V3-0324-A1B2C3D4E5F6G7H8I9J0K1L2';

export const DOWNLOAD_URL = 'https://cdn.deepseek.com/models/DeepSeek-V3-0324-A1B2C3D4E5F6G7H8I9J0K1L2.bin';

export const MODEL_OPTIONS = {
  model: MODEL_ID,
  endpoint: API_BASE + '/chat/completions'
};
