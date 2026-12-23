/**
 * Worker 线程入口：只做只读文件扫描，按主线程动态下发的文件逐项返回。
 */
import { parentPort, workerData } from 'node:worker_threads';

import { scanFile } from './scan.js';

try {
  const root = workerData.root;
  const options = workerData.options || {};
  parentPort.on('message', (message) => {
    if (!message || message.type !== 'scan' || !message.entry) return;
    try {
      parentPort.postMessage({ type: 'result', id: message.id, result: scanFile(root, message.entry, options) });
    } catch (error) {
      parentPort.postMessage({ type: 'error', id: message.id, error: String(error && error.message ? error.message : error) });
    }
  });
} catch (error) {
  parentPort.postMessage({ type: 'error', error: String(error && error.message ? error.message : error) });
}
