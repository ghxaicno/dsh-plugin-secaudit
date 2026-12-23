import test from 'node:test';
import assert from 'node:assert/strict';

const { internals } = await import('../lib/server.js');

test('pickConfig 只接受合法字段', () => {
  assert.deepEqual(internals.pickConfig({ gateEnabled: false, maxFiles: 100 }), { gateEnabled: false, maxFiles: 100 });
  assert.equal(internals.pickConfig({ gateEnabled: 'yes' }), undefined);
  assert.equal(internals.pickConfig({ maxFiles: 'abc' }), undefined);
  assert.equal(internals.pickConfig({ allowDomains: 123 }), undefined);
  assert.ok(internals.pickConfig({ allowDomains: 'a.com' }));
});

test('sameOrigin 接受同源与回环 host，拒绝外部 origin', () => {
  const origin = 'http://127.0.0.1:1234';
  assert.equal(internals.sameOrigin({ headers: {} }, origin), true);
  assert.equal(internals.sameOrigin({ headers: { origin } }, origin), true);
  assert.equal(internals.sameOrigin({ headers: { origin: 'http://evil.example' } }, origin), false);
});
