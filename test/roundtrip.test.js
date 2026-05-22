#!/usr/bin/env node
const assert = require('assert');
const {
  secureInxEncodeString,
  secureInxDecodeString,
  secureInxEncodeJSON,
  secureInxDecodeJSON,
  generateSessionKey,
} = require('../lib/inx');

async function run() {
  const key = generateSessionKey();
  const plain = 'ClockX payroll export — confidential 2026-03';

  const payload = await secureInxEncodeString(plain, { sessionKey: key });
  assert.ok(Array.isArray(payload.symbols));
  assert.ok(payload.symbols.length > 0);
  assert.ok(payload.bundle.length > 0);
  assert.ok(payload.vectorMatrixInv);

  const decoded = await secureInxDecodeString(payload, { sessionKey: key });
  assert.strictEqual(decoded, plain);

  const obj = { tenant: 'acme', month: 3, rows: [1, 2, 3] };
  const enc = await secureInxEncodeJSON(obj, { sessionKey: key });
  const dec = await secureInxDecodeJSON(enc, { sessionKey: key });
  assert.deepStrictEqual(dec, obj);

  // Wrong key must fail
  let failed = false;
  try {
    await secureInxDecodeString(payload, { sessionKey: 'wrong-key' });
  } catch {
    failed = true;
  }
  assert.ok(failed, 'wrong key should fail decrypt');

  console.log('INX roundtrip tests passed');
}

run().catch(err => {
  console.error(err);
  process.exit(1);
});
