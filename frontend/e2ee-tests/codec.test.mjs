// ts-mls decoder strictness (reported privately as GHSA-27f2-8h9p-hrpr; patched in patches/ts-mls+1.6.4.patch)
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { decodeOptional } from 'ts-mls/codec/optional.js';
import { decodeVarLenData } from 'ts-mls/codec/variableLength.js';
import { decodeUint8 } from 'ts-mls/codec/number.js';

test('a length on more bytes than it needs is malformed (RFC 9420 §2.1.2), so one message has one encoding', () => {
  assert.deepEqual([...decodeVarLenData(Uint8Array.of(0x01, 0xaa), 0)[0]], [0xaa]);
  assert.throws(() => decodeVarLenData(Uint8Array.of(0x40, 0x01, 0xaa), 0));
  assert.throws(() => decodeVarLenData(Uint8Array.of(0x80, 0x00, 0x00, 0x01, 0xaa), 0));
  assert.equal(decodeVarLenData(Uint8Array.of(0x40, 0x40, ...new Uint8Array(64)), 0)[1], 66);
});

test('an optional value is present (1) or absent (0), nothing else', () => {
  const opt = decodeOptional(decodeUint8);
  assert.deepEqual(opt(Uint8Array.of(0), 0), [undefined, 1]);
  assert.deepEqual(opt(Uint8Array.of(1, 7), 0), [7, 2]);
  assert.equal(opt(Uint8Array.of(2, 7), 0), undefined);
  assert.equal(opt(Uint8Array.of(), 0), undefined);
});
