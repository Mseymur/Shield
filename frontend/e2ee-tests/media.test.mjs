// Photos: sealed on the device with their own key, padded so the server learns only a rough size, and checked
// strictly when they arrive, since what a photo message carries ends up in the page.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { MAX_MEDIA_BYTES, openMedia, sealMedia } from '../src/e2ee/mediaCrypto.js';
import { mediaOf } from '../src/e2ee/records.js';

test('a photo opens only with its key, and the server sees a padded size', async () => {
  const photo = Uint8Array.from({ length: 70000 }, (_, i) => (i * 31) % 251);
  const sealed = await sealMedia(photo);
  assert.equal(sealed.ciphertext.length, 2 * 64 * 1024 + 16); // 70 000 bytes → two 64 KB steps, plus the tag
  assert.deepEqual(await openMedia(sealed.ciphertext, sealed), photo);
  const other = await sealMedia(photo);
  await assert.rejects(openMedia(sealed.ciphertext, other), /couldn’t be opened/); // another file's key
  const damaged = sealed.ciphertext.slice();
  damaged[5] ^= 1;
  await assert.rejects(openMedia(damaged, sealed), /couldn’t be opened/);
  await assert.rejects(sealMedia(new Uint8Array(MAX_MEDIA_BYTES + 1)), /too big/);
});

test('a photo message carries only what this device can show safely', async () => {
  const sealed = await sealMedia(new Uint8Array([1, 2, 3]));
  const good = { t: 'media', blob: 9, key: sealed.key, iv: sealed.iv, bytes: 3, mime: 'image/webp', w: 800, h: 600, thumb: 'AAAA' };
  assert.deepEqual(mediaOf(good), { blob: 9, key: sealed.key, iv: sealed.iv, mime: 'image/webp', w: 800, h: 600, bytes: 3, thumb: 'AAAA' });
  for (const bad of [
    { thumb: 'https://tracker.example/pixel.png' }, { thumb: 'data:image/png;base64,AAAA' }, { mime: 'image/svg+xml' },
    { mime: 'text/html' }, { w: 0 }, { h: 10000 }, { blob: '9' }, { key: 'short' }, { thumb: 'A'.repeat(5000) },
  ]) assert.equal(mediaOf({ ...good, ...bad }), null, JSON.stringify(bad));
});

test('a file of up to 5 MB goes in parts under one key, and only whole', async () => {
  const { sealFile, openFile } = await import('../src/e2ee/mediaCrypto.js');
  const file = Uint8Array.from({ length: 4 * 1024 * 1024 + 7 }, (_, i) => (i * 7) % 253);
  const sealed = await sealFile(file);
  assert.equal(sealed.parts.length, 3); // ≤ 2 MB per upload
  assert.deepEqual(await openFile(sealed.parts, sealed), file);
  await assert.rejects(openFile([sealed.parts[1], sealed.parts[0], sealed.parts[2]], sealed)); // reordered
  await assert.rejects(openFile(sealed.parts.slice(0, 2), sealed)); // a part missing
  await assert.rejects(sealFile(new Uint8Array(5 * 1024 * 1024 + 1)), /up to 5 MB/);
});

test('file names can’t hide what a file is or where it goes', async () => {
  const { safeFileName, fileOf } = await import('../src/e2ee/records.js');
  assert.equal(safeFileName('invoice\u202Efdp.exe'), 'invoice_fdp.exe'); // no right-to-left trick
  assert.equal(safeFileName('../../etc/passwd'), '_.._etc_passwd');
  assert.equal(safeFileName('report.pdf'), 'report.pdf');
  assert.equal(safeFileName('...'), 'file');
  assert.equal(safeFileName('a'.repeat(300)).length, 120);
  const sealed = { key: 'A'.repeat(43) + '=', ivs: ['AAAAAAAAAAAAAAAA'] };
  const good = { t: 'file', parts: [5], ivs: sealed.ivs, key: sealed.key, bytes: 10, name: 'notes.txt', mime: 'text/plain' };
  assert.equal(fileOf(good).name, 'notes.txt');
  assert.equal(fileOf({ ...good, mime: 'text/html"><script>' }).mime, 'application/octet-stream');
  for (const bad of [{ parts: [] }, { parts: [1, 2] }, { bytes: 6 * 1024 * 1024 }, { key: 'x' }, { name: 5 }]) {
    assert.equal(fileOf({ ...good, ...bad }), null, JSON.stringify(bad));
  }
});
