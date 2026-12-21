// Photos end to end: the server only ever holds ciphertext, hands it to the chat's devices, and lets go of it once
// every device has it. Real clients, real server, real Postgres.
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';

import { DB, psql, startServer, user } from './live.mjs';

let stop;
before(async () => { if (DB) stop = await startServer(); });
after(() => stop?.());

async function pair(a, b) {
  const alice = await user(a);
  const bob = await user(b);
  const { chat } = await alice.form('/api/chats/create', { name_ct: 'c3RhbmRz' + 'A'.repeat(40), is_group: '1', e2ee: '1' });
  await alice.e2ee.createGroup(chat.id);
  await bob.form('/api/chats/join', { chat_code: chat.join_code });
  await alice.e2ee.approveJoinRequests(chat.id);
  await bob.e2ee.sync(chat.id);
  return { alice, bob, chat };
}

const photo = (marker) => ({
  bytes: new TextEncoder().encode(`RIFF....WEBP ${marker} `.repeat(500)), mime: 'image/webp', w: 1600, h: 1200, thumb: 'AAAA',
});

test('a photo reaches the chat end to end encrypted, and the server lets go once everyone has it', { skip: !DB }, async () => {
  const { alice, bob, chat } = await pair('pic_alice', 'pic_bob');
  const sent = photo('sunset-at-the-lake');
  const id = await alice.e2ee.sendPhoto(chat.id, sent);
  assert.equal(psql(`SELECT count(*) FROM media_blobs WHERE position(convert_to('sunset-at-the-lake', 'UTF8') IN data) > 0`), '0');
  assert.equal(psql(`SELECT count(*) FROM media_blobs WHERE chat_id = ${chat.id}`), '1');

  const message = (await bob.e2ee.sync(chat.id)).messages.find((m) => m.media);
  assert.deepEqual([message.media.mime, message.media.w, message.media.h, message.body], ['image/webp', 1600, 1200, '']);
  const got = await bob.e2ee.mediaFor(chat.id, message.id);
  assert.deepEqual(got.bytes, sent.bytes);
  assert.equal(psql(`SELECT count(*) FROM media_blobs WHERE chat_id = ${chat.id}`), '0'); // every device has it now
  assert.deepEqual((await bob.e2ee.mediaFor(chat.id, message.id)).bytes, sent.bytes); // kept on Bob's device
  assert.deepEqual((await alice.e2ee.mediaFor(chat.id, id)).bytes, sent.bytes); // and on Alice's
});

test('deleting a photo for everyone takes the server’s copy too; one the server let go shows as gone', { skip: !DB }, async () => {
  const { alice, bob, chat } = await pair('pic_carl', 'pic_dina');
  const id = await alice.e2ee.sendPhoto(chat.id, photo('first'));
  await alice.e2ee.deleteMessage(chat.id, id);
  assert.equal(psql(`SELECT count(*) FROM media_blobs WHERE chat_id = ${chat.id}`), '0');

  await alice.e2ee.sendPhoto(chat.id, photo('second'));
  psql(`DELETE FROM media_blobs WHERE chat_id = ${chat.id}`); // as the 7-day sweep would
  const message = (await bob.e2ee.sync(chat.id)).messages.find((m) => m.media && !m.deleted);
  assert.deepEqual(await bob.e2ee.mediaFor(chat.id, message.id), { gone: true });
});

test('a file of a few MB goes in encrypted parts and arrives whole, with a name that can’t mislead', { skip: !DB }, async () => {
  const { alice, bob, chat } = await pair('file_alice', 'file_bob');
  const contents = Uint8Array.from({ length: 4 * 1024 * 1024 }, (_, i) => (i * 13) % 251);
  await alice.e2ee.sendFile(chat.id, new File([contents], 'budget\u202Excl.exe', { type: 'application/vnd.ms-excel' }));
  assert.equal(psql(`SELECT count(*) FROM media_blobs WHERE chat_id = ${chat.id}`), '3');
  const message = (await bob.e2ee.sync(chat.id)).messages.find((m) => m.file);
  assert.deepEqual([message.file.name, message.file.bytes, message.body], ['budget_xcl.exe', contents.length, '']);
  const got = await bob.e2ee.fileFor(chat.id, message.id);
  assert.deepEqual([got.name, got.bytes.length], ['budget_xcl.exe', contents.length]);
  assert.deepEqual(got.bytes, contents);
  assert.equal(psql(`SELECT count(*) FROM media_blobs WHERE chat_id = ${chat.id}`), '0');
});
