// Local-history rules that need no server: a member can't opt out of the chat's disappearing-message timer.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { textRecord, timerEvent } from '../src/e2ee/records.js';

const DAY = 86400;
const message = { id: 7, created_at: '2026-10-26T10:00:00Z' };
const now = Date.parse('2026-10-26T10:00:05Z');
const sender = { userId: 2, username: 'bob', deviceId: 3 };

test('in a disappearing chat a text expires on the chat timer, whatever its sender claims', () => {
  for (const ttl of [undefined, 365 * DAY, 30 * DAY]) {
    const record = textRecord(message, { t: 'text', body: 'x', ...(ttl ? { ttl } : {}) }, sender, now, DAY);
    assert.equal(record.expiresAt, Date.parse(message.created_at) + DAY * 1000, String(ttl));
  }
  assert.equal(textRecord(message, { t: 'text', body: 'x', ttl: 60 }, sender, now, DAY).expiresAt,
    Date.parse(message.created_at) + 60 * 1000); // a shorter lifetime is honoured
  assert.equal(textRecord(message, { t: 'text', body: 'x' }, sender, now, 0).expiresAt, undefined);
});

test('timer lines use the agreed wording and say what kind of line they are', () => {
  assert.deepEqual(timerEvent(1, 'now', 'alice', DAY, [4]), {
    id: 1, system: true, body: 'alice set messages to disappear after 24 hours', at: 'now', own: false, sender: null,
    subjects: [4], events: [{ kind: 'timer', userId: 4 }],
  });
  assert.equal(timerEvent(2, 'now', 'alice', 0, [4]).body, 'alice turned off disappearing messages');
  assert.equal(timerEvent(3, 'now', null, 7 * DAY, []).body, 'Disappearing messages are on: 7 days');
});
