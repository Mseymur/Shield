// What a chat-list row says (docs/design/chat-ui.md, section 2): the newest message as this device holds it, and how
// many arrived since it was last read here. Plain functions, so they run here without a browser.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { oneLine, rowSummary } from '../src/components/chatPreview.js';

const ME = 1;
const NOW = Date.UTC(2026, 9, 27, 12);
const bob = { userId: 2, username: 'bob' };
const line = (summary) => summary.prefix + summary.text;
const text = (id, body, extra = {}) => ({ id, body, at: '2026-10-27T11:00:00', sender: bob, own: false, ...extra });

test('a chat this device holds nothing for has no preview', () => {
  assert.equal(rowSummary([], { me: ME, now: NOW }), null);
});

test('the newest message is the preview; groups name the sender, 1:1 chats don’t, your own say You', () => {
  const records = [text(1, 'hello'), text(2, 'see you then')];
  assert.equal(line(rowSummary(records, { me: ME, now: NOW })), 'see you then');
  assert.equal(line(rowSummary(records, { me: ME, isGroup: true, now: NOW })), 'bob: see you then');
  const own = [text(3, 'ok', { own: true, sender: { userId: ME, username: 'me' } })];
  assert.equal(line(rowSummary(own, { me: ME, isGroup: true, now: NOW })), 'You: ok');
  // Sent from another of your devices: still yours
  const fromLaptop = [text(4, 'from my laptop', { sender: { userId: ME, username: 'me' } })];
  assert.equal(line(rowSummary(fromLaptop, { me: ME, now: NOW })), 'You: from my laptop');
});

test('system lines read as themselves; deleted, expired and blocked messages never show their text', () => {
  assert.equal(line(rowSummary([text(1, 'You and bob are friends now', { system: true, sender: null })], { me: ME, now: NOW })),
    'You and bob are friends now');
  assert.equal(line(rowSummary([text(1, '', { deleted: true })], { me: ME, now: NOW })), 'Message deleted');
  assert.equal(line(rowSummary([text(1, 'still here'), text(2, 'gone', { expiresAt: NOW - 1 })], { me: ME, now: NOW })),
    'still here');
  assert.equal(rowSummary([text(1, 'gone', { expiresAt: NOW - 1 })], { me: ME, now: NOW }), null);
  assert.equal(line(rowSummary([text(1, 'spam')], { me: ME, blockedIds: new Set([2]), isGroup: true, now: NOW })),
    'Message from someone you blocked');
});

test('unread counts other people’s messages after the last one read here', () => {
  const records = [
    text(1, 'old'), text(2, 'mine', { own: true }), text(3, 'new'), text(4, '', { deleted: true }),
    text(5, 'line', { system: true, sender: null }), text(6, 'newer'),
  ];
  assert.equal(rowSummary(records, { me: ME, now: NOW }).unread, 3); // never opened here: 1, 3 and 6
  assert.equal(rowSummary(records, { me: ME, lastSeenId: 2, now: NOW }).unread, 2);
  assert.equal(rowSummary(records, { me: ME, lastSeenId: 6, now: NOW }).unread, 0);
  assert.equal(rowSummary(records, { me: ME, lastSeenId: 2, blockedIds: new Set([2]), now: NOW }).unread, 0);
  assert.equal(rowSummary([text(8, 'kept'), text(9, 'gone', { expiresAt: NOW - 1 })], { me: ME, now: NOW }).unread, 1);
});

test('someone else’s text can’t reorder the row: no bidi controls, one line', () => {
  assert.equal(oneLine('evil\u202Egnp.exe\u2066x\u2069'), 'evilgnp.exex');
  assert.equal(oneLine('two\nlines\r\n  and\ttabs '), 'two lines and tabs');
  const summary = rowSummary([text(1, '\u202Ehi\nthere', { sender: { userId: 2, username: 'b\u202Eob' } })],
    { me: ME, isGroup: true, now: NOW });
  assert.deepEqual([summary.prefix, summary.text], ['bob: ', 'hi there']);
});

test('a photo, which has no words, reads as Photo', () => {
  const photo = text(1, '', { media: { mime: 'image/webp', w: 4, h: 3, thumb: '' } });
  assert.equal(line(rowSummary([photo], { me: ME, isGroup: true, now: NOW })), 'bob: 📷 Photo');
});

test('a file reads as its name, on one line', () => {
  const file = text(1, '', { file: { name: 'contract\nfinal.pdf', bytes: 10 } });
  assert.equal(line(rowSummary([file], { me: ME, now: NOW })), '📎 contract final.pdf');
});
