// The message list's rules (docs/design/chat-ui.md): who gets a name, what a screen reader hears, where arrow keys
// go, and when a press becomes a long-press. Plain functions, so they run here without a browser.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  LONG_PRESS_MS, MOVE_TOLERANCE_PX, endsRun, isMenuKey, isPressCancelled, messageLabel, nextIndex, startsRun,
} from '../src/components/messageRuns.js';

const at = (minute) => new Date(Date.UTC(2026, 9, 26, 14, minute)).toISOString();
const msg = (id, senderId, minute, extra = {}) => ({ id, senderId, sender: `user${senderId}`, timestamp: at(minute), text: 'hi', ...extra });

test('only the last bubble of a run shows its time', () => {
  assert.equal(endsRun(msg(1, 2, 0), msg(2, 2, 1)), false); // the same person a minute later: the run goes on
  assert.equal(endsRun(msg(1, 2, 0), msg(2, 3, 1)), true); // someone else replies
  assert.equal(endsRun(msg(1, 2, 0), msg(2, 2, 6)), true); // a gap of more than five minutes
  assert.equal(endsRun(msg(1, 2, 0), { ...msg(2, 2, 1), system: true }), true); // a system line in between
  assert.equal(endsRun(msg(1, 2, 0), undefined), true); // the newest message
});

test('a run is the same sender within five minutes; a system line or a gap starts a new one', () => {
  assert.equal(startsRun(null, msg(1, 2, 0)), true);
  assert.equal(startsRun(msg(1, 2, 0), msg(2, 2, 4)), false);
  assert.equal(startsRun(msg(1, 2, 0), msg(2, 2, 6)), true); // more than 5 minutes later
  assert.equal(startsRun(msg(1, 2, 0), msg(2, 3, 1)), true); // someone else
  assert.equal(startsRun({ ...msg(1, 2, 0), system: true }, msg(2, 2, 1)), true);
  // Two people who share a display name are still two senders: runs follow the account id
  assert.equal(startsRun(msg(1, 2, 0, { sender: 'sam' }), msg(2, 3, 1, { sender: 'sam' })), true);
});

test('a screen reader hears who, what and when, never hidden text', () => {
  assert.equal(messageLabel(msg(1, 2, 0, { text: 'hey' }), '14:00'), 'user2, hey, 14:00');
  assert.equal(messageLabel(msg(1, 2, 0, { own: true, text: 'ok' }), '14:00'), 'You, ok, 14:00');
  assert.equal(messageLabel(msg(1, 2, 0, { deleted: true, text: 'secret' }), '14:00'), 'user2, message deleted, 14:00');
  assert.equal(messageLabel(msg(1, 2, 0, { blocked: true, text: 'spam' }), '14:00'),
    'user2, message from someone you blocked, 14:00');
});

test('arrow keys, Home and End move between messages and stop at the ends', () => {
  assert.equal(nextIndex('ArrowDown', 0, 3), 1);
  assert.equal(nextIndex('ArrowDown', 2, 3), 2);
  assert.equal(nextIndex('ArrowUp', 0, 3), 0);
  assert.equal(nextIndex('ArrowUp', 2, 3), 1);
  assert.equal(nextIndex('Home', 2, 3), 0);
  assert.equal(nextIndex('End', 0, 3), 2);
  assert.equal(nextIndex('a', 1, 3), null);
});

test('Shift+F10 and the ContextMenu key open the message menu', () => {
  assert.equal(isMenuKey({ key: 'F10', shiftKey: true }), true);
  assert.equal(isMenuKey({ key: 'ContextMenu', shiftKey: false }), true);
  assert.equal(isMenuKey({ key: 'F10', shiftKey: false }), false);
  assert.equal(isMenuKey({ key: 'Enter', shiftKey: false }), false);
});

test('a press that moves (a scroll) is not a long-press', () => {
  assert.ok(LONG_PRESS_MS >= 400 && LONG_PRESS_MS <= 600);
  assert.equal(isPressCancelled({ x: 10, y: 10 }, { x: 10 + MOVE_TOLERANCE_PX - 1, y: 10 }), false);
  assert.equal(isPressCancelled({ x: 10, y: 10 }, { x: 10, y: 10 + MOVE_TOLERANCE_PX + 1 }), true);
});
