// Rules behind the message list (docs/design/chat-ui.md, sections 1 and 4), kept free of JSX so they're tested in
// plain Node (e2ee-tests/messageRuns.test.mjs).

export const RUN_GAP_MS = 5 * 60 * 1000; // a run: the same sender within five minutes
export const LONG_PRESS_MS = 500;
export const MOVE_TOLERANCE_PX = 10; // a press that moves further is a scroll, not a long-press

/** Does `message` start a new run after `prev`? Runs follow the account id, not the display name. */
export function startsRun(prev, message) {
  if (!prev || prev.system) return true;
  if (prev.senderId !== message.senderId) return true;
  return Date.parse(message.timestamp) - Date.parse(prev.timestamp) > RUN_GAP_MS;
}

/** Is `message` the last of its run before `next`? Only the last bubble of a run shows its time (as in Signal), so
 *  a burst of messages reads as one block; every bubble still has its time for screen readers and on hover. */
export function endsRun(message, next) {
  return !next || next.system || startsRun(message, next);
}

/** What a screen reader announces for a message: "bob, hey, 14:02". Hidden text is never read out. */
export function messageLabel(message, time) {
  const who = message.own ? 'You' : message.sender;
  const what = message.deleted ? 'message deleted'
    : message.blocked ? 'message from someone you blocked' : message.text;
  return `${who}, ${what}, ${time}`;
}

const MOVES = { ArrowDown: 1, ArrowUp: -1 };

/** The message index a key moves focus to, or null for any other key. */
export function nextIndex(key, index, count) {
  if (key === 'Home') return 0;
  if (key === 'End') return count - 1;
  if (!(key in MOVES)) return null;
  return Math.min(count - 1, Math.max(0, index + MOVES[key]));
}

export const isMenuKey = (event) => event.key === 'ContextMenu' || (event.key === 'F10' && event.shiftKey);

export const isPressCancelled = (start, now) => Math.hypot(now.x - start.x, now.y - start.y) > MOVE_TOLERANCE_PX;
