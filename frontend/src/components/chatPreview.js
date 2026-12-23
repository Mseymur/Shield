// What a chat-list row says about a chat (docs/design/chat-ui.md, section 2), from the records this device holds:
// previews are decrypted here, never by the server. Kept free of JSX so it's tested in plain Node
// (e2ee-tests/chatPreview.test.mjs).

const isVisible = (record, now) => !record.expiresAt || record.expiresAt > now;

// Direction overrides, embeddings and isolates: none may reorder the row around someone else's text
const BIDI_CONTROLS = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;
/** Someone else's text on one line: bidi controls removed, runs of whitespace (newlines too) as one space. */
export const oneLine = (text) => String(text ?? '').replace(BIDI_CONTROLS, '').replace(/\s+/g, ' ').trim();

// A photo or a file has no words (its body is ''): the row names it instead
const textOf = (record) => {
  if (record.media) return '📷 Photo';
  if (record.file) return `📎 ${oneLine(record.file.name)}`;
  return oneLine(record.body);
};

// { prefix, text }: the row shows the prefix (who), then the text isolated in its own <bdi>
function preview(record, { isMine, isBlocked, isGroup }) {
  if (record.system) return { prefix: '', text: oneLine(record.body) };
  if (record.deleted) return { prefix: '', text: 'Message deleted' };
  if (isBlocked) return { prefix: '', text: 'Message from someone you blocked' };
  if (isMine) return { prefix: 'You: ', text: textOf(record) };
  // The sender comes from the message's own MLS credential (records.js), never from the server's member list
  return { prefix: isGroup ? `${oneLine(record.sender?.username) || 'Someone'}: ` : '', text: textOf(record) };
}

const mine = (record, me) => record.own || (me != null && record.sender?.userId === me);
const blocked = (record, me, blockedIds) => !mine(record, me) && blockedIds.has(record.sender?.userId);
// Something a person who isn't you, and whom you haven't blocked, wrote and that's still there to read
const isFromOthers = (record, me, blockedIds) => !record.system && !record.deleted && !mine(record, me)
  && !blocked(record, me, blockedIds);

/** The id of the newest message someone else wrote here (0: none). */
export const newestFromOthers = (records, { me, blockedIds = new Set(), now = Date.now() }) => records.reduce(
  (newest, record) => (isVisible(record, now) && isFromOthers(record, me, blockedIds) ? Math.max(newest, record.id) : newest), 0);

/**
 * { prefix, text, at, unread } for a chat's row, or null when this device holds nothing to show. me: this account's user id
 * (messages from your other devices are yours too). lastSeenId: the newest message read on this device.
 */
export function rowSummary(records, { me, lastSeenId = 0, blockedIds = new Set(), isGroup = false, now = Date.now() }) {
  const visible = records.filter((record) => isVisible(record, now));
  const last = visible[visible.length - 1];
  if (!last) return null;
  const unread = visible.filter((record) => record.id > lastSeenId && isFromOthers(record, me, blockedIds)).length;
  return { ...preview(last, { isMine: mine(last, me), isBlocked: blocked(last, me, blockedIds), isGroup }), at: last.at, unread };
}
