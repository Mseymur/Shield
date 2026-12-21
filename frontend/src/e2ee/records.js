// What decrypted payloads become in local history: messages, the placeholders deleted messages leave, system
// lines, and the rules for disappearing messages and erased accounts. Pure functions; client.js applies them.

export const MAX_TEXT_LENGTH = 4000;
// Disappearing-message choices, as in WhatsApp: off, 24 hours, 7 days, 90 days (seconds)
export const TIMER_CHOICES = Object.freeze([0, 86400, 604800, 7776000]);
const TIMER_LABELS = Object.freeze({ 86400: '24 hours', 604800: '7 days', 7776000: '90 days' });
const MIN_TTL_SECONDS = 30; // the server accepts the same range
const MAX_TTL_SECONDS = 365 * 24 * 60 * 60;
const SECOND_MS = 1000;

export const timerLabel = (seconds) => TIMER_LABELS[seconds] ?? 'off';
export const isTimerChoice = (seconds) => TIMER_CHOICES.includes(seconds);
const validTtl = (ttl) => (Number.isInteger(ttl) && ttl >= MIN_TTL_SECONDS && ttl <= MAX_TTL_SECONDS ? ttl : null);

/** When a disappearing message expires. Counted from the earlier of the server's timestamp and our own clock, so a
 * server that post-dates a message can't make it outlive the timer its sender set. */
export function expiryOf(serverTime, ttl, now) {
  const stamped = Date.parse(serverTime);
  const sent = Number.isFinite(stamped) ? Math.min(stamped, now) : now;
  return sent + ttl * SECOND_MS;
}

const senderOf = (sender) => sender && { userId: sender.userId, username: sender.username, deviceId: sender.deviceId };
const withExpiry = (record, expiresAt) => (expiresAt ? { ...record, expiresAt } : record);

// In a disappearing chat no member can opt out: a text lives at most as long as the chat's timer, whatever its
// sender's lifetime says (shorter is honoured)
const effectiveTtl = (ttl, chatTimer) => (chatTimer ? Math.min(ttl ?? chatTimer, chatTimer) : ttl);

/** A received text message, or null if the payload isn't one. chatTimer: this chat's timer at that point. */
export function textRecord(message, payload, sender, now, chatTimer = 0) {
  if (payload?.t !== 'text' || typeof payload.body !== 'string') return null;
  const ttl = effectiveTtl(validTtl(payload.ttl), chatTimer);
  return withExpiry({
    id: message.id, body: payload.body.slice(0, MAX_TEXT_LENGTH), at: message.created_at, sender: senderOf(sender),
    own: false,
  }, ttl && expiryOf(message.created_at, ttl, now));
}

// What a photo message may carry. Everything here ends up in the page (an <img> from a blob or data: URL this device
// builds), so nothing in it is ever a URL or markup someone else wrote.
const MEDIA_TYPES = ['image/webp', 'image/jpeg'];
const MAX_SIDE = 4096;
const MAX_THUMB_CHARS = 4096;
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;
const side = (n) => Number.isInteger(n) && n > 0 && n <= MAX_SIDE;
export function mediaOf(payload) {
  const m = payload?.t === 'media' ? payload : null;
  const ok = m && Number.isSafeInteger(m.blob) && m.blob > 0 && MEDIA_TYPES.includes(m.mime) && side(m.w) && side(m.h)
    && Number.isSafeInteger(m.bytes) && m.bytes > 0 && typeof m.key === 'string' && m.key.length === 44 && B64.test(m.key)
    && typeof m.iv === 'string' && m.iv.length === 16 && B64.test(m.iv)
    && typeof m.thumb === 'string' && m.thumb.length <= MAX_THUMB_CHARS && B64.test(m.thumb);
  return ok ? { blob: m.blob, key: m.key, iv: m.iv, mime: m.mime, w: m.w, h: m.h, bytes: m.bytes, thumb: m.thumb } : null;
}

/** A received photo message, or null. Like a text, it lives no longer than the chat's timer. */
export function mediaRecord(message, payload, sender, now, chatTimer = 0) {
  const media = mediaOf(payload);
  if (!media) return null;
  const ttl = effectiveTtl(validTtl(payload.ttl), chatTimer);
  return withExpiry({ id: message.id, body: '', media, at: message.created_at, sender: senderOf(sender), own: false },
    ttl && expiryOf(message.created_at, ttl, now));
}

export const ownMediaRecord = (id, payload, sender, ttl, now) => withExpiry(
  { id, body: '', media: mediaOf(payload), at: new Date(now).toISOString(), own: true, sender: senderOf(sender) },
  ttl && now + ttl * SECOND_MS);

// A file's name is shown and used to save it: no folders, no control or direction-changing characters (which can
// make "invoice\u202Efdp.exe" read as "invoiceexe.pdf"), and a sane length
const MAX_FILE_NAME = 120;
// eslint-disable-next-line no-control-regex -- control characters are exactly what this removes
const UNSAFE_NAME = /[\u0000-\u001F\u007F\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF/\\:*?"<>|]/g;
export function safeFileName(name) {
  const cleaned = String(name ?? '').replace(UNSAFE_NAME, '_').replace(/^[.\s]+|[.\s]+$/g, '').slice(-MAX_FILE_NAME);
  return cleaned || 'file';
}

export const MAX_FILE_BYTES = 5 * 1024 * 1024;
const MAX_PARTS = 4;
export function fileOf(payload) {
  const f = payload?.t === 'file' ? payload : null;
  const ok = f && Array.isArray(f.parts) && f.parts.length > 0 && f.parts.length <= MAX_PARTS
    && f.parts.every((id) => Number.isSafeInteger(id) && id > 0) && Array.isArray(f.ivs) && f.ivs.length === f.parts.length
    && f.ivs.every((iv) => typeof iv === 'string' && iv.length === 16 && B64.test(iv))
    && typeof f.key === 'string' && f.key.length === 44 && B64.test(f.key)
    && Number.isSafeInteger(f.bytes) && f.bytes > 0 && f.bytes <= MAX_FILE_BYTES && typeof f.name === 'string';
  if (!ok) return null;
  const mime = typeof f.mime === 'string' && /^[\w.+-]+\/[\w.+-]+$/.test(f.mime) ? f.mime.slice(0, 100) : 'application/octet-stream';
  return { parts: f.parts, key: f.key, ivs: f.ivs, bytes: f.bytes, name: safeFileName(f.name), mime };
}

/** A received file message, or null. Like a text, it lives no longer than the chat's timer. */
export function fileRecord(message, payload, sender, now, chatTimer = 0) {
  const file = fileOf(payload);
  if (!file) return null;
  const ttl = effectiveTtl(validTtl(payload.ttl), chatTimer);
  return withExpiry({ id: message.id, body: '', file, at: message.created_at, sender: senderOf(sender), own: false },
    ttl && expiryOf(message.created_at, ttl, now));
}

export const ownFileRecord = (id, payload, sender, ttl, now) => withExpiry(
  { id, body: '', file: fileOf(payload), at: new Date(now).toISOString(), own: true, sender: senderOf(sender) },
  ttl && now + ttl * SECOND_MS);

/** A message this device just sent. */
export const ownTextRecord = (id, body, sender, ttl, now) => withExpiry(
  { id, body, at: new Date(now).toISOString(), own: true, sender: senderOf(sender) }, ttl && now + ttl * SECOND_MS);

/** A line written by this device, never by a sender (so no message can pose as one). subjects: the user ids it
 * names, so it can be erased along with them. */
// events: what the line is about, [{ kind: 'friend' | 'join' | 'new-device' | 'removed' | 'timer', userId }], so the
// chat can act on it (e.g. "View safety number" after a new device). subjects: everyone named, for erasure.
export const systemRecord = (id, at, body, subjects, events = []) => (
  { id, system: true, body, at, own: false, sender: null, subjects, events });

// by: who changed it, or null for a repeat of the current setting (sent when someone new joins)
export function timerEvent(id, at, by, seconds, subjects) {
  if (!by) return systemRecord(id, at, `Disappearing messages are ${seconds ? `on: ${timerLabel(seconds)}` : 'off'}`, []);
  return systemRecord(id, at, seconds
    ? `${by} set messages to disappear after ${timerLabel(seconds)}`
    : `${by} turned off disappearing messages`, subjects, [{ kind: 'timer', userId: subjects[0] ?? null }]);
}

/** The placeholder a message deleted for everyone leaves, or null when `by` may not delete it (only its author or
 * the chat owner may). */
export function tombstone(target, by, ownerId) {
  if (!target || target.system || target.deleted || !by) return null;
  const byAuthor = target.sender?.userId === by.userId;
  if (!byAuthor && by.userId !== ownerId) return null;
  return withExpiry({
    id: target.id, deleted: true, deletedBy: byAuthor ? 'author' : 'owner', body: '', at: target.at,
    sender: target.sender, own: target.own,
  }, target.expiresAt);
}

/** True for anything about an erased account: their messages, and system lines that name them. */
export const mentionsAny = (record, userIds) => userIds.has(record.sender?.userId)
  || (record.subjects ?? []).some((userId) => userIds.has(userId));

export const isExpired = (record, now) => !!record.expiresAt && record.expiresAt <= now;
