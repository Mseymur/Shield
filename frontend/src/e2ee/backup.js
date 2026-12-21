// History backup. A recovery key (120 random bits, shown once, kept by the person) derives an AES-256-GCM key on the
// device; the server stores only the sealed blob. Only history goes in: never group keys or other secrets (a stolen
// backup and recovery key can't read future messages), never disappearing or deleted messages, never chats the
// person chose not to keep. Pure functions; client.js decides when to back up and restore.

const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'; // Crockford base32: no I, L, O, U
const KEY_BYTES = 15; // 120 bits = 24 characters
const KEY_CHARS = 24;
const GROUP = 4;
const IV_BYTES = 12;
const VERSION = 1;
const CONTEXT = 'shield-backup-v1';
const utf8 = new TextEncoder();

const CHUNK = 0x8000; // String.fromCharCode(...bytes) overflows the stack on a large backup
function toB64url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += CHUNK) binary += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
const fromB64url = (text) => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

function toBase32(bytes) {
  let bits = '';
  bytes.forEach((b) => { bits += b.toString(2).padStart(8, '0'); });
  return bits.match(/.{5}/g).map((chunk) => ALPHABET[parseInt(chunk, 2)]).join('');
}

function fromBase32(text) {
  const bits = [...text].map((c) => ALPHABET.indexOf(c).toString(2).padStart(5, '0')).join('');
  return Uint8Array.from(bits.match(/.{8}/g), (byte) => parseInt(byte, 2));
}

/** A new recovery key, grouped for reading: "XXXX-XXXX-XXXX-XXXX-XXXX-XXXX". */
export function newRecoveryKey() {
  const chars = toBase32(crypto.getRandomValues(new Uint8Array(KEY_BYTES)));
  return chars.match(new RegExp(`.{${GROUP}}`, 'g')).join('-');
}

/** The 24 characters of a typed recovery key (case, spaces, dashes and O/I/L look-alikes forgiven), or null. */
export function normalizeRecoveryKey(text) {
  const chars = String(text).toUpperCase().replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  return chars.length === KEY_CHARS && [...chars].every((c) => ALPHABET.includes(c)) ? chars : null;
}

/** The AES-GCM key a recovery key opens backups with (throws on a malformed key). 120 random bits need no slow KDF. */
export async function backupKeyFrom(recoveryKey) {
  const chars = normalizeRecoveryKey(recoveryKey);
  if (!chars) throw new Error('That isn’t a recovery key');
  const material = await crypto.subtle.importKey('raw', fromBase32(chars), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: utf8.encode(CONTEXT), info: utf8.encode('history') },
    material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

const kept = (message) => !message.deleted && !message.expiresAt;

/** What goes into a backup. chats: [{chatId, ownerId, keepOnDevice?, messages}] as stored on this device. */
export function backupPayload(chats, now, pins = {}) {
  return {
    v: VERSION,
    createdAt: now,
    pins, // the account keys this device pinned, so a restored device doesn't start trusting from scratch
    chats: chats.filter((chat) => chat.keepOnDevice !== false)
      .map(({ chatId, ownerId, messages }) => ({ chatId, ownerId, messages: messages.filter(kept) }))
      .filter((chat) => chat.messages.length > 0),
  };
}

// Bound to the account, so a backup can't be passed off as another person's
const additionalData = (userId) => utf8.encode(`${CONTEXT}|${Number(userId)}`);

export async function sealBackup(key, userId, payload) {
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: additionalData(userId) }, key,
    utf8.encode(JSON.stringify(payload)));
  const out = new Uint8Array(IV_BYTES + sealed.byteLength);
  out.set(iv);
  out.set(new Uint8Array(sealed), IV_BYTES);
  return toB64url(out);
}

/** The backup's payload, or null if this key doesn't open it (wrong key, another account, tampered, not a backup). */
export async function openBackup(key, userId, blob) {
  try {
    const bytes = fromB64url(blob);
    const opened = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(0, IV_BYTES), additionalData: additionalData(userId) },
      key, bytes.slice(IV_BYTES));
    const payload = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(opened));
    return payload?.v === VERSION && Array.isArray(payload.chats) ? payload : null;
  } catch {
    return null;
  }
}
