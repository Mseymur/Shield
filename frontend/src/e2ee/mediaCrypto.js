// Photos (and later video) in encrypted chats: each file sealed on the device with its own random key, which travels
// only inside the end-to-end encrypted message. The server stores ciphertext padded to 64 KB steps, so it learns a
// rough size and nothing else (no type, pixels or name). Pure functions.
const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const PAD_STEP = 64 * 1024;
const MAX_UPLOAD_BYTES = 2 * 1024 * 1024; // the server's limit for one file
export const MAX_MEDIA_BYTES = Math.floor((MAX_UPLOAD_BYTES - TAG_BYTES) / PAD_STEP) * PAD_STEP;

const toB64 = (bytes) => {
  let binary = '';
  bytes.forEach((b) => { binary += String.fromCharCode(b); });
  return btoa(binary);
};
const fromB64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
const aesKey = (raw, usage) => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, [usage]);

/** { ciphertext, key, iv, bytes }: key and iv base64, for the message; ciphertext for the server. */
export async function sealMedia(bytes) {
  if (!(bytes instanceof Uint8Array) || !bytes.length) throw new Error('Nothing to send');
  if (bytes.length > MAX_MEDIA_BYTES) throw new Error('That file is too big to send');
  const padded = new Uint8Array(Math.ceil(bytes.length / PAD_STEP) * PAD_STEP);
  padded.set(bytes);
  const raw = crypto.getRandomValues(new Uint8Array(KEY_BYTES));
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await aesKey(raw, 'encrypt'), padded));
  const sealed = { ciphertext, key: toB64(raw), iv: toB64(iv), bytes: bytes.length };
  raw.fill(0);
  return sealed;
}

// Files are sent in parts, each one upload: one key per file, a fresh IV per part
export const MAX_FILE_BYTES = 5 * 1024 * 1024;
const PART_BYTES = MAX_MEDIA_BYTES;

/** { parts: [ciphertext], key, ivs: [base64], bytes } for a file of up to 5 MB, padded like a photo. */
export async function sealFile(bytes) {
  if (!(bytes instanceof Uint8Array) || !bytes.length) throw new Error('That file is empty');
  if (bytes.length > MAX_FILE_BYTES) throw new Error('Files can be up to 5 MB');
  const padded = new Uint8Array(Math.ceil(bytes.length / PAD_STEP) * PAD_STEP);
  padded.set(bytes);
  const raw = crypto.getRandomValues(new Uint8Array(KEY_BYTES));
  const key = await aesKey(raw, 'encrypt');
  const parts = [];
  const ivs = [];
  for (let start = 0; start < padded.length; start += PART_BYTES) {
    const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
    parts.push(new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, padded.subarray(start, start + PART_BYTES))));
    ivs.push(toB64(iv));
  }
  const sealed = { parts, key: toB64(raw), ivs, bytes: bytes.length };
  raw.fill(0);
  return sealed;
}

/** The file from its parts, in order; any part that doesn't open fails the whole file. */
export async function openFile(parts, { key, ivs, bytes }) {
  if (parts.length !== ivs.length) throw new Error('This file couldn’t be opened');
  const opened = await Promise.all(parts.map((part, i) => openMedia(part, { key, iv: ivs[i], bytes: Infinity })));
  const whole = new Uint8Array(opened.reduce((n, p) => n + p.length, 0));
  opened.reduce((at, p) => { whole.set(p, at); return at + p.length; }, 0);
  return whole.slice(0, bytes);
}

/** The file, or a thrown error when it doesn't open (a swapped or damaged file never does: AES-GCM checks it). */
export async function openMedia(ciphertext, { key, iv, bytes }) {
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(iv) }, await aesKey(fromB64(key), 'decrypt'), ciphertext)
    .catch(() => { throw new Error('This photo couldn’t be opened'); });
  return new Uint8Array(plain).slice(0, bytes);
}
