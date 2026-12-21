// Chat names are end-to-end encrypted. Each chat has a random 256-bit name key; the server stores only the name's
// AES-GCM ciphertext. The key reaches people inside the join code, after a dot ("12-AbCdEf.<key>"): the app sends
// the server only the part before the dot. Members' new devices get it through the chat's encryption group.

const KEY_BYTES = 32;
const IV_BYTES = 12;
const KEY_PATTERN = /^[A-Za-z0-9_-]{43}$/; // 32 bytes, base64url without padding
const CONTEXT = new TextEncoder().encode('shield-chat-name-v1');

const toB64url = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const fromB64url = (text) => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

export const isNameKey = (key) => typeof key === 'string' && KEY_PATTERN.test(key);
export const newNameKey = () => toB64url(crypto.getRandomValues(new Uint8Array(KEY_BYTES)));

const importKey = (key) => crypto.subtle.importKey('raw', fromB64url(key), 'AES-GCM', false, ['encrypt', 'decrypt']);

/** base64url(iv || ciphertext) of the name under the chat's name key. */
export async function encryptName(key, name) {
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: CONTEXT }, await importKey(key),
    new TextEncoder().encode(name));
  return toB64url(new Uint8Array([...iv, ...new Uint8Array(sealed)]));
}

/** The name, or null if this key doesn't open it (wrong chat, tampered, or not a name at all). */
export async function decryptName(key, blob) {
  try {
    const bytes = fromB64url(blob);
    const opened = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(0, IV_BYTES), additionalData: CONTEXT },
      await importKey(key), bytes.slice(IV_BYTES));
    return new TextDecoder('utf-8', { fatal: true }).decode(opened);
  } catch {
    return null;
  }
}

/** { serverCode, nameKey } from what someone pasted; nameKey is null for older codes without one. */
export function splitJoinCode(code) {
  // Whitespace never belongs in a code: drop any a copy picked up (the key may sit on its own line on screen)
  const [serverCode, nameKey] = String(code).replace(/\s+/g, '').split('.', 2);
  return { serverCode, nameKey: isNameKey(nameKey) ? nameKey : null };
}

export const joinCodeWithKey = (serverCode, nameKey) => (isNameKey(nameKey) ? `${serverCode}.${nameKey}` : serverCode);
