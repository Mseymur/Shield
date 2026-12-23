// Chat names are end-to-end encrypted. Each chat has a random 256-bit name key; the server stores only the name's
// AES-GCM ciphertext. The key reaches people inside the join code, after a dot ("12-AbCdEf.<key>"): the app sends
// the server only the part before the dot. Members' new devices get it through the chat's encryption group.
import { displayChatName } from './nameRules.js';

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

/** The names of this device's chats, and the keys that open them. */
export function createChatNames({ store }) {
  const nameKeyId = (chatId) => `namekey:${Number(chatId)}`;
  const nameKey = (chatId) => store.get(nameKeyId(chatId));

  /** Keep a chat's name key (from its join code, or created here). Never sent to the server. */
  async function rememberNameKey(chatId, key) {
    if (isNameKey(key)) await store.put(nameKeyId(chatId), key);
  }

  /** { text, warning } to show for a chat: decrypted with the key this device holds and checked by its own rules
   * (a modified app could create a deceptive name). text is null when this device can't read the name. */
  async function chatName(chatId, { name, name_ct: sealed }) {
    if (!sealed) return name ? displayChatName(name) : { text: null, warning: null };
    const key = await nameKey(chatId);
    const plain = key && await decryptName(key, sealed);
    return plain ? displayChatName(plain) : { text: null, warning: null };
  }

  return { nameKey, rememberNameKey, chatName };
}
