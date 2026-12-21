// What Shield keeps on a device is encrypted at rest (docs/security/local-store.md): every value in the local store is
// sealed with one data key (AES-256-GCM), bound to the place it is stored (store name and key), so a record copied
// off the device is unreadable and one moved to another place in the store doesn't open.
const VERSION = 1;
const IV_BYTES = 12;
const utf8 = new TextEncoder();
const fromUtf8 = new TextDecoder('utf-8', { fatal: true });

const toB64 = (bytes) => {
  let binary = '';
  bytes.forEach((b) => { binary += String.fromCharCode(b); });
  return btoa(binary);
};
const fromB64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

// JSON, plus Uint8Array (keys and MLS state), as {$u8: base64}. A plain object that itself has a $u8 or $esc key
// (say, inside a message someone sent) is escaped as {$esc: object}, so data can never turn into bytes on the way
// back. Anything else JSON would silently mangle is refused.
const TAGS = ['$u8', '$esc'];
function tag(value) {
  if (value instanceof Uint8Array) return { $u8: toB64(value) };
  if (Array.isArray(value)) return value.map(tag);
  if (value === null || typeof value !== 'object') return value;
  if (Object.getPrototypeOf(value) !== Object.prototype) {
    throw new Error(`Can’t keep a ${value.constructor?.name ?? 'value'} in the local store`);
  }
  const tagged = Object.fromEntries(Object.entries(value).filter(([, item]) => item !== undefined).map(([k, item]) => [k, tag(item)]));
  return TAGS.some((t) => Object.hasOwn(value, t)) ? { $esc: tagged } : tagged;
}
function untag(value) {
  if (Array.isArray(value)) return value.map(untag);
  if (value === null || typeof value !== 'object') return value;
  const keys = Object.keys(value);
  if (keys.length === 1 && keys[0] === '$u8') return fromB64(value.$u8);
  const plain = keys.length === 1 && keys[0] === '$esc' ? value.$esc : value;
  return Object.fromEntries(Object.entries(plain).map(([k, item]) => [k, untag(item)]));
}
const encode = (value) => utf8.encode(JSON.stringify(tag(value ?? null)));
const decode = (bytes) => untag(JSON.parse(fromUtf8.decode(bytes)));

const placeOf = (store, key) => utf8.encode(`shield-local-v${VERSION}|${store}|${JSON.stringify(key)}`);

export const isSealed = (value) => !!value && typeof value === 'object' && value.sealed === VERSION
  && value.iv instanceof Uint8Array && value.ct instanceof Uint8Array;

export async function seal(dataKey, store, key, value) {
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: placeOf(store, key) },
    dataKey, encode(value)));
  return { sealed: VERSION, iv, ct };
}

/** The value, or a thrown error: a record that doesn't open under this key at this place is never returned. */
export async function open(dataKey, store, key, envelope) {
  if (!isSealed(envelope)) throw new Error('A record in the local store isn’t sealed');
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: envelope.iv, additionalData: placeOf(store, key) },
    dataKey, envelope.ct).catch(() => { throw new Error('A record in the local store doesn’t open'); });
  return decode(new Uint8Array(plain));
}

export const newDataKeyBytes = () => crypto.getRandomValues(new Uint8Array(32));
/** Non-extractable: page script can use it while Shield is open, but never read it back out. */
export const importDataKey = (bytes) => crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
export { toB64 as sealingToB64, fromB64 as sealingFromB64 };
