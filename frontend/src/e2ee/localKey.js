// The data key that seals this device's local store (sealing.js), and how it is kept (docs/security/local-store.md):
// - 'keychain': wrapped by the Mac's Keychain through the desktop app (window.shieldKeychain). Opens by itself.
// - 'password': wrapped by a key from the person's account key, which only their password opens. Shield stays
//   locked on this device until it is typed.
// - 'plain': a browser with neither: kept beside the store. Protects nothing on its own; Settings says so.
import { LOCAL_KEY_UNAVAILABLE, LOCAL_KEY_WRONG } from './codes.js';
import { importDataKey, newDataKeyBytes, sealingFromB64 as fromB64, sealingToB64 as toB64 } from './sealing.js';
import { META, resealStore, storeLocks } from './store.js';

const IV_BYTES = 12;
export const MODES = Object.freeze(['keychain', 'password', 'plain']);
export { LOCAL_KEY_UNAVAILABLE, LOCAL_KEY_WRONG };

const utf8 = new TextEncoder();
const fail = (code, message) => Object.assign(new Error(message), { code });
const keychain = () => globalThis.shieldKeychain ?? null;
export const keychainAvailable = () => !!keychain();
export const defaultMode = () => (keychainAvailable() ? 'keychain' : 'plain');

// The account key never wraps anything itself: a key derived from it for this one purpose and this account does
async function passwordKek(accountSecret, userId) {
  const material = await crypto.subtle.importKey('raw', accountSecret, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(), info: utf8.encode(`shield-local-key-v1|${Number(userId)}`) },
    material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
const placeOf = (userId) => utf8.encode(`shield-local-key-v1|${Number(userId)}`);

async function wrap(mode, bytes, { userId, accountSecret }) {
  if (mode === 'keychain') {
    const sealed = await keychain()?.seal(toB64(bytes));
    if (!sealed) throw fail(LOCAL_KEY_UNAVAILABLE, 'This Mac’s Keychain isn’t available to Shield');
    return { mode, keychain: sealed };
  }
  if (mode === 'password') {
    if (!accountSecret) throw new Error('Your password is needed for this');
    const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: placeOf(userId) },
      await passwordKek(accountSecret, userId), bytes));
    return { mode, iv: toB64(iv), ct: toB64(ct) };
  }
  if (mode === 'plain') return { mode, plain: toB64(bytes) };
  throw new Error(`Unknown way to keep the local key: ${mode}`);
}

/** The data key's bytes, or a thrown error (never a new key: that would lose everything sealed under the old one). */
async function unwrap(wrapping, { userId, accountSecret }) {
  if (wrapping.mode === 'keychain') {
    const opened = await keychain()?.open(wrapping.keychain);
    if (!opened) throw fail(LOCAL_KEY_UNAVAILABLE, 'Shield couldn’t open its key in this Mac’s Keychain');
    return fromB64(opened);
  }
  if (wrapping.mode === 'password') {
    if (!accountSecret) return null; // locked until the password is typed
    try {
      return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(wrapping.iv), additionalData: placeOf(userId) },
        await passwordKek(accountSecret, userId), fromB64(wrapping.ct)));
    } catch {
      throw fail(LOCAL_KEY_WRONG, 'That password didn’t open Shield on this device');
    }
  }
  if (wrapping.mode === 'plain') return fromB64(wrapping.plain);
  throw new Error('This device’s local key is in an unknown form');
}

async function keyFrom(wrapping, secrets) {
  const bytes = await unwrap(wrapping, secrets);
  if (!bytes) return null;
  const key = await importDataKey(bytes);
  bytes.fill(0);
  return key;
}

// A switch cut short (the app quit mid-way) is finished on the next open, with both keys: records are under one or
// the other, and resealStore leaves those already under the new one alone
async function finishPending(inner, meta, secrets) {
  const to = await keyFrom(meta.next, secrets);
  if (!to) return null;
  const from = meta.migrating ? null : await keyFrom(meta.current, secrets);
  if (!meta.migrating && !from) return null;
  await resealStore(inner, { from, to });
  await inner.put(META, { v: 1, gen: meta.gen, current: meta.next });
  return { key: to, mode: meta.next.mode, gen: meta.gen };
}

async function openLocked(inner, secrets) {
  const meta = await inner.get(META);
  if (!meta) {
    const bytes = newDataKeyBytes();
    // Written before anything is sealed: a run cut short finds `next` and finishes (records from before stay readable)
    // With the password at hand (a sign-in), a new store is locked with it from the start
    const mode = secrets.accountSecret ? 'password' : defaultMode();
    await inner.put(META, { v: 1, gen: 1, migrating: true, next: await wrap(mode, bytes, secrets) });
    bytes.fill(0);
    return openLocked(inner, secrets);
  }
  if (meta.next) {
    const done = await finishPending(inner, meta, secrets);
    return done ?? { locked: true, mode: meta.next.mode };
  }
  const key = await keyFrom(meta.current, secrets);
  return key ? { key, mode: meta.current.mode, gen: meta.gen } : { locked: true, mode: meta.current.mode };
}

/**
 * Open this device's data key: { key, mode, gen }, or { locked: true, mode } until the password is given.
 * The first time (a store from before sealing, or a new one) makes a key and seals everything already there.
 * Under the store lock held exclusively, so two tabs opening at once can't each make a key.
 */
export function openLocalKey(inner, { userId, accountSecret = null, locks = storeLocks() } = {}) {
  return locks('exclusive', () => openLocked(inner, { userId, accountSecret }));
}

export const localKeyMode = async (inner) => {
  const meta = await inner.get(META);
  return (meta?.next ?? meta?.current)?.mode ?? null;
};

/**
 * Keep the data key another way. A new data key is made and every record moved to it, so whatever could open the
 * old one (a copied Keychain item, the old plain key) opens nothing written from now on. accountSecret: the opened
 * account key, needed when moving to or from 'password'. The generation goes up first: every open store in every tab
 * then refuses to write under the old key (store.js) until it reopens.
 */
export function changeLocalKeyMode(inner, { mode, userId, accountSecret = null, locks = storeLocks() }) {
  if (!MODES.includes(mode)) throw new Error(`Unknown way to keep the local key: ${mode}`);
  return locks('exclusive', async () => {
    const meta = await inner.get(META);
    if (!meta?.current || meta.next) throw new Error('Open Shield on this device first');
    const secrets = { userId, accountSecret };
    const bytes = newDataKeyBytes();
    const next = await wrap(mode, bytes, secrets);
    bytes.fill(0);
    if (!(await keyFrom(meta.current, secrets))) throw fail(LOCAL_KEY_WRONG, 'Your password is needed for this');
    await inner.put(META, { v: 1, gen: meta.gen + 1, current: meta.current, next });
    const done = await finishPending(inner, await inner.get(META), secrets);
    if (!done) throw fail(LOCAL_KEY_WRONG, 'Your password is needed for this');
    return done;
  });
}
