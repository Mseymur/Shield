// Account keys on the sign-in pages (docs/security/account-keys.md). The password stays on this device: the server
// gets `auth`, and `wrap` opens the account key, which then signs this device. Loaded on demand (it carries scrypt).
import { apiFetch } from './api';
import {
  accountKeyFromB64, accountKeyToB64, deriveKeys, newAccountKey, newSalt, openAccountKey, publicKeyOf,
  sealAccountKey, KDF_FLOOR,
} from './e2ee/accountKey';

export const ACCOUNT_KEY_UNREADABLE = 'ACCOUNT_KEY_UNREADABLE';

let pending = null; // { wrap } between deriving the keys and finishing the sign-in, in memory only
let accountSecret = null; // the opened account key, in memory only, until this device has signed itself

/** Fields for /login instead of the password. Throws on sign-in settings this device must refuse. */
export async function signInFields(username, password) {
  const { ok, data, error } = await apiFetch('/api/auth/params', { method: 'POST', json: { username } });
  if (!ok) throw new Error(error);
  // Every account has account keys: anything else is a server fishing for something older (re-review #1)
  if (data.version !== 2) throw new Error('Shield’s server sent unexpected sign-in settings. Try again later.');
  const { auth, wrap } = await deriveKeys(password, data.salt, data.kdf, username);
  pending = { wrap };
  return { auth };
}

/** Fields for /signup instead of the password. */
export async function signUpFields(username, password) {
  const salt = newSalt();
  const { auth, wrap } = await deriveKeys(password, salt, KDF_FLOOR, username);
  pending = { wrap };
  return { auth, salt };
}

/** After the account exists and this browser is signed in: open (or, the first time, make) the account key.
 *  A sealed key that won't open is never replaced: encrypted chats stay unsigned on this device and it says why. */
export async function finishSignIn(username, userId) {
  const wrap = pending?.wrap;
  pending = null;
  if (!wrap) return null; // a passkey sign-in: no password here (phase 3)
  try {
    accountSecret = await accountKeyWith(wrap, userId, 'Your account key couldn’t be opened');
    return accountSecret;
  } finally {
    wrap.fill(0);
  }
}

// The account key, opened with the password's key, or made now if the account has none yet (sign-up was cut short
// before it was saved): a device without it can't join anything. Never replaced once it exists (PUT is set-once), so
// every caller has the server check the password first: a key sealed under a mistyped one could never open again
async function accountKeyWith(wrap, userId, message, raced = false) {
  const { ok, status, data } = await apiFetch('/api/account/key');
  if (status === 404 && !raced) {
    const key = newAccountKey();
    const sealed = await sealAccountKey(wrap, userId, key.secretKey);
    const put = await apiFetch('/api/account/key', { method: 'PUT', json: { public_key: accountKeyToB64(key.publicKey), sealed } });
    if (put.ok) return key.secretKey;
    key.secretKey.fill(0);
    if (put.status !== 409) throw new Error(put.error);
    return accountKeyWith(wrap, userId, message, true); // another device just made it: open that one (once)
  }
  if (!ok) throw new Error(data?.error);
  // Use the public key that belongs to what opened, never the server's copy on its own (re-review #10)
  return openedAccountKey(wrap, userId, data, message);
}

// The account key that opens, checked against the account's public key (never the server's word alone); a key that
// opens but doesn't match is wiped before refusing it
async function openedAccountKey(wrap, userId, data, message) {
  const secret = await openAccountKey(wrap, userId, data.sealed);
  if (secret && accountKeyToB64(publicKeyOf(secret)) === data.public_key) return secret;
  secret?.fill(0);
  throw Object.assign(new Error(message), { code: ACCOUNT_KEY_UNREADABLE });
}

const SIGN_IN_AGAIN = 'Sign out and sign in again first, then try once more.';

async function currentKeys(username, password) {
  const { ok, data, error } = await apiFetch('/api/auth/params', { method: 'POST', json: { username } });
  if (!ok) throw new Error(error);
  if (data.version !== 2) throw new Error(SIGN_IN_AGAIN); // upgraded at the next sign-in; never send the password
  return { ...(await deriveKeys(password, data.salt, data.kdf, username)), kdf: data.kdf };
}

/** Fields that prove the password for deleting the account: `auth`, never the password. */
export async function passwordProofFields(username, password) {
  const { auth, wrap } = await currentKeys(username, password);
  wrap.fill(0);
  return { auth };
}

/** Fields for /api/change-password: both passwords as `auth` values, and the same account key sealed with the new
 *  password's key (so friends see no change). */
export async function changePasswordFields(username, userId, oldPassword, newPassword) {
  const old = await currentKeys(username, oldPassword);
  const salt = newSalt();
  const next = await deriveKeys(newPassword, salt, KDF_FLOOR, username);
  try {
    const { ok, status, data } = await apiFetch('/api/account/key');
    if (status === 404) return { current_auth: old.auth, new_auth: next.auth, new_salt: salt };
    if (!ok) throw new Error(data?.error);
    const secret = await openAccountKey(old.wrap, userId, data.sealed);
    if (!secret) throw Object.assign(new Error('Your account key couldn’t be opened'), { code: ACCOUNT_KEY_UNREADABLE });
    const sealed = await sealAccountKey(next.wrap, userId, secret);
    secret.fill(0);
    return { current_auth: old.auth, new_auth: next.auth, new_salt: salt, sealed };
  } finally {
    old.wrap.fill(0);
    next.wrap.fill(0);
  }
}

/** After a passkey sign-in: open the account key with the password, for e2ee.unlock to sign this device. */
export async function unlockDevice(username, userId, password) {
  return unlockWithPassword(username, userId, password, { sessionLocked: false }); // the server checks it first
}

/** Shield on this device keeps its data with the password (docs/security/local-store.md): one entry of it opens the
 *  account key (whose derived key opens the local data key) and unlocks the server session too. While the session is
 *  locked, `auth` unlocks it (this session chose the password earlier); otherwise this session is told it may. */
export async function unlockWithPassword(username, userId, password, { sessionLocked }) {
  const { auth, wrap } = await currentKeys(username, password);
  try {
    const proof = sessionLocked
      ? await apiFetch('/api/safety/unlock', { method: 'POST', json: { auth } })
      : await apiFetch('/api/safety/unlock-method', { method: 'POST', json: { password: true, auth } });
    if (!proof.ok) throw Object.assign(new Error(proof.error || 'That password didn’t work.'), { code: ACCOUNT_KEY_UNREADABLE, status: proof.status });
    return await accountKeyWith(wrap, userId, 'That password didn’t open your account key');
  } finally {
    wrap.fill(0);
  }
}

/** A copy of the opened account key, right after a password sign-in (null otherwise), for locking this device's
 *  store with the password (local-store.md). The caller wipes the copy. */
export const peekAccountSecret = () => accountSecret?.slice() ?? null;

/** The opened account key, once, for this device to sign itself; then it's forgotten. */
export function takeAccountSecret() {
  const secret = accountSecret;
  accountSecret = null;
  return secret;
}

export { accountKeyFromB64 };
