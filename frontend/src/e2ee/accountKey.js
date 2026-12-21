// Account keys (docs/security/account-keys.md). From the password, on the device: `auth`, the only thing the server
// gets, and `wrap`, which seals the account key and never leaves the device. The account key (Ed25519) signs each of
// the person's devices, so members can refuse a device the server made up. Pure functions.
import { ed25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { scryptAsync } from '@noble/hashes/scrypt.js';
import { sha256 } from '@noble/hashes/sha2.js';

// The weakest key derivation the device accepts, whatever the server says (about 1 s and 64 MB on a phone)
export const KDF_FLOOR = Object.freeze({ N: 2 ** 16, r: 8, p: 1 });
// And the most it will do: a server asking for more could freeze or crash a phone
const KDF_CEILING = Object.freeze({ N: 2 ** 20, r: 32, p: 4 });
const MIN_SALT_BYTES = 16;
const SECRET_BYTES = 32;
const IV_BYTES = 12;
const utf8 = new TextEncoder();

const toB64 = (bytes) => {
  let binary = '';
  bytes.forEach((b) => { binary += String.fromCharCode(b); });
  return btoa(binary);
};
const fromB64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
const toHex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');

function checkedKdf(kdf) {
  const ok = kdf && Number.isInteger(kdf.N) && Number.isInteger(kdf.r) && Number.isInteger(kdf.p)
    && kdf.N >= KDF_FLOOR.N && kdf.r >= KDF_FLOOR.r && kdf.p >= KDF_FLOOR.p && (kdf.N & (kdf.N - 1)) === 0;
  if (!ok) throw new Error('Sign-in settings from the server are too weak; refusing them');
  if (kdf.N > KDF_CEILING.N || kdf.r > KDF_CEILING.r || kdf.p > KDF_CEILING.p) {
    throw new Error('Sign-in settings from the server are out of range; refusing them');
  }
  return { N: kdf.N, r: kdf.r, p: kdf.p };
}

/** { auth: 64 hex chars for the server, wrap: 32 bytes that stay here } from the password and the account's salt. The
 *  username goes into the salt too, so a server handing everyone the same salt can't attack all accounts at once. */
export async function deriveKeys(password, saltB64, kdf, username) {
  const params = checkedKdf(kdf);
  let salt;
  try {
    salt = fromB64(saltB64);
  } catch {
    salt = new Uint8Array();
  }
  if (salt.length < MIN_SALT_BYTES) throw new Error('Sign-in salt is missing or too short');
  const salted = new Uint8Array([...salt, ...utf8.encode(`|${String(username ?? '').toLowerCase()}`)]);
  const master = await scryptAsync(utf8.encode(password.normalize('NFKC')), salted, { ...params, dkLen: 64 });
  const auth = hkdf(sha256, master, undefined, utf8.encode('shield-auth-v1'), SECRET_BYTES);
  const wrap = hkdf(sha256, master, undefined, utf8.encode('shield-wrap-v1'), SECRET_BYTES);
  master.fill(0);
  return { auth: toHex(auth), wrap };
}

export function newAccountKey() {
  const secretKey = ed25519.utils.randomSecretKey();
  return { secretKey, publicKey: ed25519.getPublicKey(secretKey) };
}

const additionalData = (userId) => utf8.encode(`shield-account-key-v1|${Number(userId)}`);
const aesKey = (wrap) => crypto.subtle.importKey('raw', wrap, 'AES-GCM', false, ['encrypt', 'decrypt']);

/** base64(iv || AES-256-GCM(secretKey)), bound to the account. */
export async function sealAccountKey(wrap, userId, secretKey) {
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: additionalData(userId) },
    await aesKey(wrap), secretKey));
  const out = new Uint8Array(IV_BYTES + sealed.length);
  out.set(iv);
  out.set(sealed, IV_BYTES);
  return toB64(out);
}

/** The account's secret key, or null when this password-derived key doesn't open it (never "make a new one"). */
export async function openAccountKey(wrap, userId, sealedB64) {
  try {
    const bytes = fromB64(sealedB64);
    const opened = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(0, IV_BYTES), additionalData: additionalData(userId) },
      await aesKey(wrap), bytes.slice(IV_BYTES));
    return opened.byteLength === SECRET_BYTES ? new Uint8Array(opened) : null;
  } catch {
    return null;
  }
}

export const deviceSignatureMessage = (userId, deviceId, signatureKeyB64) =>
  utf8.encode(`shield-device-v2\n${Number(userId)}\n${Number(deviceId)}\n${signatureKeyB64}`);

/** base64 signature by the account key over one of its devices. */
export const signDevice = (secretKey, userId, deviceId, signatureKeyB64) =>
  toB64(ed25519.sign(deviceSignatureMessage(userId, deviceId, signatureKeyB64), secretKey));

export function verifyDevice(publicKey, signatureB64, userId, deviceId, signatureKeyB64) {
  try {
    return ed25519.verify(fromB64(signatureB64), deviceSignatureMessage(userId, deviceId, signatureKeyB64), publicKey);
  } catch {
    return false;
  }
}

export const newSalt = () => toB64(crypto.getRandomValues(new Uint8Array(MIN_SALT_BYTES)));
export const publicKeyOf = (secretKey) => ed25519.getPublicKey(secretKey);
export { fromB64 as accountKeyFromB64, toB64 as accountKeyToB64 };
