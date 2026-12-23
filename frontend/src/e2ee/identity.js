// Who a device in a group is: the server's certificate over it and its account key's signature. Our MLS Authentication
// Service (mls.js plugs it into ts-mls), and the small encodings everything here shares.
import { defaultCredentialTypes, getCiphersuiteImpl } from 'ts-mls';
import { verifyDevice } from './accountKey.js';

export const SUITE_NAME = 'MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519';
const utf8 = new TextEncoder();
const fromUtf8 = new TextDecoder();

let suitePromise;
export const getSuite = () => (suitePromise ??= getCiphersuiteImpl(SUITE_NAME));

const B64_CHUNK = 0x8000; // spreading a whole commit into fromCharCode overflows the call stack

export function toB64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += B64_CHUNK) {
    binary += String.fromCharCode(...bytes.subarray(i, i + B64_CHUNK));
  }
  return btoa(binary);
}
export const fromB64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

export const certificateMessage = (userId, username, deviceId, signatureKeyB64) =>
  utf8.encode(`shield-device-v1\n${userId}\n${username}\n${deviceId}\n${signatureKeyB64}`);

// accountKey / accountSig (docs/security/account-keys.md): the person's account key and its signature over this
// device. Present on devices signed in with a password since account keys; older devices don't have them yet.
export const encodeIdentity = ({ userId, username, deviceId, certificate, accountKey, accountSig }) => utf8.encode(JSON.stringify({
  v: 1, u: userId, n: username, d: deviceId, c: certificate,
  ...(accountKey !== undefined ? { a: accountKey } : {}), ...(accountSig !== undefined ? { s: accountSig } : {}),
}));

export function decodeIdentity(bytes) {
  try {
    const { v, u, n, d, c, a, s } = JSON.parse(fromUtf8.decode(bytes));
    const valid = v === 1 && Number.isInteger(u) && typeof n === 'string' && Number.isInteger(d) && typeof c === 'string'
      && (a === undefined || typeof a === 'string') && (s === undefined || typeof s === 'string');
    if (!valid) return null;
    return { userId: u, username: n, deviceId: d, certificate: c, ...(a !== undefined || s !== undefined ? { accountKey: a, accountSig: s } : {}) };
  } catch {
    return null;
  }
}

export async function verifyCredential(credential, signaturePublicKey, serverPublicKey) {
  const id = credential.credentialType === defaultCredentialTypes.basic ? decodeIdentity(credential.identity) : null;
  if (!id) return false;
  const suite = await getSuite();
  const message = certificateMessage(id.userId, id.username, id.deviceId, toB64(signaturePublicKey));
  if (!(await suite.signature.verify(serverPublicKey, message, fromB64(id.certificate)))) return false;
  // Every device carries its account key's signature over it (account-keys.md): a device without one, or with one
  // that doesn't verify, is one only a server could make. Refused wherever it appears: an add, a self-join, a Welcome
  try {
    return typeof id.accountKey === 'string' && typeof id.accountSig === 'string'
      && verifyDevice(fromB64(id.accountKey), id.accountSig, id.userId, id.deviceId, toB64(signaturePublicKey));
  } catch {
    return false;
  }
}
