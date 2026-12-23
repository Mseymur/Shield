// Passkeys (WebAuthn): sign in with Touch ID / Face ID / Windows Hello / a security key. The browser binds a passkey
// to this site's origin, so a lookalike phishing site can't use it.
import { base64URLStringToBuffer, browserSupportsWebAuthn, startAuthentication, startRegistration } from '@simplewebauthn/browser';
import { apiFetch } from './api';

export const PASSKEY = 'passkey';
export const SECURITY_KEY = 'security-key'; // a USB / NFC FIDO2 key with a PIN
const CANCELLED = 'NotAllowedError'; // the user dismissed the system prompt, or it timed out

// WebAuthn runs only on https (or this machine while developing). The desktop app's app:// page can't use it, so
// there the key signs in the person's own browser, on /app-link (desktop/handover.js, pages/AppLink.js).
const webAuthnOrigin = () => window.location.protocol === 'https:' || ['localhost', '127.0.0.1'].includes(window.location.hostname);
export const usesBrowser = () => !!window.shieldPasskey;
export const passkeysAvailable = () => usesBrowser() || (webAuthnOrigin() && browserSupportsWebAuthn());

/** What to tell the person, or null when they cancelled. */
export const describe = (error) => (error?.name === CANCELLED ? null : (error?.message || 'Passkey request failed.'));

/** Asks this browser for a passkey: 'get' to sign in, 'create' to make one. */
export const askThisBrowser = (kind, options) => (kind === 'get'
  ? startAuthentication({ optionsJSON: options }) : startRegistration({ optionsJSON: options }));

async function askInBrowser(kind, options) {
  const result = await window.shieldPasskey.ask(kind, JSON.stringify(options));
  if (result?.credential) return result.credential;
  throw Object.assign(new Error(result?.error || ''), result?.error ? {} : { name: CANCELLED });
}
export const cancelBrowserStep = () => window.shieldPasskey?.cancel();

const ask = (kind, options) => (usesBrowser() ? askInBrowser : askThisBrowser)(kind, options);

const APP_STATE = /^[A-Za-z0-9_-]{43}$/;
const USERNAME = /^[A-Za-z0-9_.-]{3,32}$/; // account_keys.py USERNAME_PATTERN
// All the server sends for each kind (passkeys.py); anything else in a link isn't ours
const FIELDS = {
  get: ['challenge', 'timeout', 'rpId', 'allowCredentials', 'userVerification'],
  create: ['rp', 'user', 'challenge', 'pubKeyCredParams', 'timeout', 'excludeCredentials', 'authenticatorSelection', 'hints',
    'attestation'],
};
const isPhone = () => /Android|iPhone|iPad|Mobile/i.test(navigator.userAgent);

/**
 * The app's request from /app-link#…, or null. Anyone can make such a link, so nothing in it is trusted: the answer
 * can only go to a port on this computer, and the page shows only a real username from it.
 */
export function readAppRequest(hash) {
  if (isPhone()) return null; // the app runs on computers; on a phone another app could be listening
  try {
    const { port, state, kind, options } = JSON.parse(new TextDecoder().decode(base64URLStringToBuffer(hash.slice(1))));
    const isValid = Number.isInteger(port) && port >= 1024 && port <= 65535 && typeof state === 'string' && APP_STATE.test(state)
      && Object.hasOwn(FIELDS, kind) && typeof options.challenge === 'string'
      && (kind === 'get' || (typeof options.user?.name === 'string' && USERNAME.test(options.user.name)));
    if (!isValid) return null;
    return { port, state, kind, options: Object.fromEntries(FIELDS[kind].filter((key) => key in options).map((key) => [key, options[key]])) };
  } catch {
    return null;
  }
}

// Tells the password manager this passkey is dead, so it stops offering it (where the browser supports it)
function forgetPasskey(rpId, credentialId) {
  window.PublicKeyCredential?.signalUnknownCredential?.({ rpId, credentialId })
    ?.catch?.((error) => console.warn('Couldn’t tell the password manager about the old passkey:', error));
}

/** Returns { ok, data, error, cancelled }. */
export async function signInWithPasskey() {
  const options = await apiFetch('/api/passkeys/login/options', { method: 'POST' });
  if (!options.ok) return { ok: false, error: options.error };
  try {
    const credential = await ask('get', options.data.options);
    const result = await apiFetch('/api/passkeys/login/verify', { method: 'POST', json: { credential } });
    if (result.data?.code === 'unknown_passkey') forgetPasskey(options.data.options.rpId, credential.id);
    return { ok: result.ok, data: result.data, error: result.error };
  } catch (error) {
    const message = describe(error);
    return { ok: false, cancelled: !message, error: message };
  }
}

// The server picks a default name by type when name is empty.
async function register(type, totpCode, name) {
  const options = await apiFetch('/api/passkeys/register/options', { method: 'POST', json: { totp_code: totpCode, type } });
  if (!options.ok) return { ok: false, error: options.error };
  try {
    const credential = await ask('create', options.data.options);
    const result = await apiFetch('/api/passkeys/register/verify', { method: 'POST', json: { credential, name } });
    return { ok: result.ok, error: result.error };
  } catch (error) {
    const message = describe(error);
    return { ok: false, cancelled: !message, error: message };
  }
}

/** Adds a passkey to the signed-in account; needs a fresh code from the authenticator app. */
export const addPasskey = (totpCode, name) => register(PASSKEY, totpCode, name);

/** Adds a USB / NFC security key (FIDO2 with a PIN); needs a fresh code from the authenticator app. */
export const addSecurityKey = (totpCode, name) => register(SECURITY_KEY, totpCode, name);
