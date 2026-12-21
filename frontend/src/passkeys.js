// Passkeys (WebAuthn): sign in with Touch ID / Face ID / Windows Hello / a security key. The browser binds a passkey
// to this site's origin, so a lookalike phishing site can't use it.
import { browserSupportsWebAuthn, startAuthentication, startRegistration } from '@simplewebauthn/browser';
import { apiFetch } from './api';

export const PASSKEY = 'passkey';
export const SECURITY_KEY = 'security-key'; // a USB / NFC FIDO2 key with a PIN
const CANCELLED = 'NotAllowedError'; // the user dismissed the system prompt, or it timed out

/** False in the desktop app: passkeys belong to the website's origin, which an app:// page doesn't have. */
// WebAuthn runs only on https (or this machine while developing): the desktop app's app:// pages can't use it, so
// they never show passkey buttons that could only fail
const webAuthnOrigin = () => window.location.protocol === 'https:' || ['localhost', '127.0.0.1'].includes(window.location.hostname);
export const passkeysAvailable = () => webAuthnOrigin() && browserSupportsWebAuthn();

const describe = (error) => (error?.name === CANCELLED ? null : (error?.message || 'Passkey request failed.'));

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
    const credential = await startAuthentication({ optionsJSON: options.data.options });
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
    const credential = await startRegistration({ optionsJSON: options.data.options });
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
