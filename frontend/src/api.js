// One fetch helper for the app's own endpoints. Never throws for HTTP or network failures:
// callers branch on { ok, status, data, error }.
export const NETWORK_ERROR = 'Couldn’t reach Shield. Check your connection and try again.';

let onUnauthorized = null;

/** AuthContext registers a handler that signs the user out when the session has ended; it gets the 401's body. */
export function setUnauthorizedHandler(handler) {
  onUnauthorized = handler;
}

/** For callers with their own fetch (the E2EE client): report an ended session, with the 401's body if any. */
export function reportUnauthorized(data) {
  onUnauthorized?.(data);
}

// The server locked this session (app lock): until it is unlocked, only check-auth, sign-out and unlocking work.
export const LOCKED = 423;
let onLocked = null;

/** AuthContext registers a handler that shows the lock screen. */
export function setLockedHandler(handler) {
  onLocked = handler;
}

/** For callers with their own fetch (the E2EE client): report a locked session. */
export function reportLocked() {
  onLocked?.();
}

// The Terms changed since this account agreed: until it agrees again, only check-auth, accepting, signing out,
// deleting the account and the legal pages work.
export const TERMS_REQUIRED = 428;
let onTermsRequired = null;

/** AuthContext registers a handler that shows the updated-Terms screen. */
export function setTermsRequiredHandler(handler) {
  onTermsRequired = handler;
}

/** For callers with their own fetch (the E2EE client): report that the Terms need agreeing to again. */
export function reportTermsRequired() {
  onTermsRequired?.();
}

const toFormData = (fields) => Object.entries(fields).reduce((formData, [key, value]) => {
  formData.append(key, value);
  return formData;
}, new FormData());

/**
 * @param {string} path
 * @param {{ method?: string, json?: object, form?: object, signal?: AbortSignal, keepalive?: boolean }} options
 */
export async function apiFetch(path, { method = 'GET', json, form, signal, keepalive } = {}) {
  const init = { method, credentials: 'same-origin', signal, keepalive };
  if (json !== undefined) {
    init.headers = { 'Content-Type': 'application/json' };
    init.body = JSON.stringify(json);
  } else if (form) {
    init.body = toFormData(form);
  }

  let response;
  try {
    response = await fetch(path, init);
  } catch (error) {
    if (error.name !== 'AbortError') console.error(`${method} ${path} failed:`, error);
    return { ok: false, status: 0, data: null, error: NETWORK_ERROR };
  }

  const data = await response.json().catch(() => null);
  // Only /api routes mean "session expired" on 401; /login answers 401 for a wrong password.
  if (response.status === 401 && path.startsWith('/api/')) onUnauthorized?.(data);
  if (response.status === LOCKED) onLocked?.();
  if (response.status === TERMS_REQUIRED) onTermsRequired?.();
  const error = response.ok ? null : (data?.error || `Request failed (${response.status})`);
  return { ok: response.ok, status: response.status, data, error };
}
