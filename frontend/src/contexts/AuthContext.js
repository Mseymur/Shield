import React, { createContext, useState, useContext, useEffect, useCallback, useMemo, useRef } from 'react';
import { apiFetch, setLockedHandler, setTermsRequiredHandler, setUnauthorizedHandler } from '../api';
import { TERMS_VERSION } from '../pages/legal/version';
import { markActive, useIdleLock } from '../idle';

const AuthContext = createContext();
const STORAGE_KEY = 'auth';
const SIGNED_OUT = { isAuthenticated: false, isLocked: false, termsRequired: false, username: null, userId: null };
const SIGNED_IN_ELSEWHERE = 'signed_in_elsewhere';

export function useAuth() {
  return useContext(AuthContext);
}

// sessionStorage only lets the header (or the lock screen) render at once; /api/check-auth is the source of truth.
const readStoredAuth = () => {
  try {
    const stored = JSON.parse(sessionStorage.getItem(STORAGE_KEY));
    return stored?.isAuthenticated ? { ...SIGNED_OUT, ...stored } : SIGNED_OUT;
  } catch (error) {
    console.error('Error parsing stored auth:', error);
    sessionStorage.removeItem(STORAGE_KEY);
    return SIGNED_OUT;
  }
};

const storeAuth = (auth) => {
  if (auth.isAuthenticated) sessionStorage.setItem(STORAGE_KEY, JSON.stringify(auth));
  else sessionStorage.removeItem(STORAGE_KEY);
};

// The auto-lock setting, read from the server whenever Shield is signed in and unlocked.
function useAutolockMinutes(isActive) {
  const [minutes, setMinutes] = useState(null);
  useEffect(() => {
    if (!isActive) return undefined;
    let ignore = false;
    apiFetch('/api/safety/settings').then(({ ok, data }) => {
      if (!ignore && ok) setMinutes(data?.autolock_minutes ?? null);
    });
    return () => { ignore = true; };
  }, [isActive]);
  return [minutes, setMinutes];
}

// A fresh id at every real sign-in on this device (never on a reload). The encryption client compares it to tell a
// real device switch from a device someone else slipped in as you (e2ee/client.js signInMark).
export const SIGN_IN_MARK = 'shield-sign-in';
export function readSignInMark() {
  try {
    return localStorage.getItem(SIGN_IN_MARK);
  } catch {
    return null; // storage blocked: every replacement then counts as a normal switch, as before
  }
}
function markSignIn() {
  try {
    localStorage.setItem(SIGN_IN_MARK, crypto.randomUUID());
  } catch { /* storage blocked */ }
}

export function AuthProvider({ children }) {
  const [auth, setAuthState] = useState(readStoredAuth);
  // False until /api/check-auth has answered once: RequireAuth waits instead of redirecting.
  const [hasChecked, setHasChecked] = useState(false);
  // Why the server signed this browser out (a sign-in on another device): the sign-in page shows it until next sign-in
  const [signedOutReason, setSignedOutReason] = useState(null);
  const authRef = useRef(auth);

  const setAuth = useCallback((next) => {
    authRef.current = next;
    storeAuth(next);
    setAuthState(next);
  }, []);

  const setLocked = useCallback((isLocked) => {
    if (authRef.current.isAuthenticated && authRef.current.isLocked !== isLocked) {
      setAuth({ ...authRef.current, isLocked });
    }
  }, [setAuth]);

  const setTermsRequired = useCallback((termsRequired) => {
    if (authRef.current.isAuthenticated && authRef.current.termsRequired !== termsRequired) {
      setAuth({ ...authRef.current, termsRequired });
    }
  }, [setAuth]);

  /** Agrees to the current Terms; resolves to apiFetch's result so the screen can show an error. */
  const acceptTerms = useCallback(async () => {
    const result = await apiFetch('/api/account/accept-terms', { method: 'POST', json: { terms_version: TERMS_VERSION } });
    if (result.ok) setTermsRequired(false);
    return result;
  }, [setTermsRequired]);

  /** Signs out locally at once; resolves to whether the server also revoked the session. */
  const logout = useCallback(async () => {
    setAuth(SIGNED_OUT);
    const { ok, error } = await apiFetch('/logout', { method: 'POST' });
    if (!ok) console.error('Logout request failed:', error);
    return ok;
  }, [setAuth]);

  const login = useCallback((userData) => {
    markActive();
    markSignIn();
    setSignedOutReason(null);
    setAuth({ ...SIGNED_OUT, isAuthenticated: true, username: userData.username, userId: userData.user_id ?? null });
  }, [setAuth]);

  /** Shows the lock screen at once (chat pages unmount), then locks the session on the server too. */
  const lock = useCallback(async () => {
    setLocked(true);
    const { ok, error } = await apiFetch('/api/safety/lock', { method: 'POST' });
    if (!ok) console.error('Lock request failed:', error);
  }, [setLocked]);

  /** After the server accepted an unlock. */
  const unlocked = useCallback(() => {
    markActive();
    setLocked(false);
  }, [setLocked]);

  // Any /api 401 means the session ended. Wrong-password 401s on /login don't route here.
  // Any 423 means the server locked this session (e.g. another tab went idle).
  // Any 428 means the Terms changed and this account hasn't agreed to them yet.
  useEffect(() => {
    setUnauthorizedHandler((data) => {
      // Kept even if this tab already looks signed out: the server tells only the first request why
      if (data?.code === SIGNED_IN_ELSEWHERE) setSignedOutReason(data.error);
      if (authRef.current.isAuthenticated) logout();
    });
    setLockedHandler(() => setLocked(true));
    setTermsRequiredHandler(() => setTermsRequired(true));
    return () => {
      setUnauthorizedHandler(null);
      setLockedHandler(null);
      setTermsRequiredHandler(null);
    };
  }, [logout, setLocked, setTermsRequired]);

  useEffect(() => {
    let ignore = false;
    apiFetch('/api/check-auth').then(({ ok, data }) => {
      if (ignore) return;
      if (ok && data?.authenticated) {
        setAuth({
          isAuthenticated: true, isLocked: !!data.locked, termsRequired: !!data.terms_required,
          username: data.username, userId: data.user_id,
        });
      } else if (ok && authRef.current.isAuthenticated) {
        setAuth(SIGNED_OUT);
      }
      setHasChecked(true);
    });
    return () => { ignore = true; };
  }, [setAuth]);

  const isActive = auth.isAuthenticated && !auth.isLocked;
  const [autolockMinutes, setAutolockMinutes] = useAutolockMinutes(isActive);
  useIdleLock(isActive, autolockMinutes, lock);

  const contextValue = useMemo(() => ({
    ...auth, hasChecked, signedOutReason, login, logout, lock, unlocked, acceptTerms, setAutolockMinutes,
  }), [auth, hasChecked, signedOutReason, login, logout, lock, unlocked, acceptTerms, setAutolockMinutes]);

  return (
    <AuthContext.Provider value={contextValue}>
      {children}
    </AuthContext.Provider>
  );
}
