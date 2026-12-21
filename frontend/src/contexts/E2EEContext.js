import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { readSignInMark, useAuth } from './AuthContext';
import { LOCKED, reportLocked, reportTermsRequired, reportUnauthorized, TERMS_REQUIRED } from '../api';
import { forgetPins } from '../usePinnedChats';
import { DEVICE_LIMIT, SERVER_KEY_CHANGED } from '../e2ee/codes';
import { createApi } from '../e2ee/api';
import { createIndexedDbStore, createMemoryStore, createSealedStore, deleteIndexedDbStore } from '../e2ee/store';
import { LOCAL_KEY_WRONG, changeLocalKeyMode, openLocalKey } from '../e2ee/localKey';

const UNAUTHORIZED = 401;
const E2EEContext = createContext({
  client: null, ready: false, error: null, retry: () => {}, reset: null, forget: null, isKnownE2EE: null,
});
const EXPIRY_SWEEP_MS = 60 * 1000;
const IDLE = {
  client: null, store: null, inner: null, ready: false, error: null, localLocked: false, localMode: null, needsPasswordSetup: false,
};

export const IDENTITY_CHANGED_ERROR =
  'Shield’s server identity changed. For your safety, encrypted chats are disabled on this device.';
const DEVICE_LIMIT_ERROR =
  'Too many browsers are set up for encrypted chats on your account. Remove one you no longer use in your account settings, then try again.';
const SETUP_ERROR = 'Couldn’t set up encryption on this browser. Check your connection and try again.';
const LOCAL_KEY_ERROR =
  'Shield couldn’t open its key on this device, so it can’t read what it keeps here. Resetting encryption on this device starts it fresh.';

// Tabs of this browser tell each other when the local key changed, so they reopen instead of writing under the old one
const keyChannel = typeof BroadcastChannel === 'undefined' ? null : new BroadcastChannel('shield-local-key');

export function useE2EE() {
  return useContext(E2EEContext);
}

function describeError(error) {
  if (error?.code === SERVER_KEY_CHANGED) return IDENTITY_CHANGED_ERROR;
  if (error?.code === DEVICE_LIMIT) return DEVICE_LIMIT_ERROR;
  if (error?.code === 'LOCAL_KEY_UNAVAILABLE') return LOCAL_KEY_ERROR;
  return SETUP_ERROR;
}
const isFatal = (message) => message === IDENTITY_CHANGED_ERROR;

// The E2EE client has its own fetch; an ended or locked session, or new Terms, must be handled there as everywhere else
const fetchWithSessionCheck = (...args) => fetch(...args).then((response) => {
  // The body may say why (signed in on another device); read a copy so the E2EE client still gets the original
  if (response.status === UNAUTHORIZED) response.clone().json().catch(() => null).then(reportUnauthorized);
  if (response.status === LOCKED) reportLocked();
  if (response.status === TERMS_REQUIRED) reportTermsRequired();
  return response;
});

// What this device keeps is sealed at rest (docs/security/local-store.md): the store underneath (`inner`) only ever
// holds sealed records, and the app works on the sealed view of it. accountSecret: the opened account key, when the
// person just typed their password (needed when the data key is kept with the password).
async function openClient(userId, accountSecret = null) {
  let inner;
  try {
    inner = await createIndexedDbStore(userId);
  } catch (error) {
    // Private windows and some embedded browsers have no IndexedDB: keys then last only for this tab, never on disk
    console.warn('IndexedDB unavailable, keeping encryption keys in memory:', error);
    inner = null;
  }
  // Loaded only now: visitors who never sign in don't download the MLS library
  const [{ createE2EEClient }, { peekAccountSecret, takeAccountSecret }] = await Promise.all([import('../e2ee/client'), import('../accountSignIn')]);
  let store = createMemoryStore();
  let localMode = null;
  if (inner) {
    // Saved messages are always locked with the password (the user's rule): right after a password sign-in the key
    // is at hand, so a store kept any other way moves to it now; otherwise the app asks once (needsPasswordSetup)
    const signInSecret = accountSecret ? null : peekAccountSecret();
    const secret = accountSecret ?? signInSecret;
    try {
      let local = await openLocalKey(inner, { userId, accountSecret: secret });
      if (!local.locked && local.mode !== 'password' && secret) {
        local = await changeLocalKeyMode(inner, { mode: 'password', userId, accountSecret: secret });
      }
      localMode = local.mode;
      if (local.locked) return { locked: true, inner, localMode };
      store = createSealedStore(inner, local.key, { gen: local.gen });
    } catch (error) {
      throw Object.assign(error, { inner });
    } finally {
      signInSecret?.fill(0);
    }
  }
  const client = createE2EEClient({
    api: createApi(fetchWithSessionCheck), store, signInMark: readSignInMark, accountSecret: takeAccountSecret,
  });
  try {
    await client.init();
  } catch (error) {
    // Keep the store even when setup fails: it still answers "is this chat end-to-end encrypted?"
    throw Object.assign(error, { store, inner });
  }
  return { client, store, inner, localMode };
}

function stateOf(opened, userId) {
  if (opened.locked) return { ...IDLE, inner: opened.inner, localLocked: true, localMode: opened.localMode };
  return {
    client: opened.client, store: opened.store, inner: opened.inner, ready: true, error: null, localLocked: false,
    localMode: opened.localMode,
    // A store from before the password-only rule (1.0.7–1.0.9): the app asks for the password once to lock it
    needsPasswordSetup: !!opened.inner && opened.localMode !== 'password',
  };
}

export function E2EEProvider({ children }) {
  const { isAuthenticated, isLocked, termsRequired, userId, username, unlocked } = useAuth();
  const [state, setState] = useState(IDLE);
  const [attempt, setAttempt] = useState(0);
  // StrictMode mounts effects twice: share one in-flight setup per user and attempt (init() is also locked
  // across tabs inside the client).
  const pendingRef = useRef(null);
  const storeRef = useRef(null);
  // The store underneath now in use; the one before is closed, so erasing the account's store never waits on it
  const keep = useCallback((inner) => {
    if (storeRef.current && storeRef.current !== inner) storeRef.current.close()?.catch?.(() => {});
    storeRef.current = inner;
  }, []);

  useEffect(() => {
    // Locked: drop the client too, so its keys and state leave memory until Shield is unlocked
    if (!isAuthenticated || !userId || isLocked || termsRequired) {
      pendingRef.current = null;
      setState(IDLE);
      return undefined;
    }
    const key = `${userId}:${attempt}`;
    if (pendingRef.current?.key !== key) pendingRef.current = { key, promise: openClient(userId) };

    let ignore = false;
    pendingRef.current.promise.then(
      (opened) => {
        keep(opened.inner ?? opened.store);
        if (!ignore) setState(stateOf(opened, userId));
      },
      (error) => {
        console.error('E2EE setup failed:', error);
        keep(error.inner ?? error.store ?? null);
        if (!ignore) setState({ ...IDLE, store: error.store ?? null, inner: error.inner ?? null, error: describeError(error) });
      },
    );
    return () => { ignore = true; };
  }, [isAuthenticated, isLocked, termsRequired, userId, attempt, keep]);

  // A manual open (after the password) stands for this attempt, so the effect above doesn't open it again locked
  const adopt = useCallback((opened) => {
    pendingRef.current = { key: `${userId}:${attempt}`, promise: Promise.resolve(opened) };
    keep(opened.inner ?? opened.store);
    setState(stateOf(opened, userId));
  }, [userId, attempt, keep]);

  // The password opens the account key (accountSignIn.js), which is what the local data key is kept with. It also
  // unlocks the server session when that is locked, so a person types it once
  const accountSecretFor = useCallback(async (password) => {
    const { unlockWithPassword, ACCOUNT_KEY_UNREADABLE } = await import('../accountSignIn');
    return unlockWithPassword(username, userId, password, { sessionLocked: isLocked }).catch((error) => {
      // The status stays: a 401 means too many tries ended the session (the lock screen signs out)
      throw error.code === ACCOUNT_KEY_UNREADABLE
        ? Object.assign(new Error('That password didn’t work.'), { code: LOCAL_KEY_WRONG, status: error.status }) : error;
    });
  }, [username, userId, isLocked]);

  /** Shield is locked on this device and keeps its data with the password: open both with it. Throws error.code
   *  LOCAL_KEY_WRONG for a wrong password. */
  const unlockLocal = useCallback(async (password) => {
    const secret = await accountSecretFor(password);
    try {
      const opened = await openClient(userId, secret);
      if (opened.client?.needsPassword()) await opened.client.unlock(secret.slice()); // signs this device too
      adopt(opened);
      if (isLocked) unlocked();
    } finally {
      secret.fill(0);
    }
  }, [accountSecretFor, adopt, userId, isLocked, unlocked]);

  /** Lock what Shield keeps here with the password: a device set up before password-only, or a browser that kept it
   *  another way (needsPasswordSetup). The setup screen calls it as setUnlockMethod('password', password). */
  const setUnlockMethod = useCallback(async (method, password = null) => {
    if (method !== 'password') throw new Error('Shield on this device opens only with your password.');
    if (!state.inner) throw new Error('This browser doesn’t keep anything between visits, so there’s nothing to lock.');
    if (state.localMode === 'password') return;
    const secret = await accountSecretFor(password ?? '');
    let failure = null;
    try {
      // Under the store lock, every tab's store refuses the old key from here on (store.js)
      await changeLocalKeyMode(state.inner, { mode: 'password', userId, accountSecret: secret });
      keyChannel?.postMessage({ userId });
    } catch (error) {
      failure = error;
    }
    try {
      adopt(await openClient(userId, secret)); // a switch cut short is finished on open (localKey.js)
    } catch (error) {
      setState({ ...IDLE, inner: error.inner ?? state.inner, error: describeError(error) });
      failure = failure ?? error;
    } finally {
      secret.fill(0);
    }
    if (failure) throw failure;
  }, [state.inner, state.localMode, accountSecretFor, adopt, userId]);

  // Another tab changed the key: open again with the new one (it may now need the password)
  useEffect(() => {
    if (!keyChannel) return undefined;
    const onChange = (event) => { if (event.data?.userId === userId) setAttempt((n) => n + 1); };
    keyChannel.addEventListener('message', onChange);
    return () => keyChannel.removeEventListener('message', onChange);
  }, [userId]);

  // Disappearing messages leave this device on time, even in chats nobody opens
  const activeClient = state.client;
  useEffect(() => {
    if (!activeClient) return undefined;
    const sweep = () => activeClient.purgeAllExpired()
      .catch((error) => console.error('Couldn’t erase expired messages:', error));
    sweep();
    const timer = setInterval(sweep, EXPIRY_SWEEP_MS);
    return () => clearInterval(timer);
  }, [activeClient]);

  const retry = useCallback(() => {
    setState(IDLE);
    setAttempt((n) => n + 1);
  }, []);

  /** Erase this account's keys and decrypted history from this browser (e.g. the account was deleted). */
  const forget = useCallback(async () => {
    await storeRef.current?.close();
    storeRef.current = null;
    if (userId) await deleteIndexedDbStore(userId).catch((error) => console.error('Couldn’t erase local keys:', error));
    if (userId) forgetPins(userId); // nothing of a deleted or reset account stays behind
  }, [userId]);

  /** Start over on this browser: revoke its device, erase its keys, enrol a fresh device. */
  const reset = useCallback(async () => {
    await state.client?.revokeThisDevice();
    await forget();
    retry();
  }, [state.client, forget, retry]);

  /** After a passkey sign-in: the password opens the account key, which signs this device so it can join chats.
   *  Throws (error.code ACCOUNT_KEY_UNREADABLE for a wrong password) for the sheet to show. */
  const unlockWithPassword = useCallback(async (password) => {
    const { unlockDevice } = await import('../accountSignIn');
    await state.client.unlock(await unlockDevice(username, userId, password));
    setState((current) => ({ ...current })); // needsPassword() changed
  }, [state.client, username, userId]);

  const value = useMemo(() => ({
    client: state.client,
    // A passkey sign-in on a device without the account signature: chats wait until unlockWithPassword
    needsPassword: !!state.client?.needsPassword(),
    unlockWithPassword,
    ready: state.ready,
    error: state.error,
    retry: state.error && !isFatal(state.error) ? retry : null,
    reset: state.client || state.inner ? reset : null,
    // What keeps this device's data key ('keychain' | 'password' | 'plain'), and whether it waits for the password
    localMode: state.localMode,
    localLocked: state.localLocked,
    needsPasswordSetup: !!state.needsPasswordSetup,
    // While the server has Shield locked: this device unlocks with the password (one entry opens both)
    unlockLocal,
    setUnlockMethod,
    forget,
    // Answered from local keys, never from the server, and available even if setup failed: a chat this browser
    // holds keys for is end-to-end encrypted whatever the server claims (no silent downgrade to plaintext)
    // (the store underneath answers this without opening anything, so it works while Shield is locked here too)
    isKnownE2EE: state.inner || state.store ? (chatId) => (state.inner ?? state.store).getGroup(chatId).then(Boolean) : null,
    // Why this device stopped following a chat (the error it hit), for the broken-chat screen
    brokenReason: state.store ? (chatId) => state.store.getGroup(chatId).then((group) => group?.broken ?? null) : null,
    // Pattern pins, trust on first use per person on this device: the server reports each member's current
    // pattern_variant; this device remembers the last one it saw and returns the people whose pattern changed.
    // Recognition only. It never touches safety-number pins or their "changed" alert.
    seenPatterns: state.store ? async (members) => {
      const changed = [];
      for (const member of members) {
        if (!Number.isInteger(member.pattern_variant)) continue;
        const key = `pattern:${member.id}`;
        const previous = await state.store.get(key);
        if (previous !== undefined && previous !== member.pattern_variant) changed.push(member);
        if (previous !== member.pattern_variant) await state.store.put(key, member.pattern_variant);
      }
      return changed;
    } : null,
  }), [state, retry, reset, forget, unlockWithPassword, unlockLocal, setUnlockMethod]);

  return <E2EEContext.Provider value={value}>{children}</E2EEContext.Provider>;
}
