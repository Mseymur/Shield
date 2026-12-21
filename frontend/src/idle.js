// Auto-lock: lock Shield after a set time with no pointer, key or touch input in any of its tabs in this browser.
// The time of the last input is shared through localStorage, so an idle background tab never locks someone who is
// using another one, and time spent hidden, asleep or with Shield closed still counts.
import { useEffect, useRef } from 'react';

const STORAGE_KEY = 'shield:last-active';
const ACTIVITY_EVENTS = ['pointerdown', 'pointermove', 'keydown', 'touchstart'];
const CHECK_EVERY_MS = 10 * 1000;
const WRITE_EVERY_MS = 5 * 1000; // pointermove fires constantly; the lock only needs this precision
const MINUTE_MS = 60 * 1000;

const readLastActive = () => {
  try {
    return Number(localStorage.getItem(STORAGE_KEY)) || 0;
  } catch (error) {
    return 0; // storage blocked: each tab then counts from its own last input
  }
};

/** Call before unlocking or signing in, so time spent locked or signed out doesn't count as idle. */
export function markActive(at = Date.now()) {
  try {
    localStorage.setItem(STORAGE_KEY, String(at));
  } catch (error) {
    // storage blocked: see readLastActive
  }
}

/**
 * While enabled, records input and calls onIdle once `minutes` pass without any (never when minutes is null).
 * Input is recorded even with auto-lock off, so turning it on later doesn't lock at once.
 */
export function useIdleLock(enabled, minutes, onIdle) {
  const onIdleRef = useRef(onIdle);
  onIdleRef.current = onIdle;

  useEffect(() => {
    if (!enabled) return undefined;
    const limitMs = minutes ? minutes * MINUTE_MS : Infinity;
    let last = readLastActive() || Date.now();

    const onActivity = () => {
      const now = Date.now();
      if (now - last < WRITE_EVERY_MS) return;
      last = now;
      markActive(now);
    };
    const check = () => {
      last = Math.max(last, readLastActive()); // input in another tab counts
      if (Date.now() - last >= limitMs) onIdleRef.current();
    };
    const onVisibility = () => {
      if (document.visibilityState === 'visible') check(); // timers are throttled while hidden
    };

    check(); // e.g. the browser was closed for longer than the limit
    const timer = setInterval(check, CHECK_EVERY_MS);
    ACTIVITY_EVENTS.forEach((type) => window.addEventListener(type, onActivity, { passive: true }));
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      clearInterval(timer);
      ACTIVITY_EVENTS.forEach((type) => window.removeEventListener(type, onActivity));
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [enabled, minutes]);
}
