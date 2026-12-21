import { useEffect, useRef } from 'react';

/** Calls refresh every `ms` while the page is visible (skipped while hidden), and again on focus or coming back. */
export default function useWhileVisible(refresh, ms, enabled = true) {
  const latest = useRef(refresh);
  latest.current = refresh;
  useEffect(() => {
    if (!enabled) return undefined;
    const tick = () => { if (!document.hidden) latest.current(); };
    const timer = setInterval(tick, ms);
    window.addEventListener('focus', tick);
    document.addEventListener('visibilitychange', tick);
    return () => {
      clearInterval(timer);
      window.removeEventListener('focus', tick);
      document.removeEventListener('visibilitychange', tick);
    };
  }, [ms, enabled]);
}
