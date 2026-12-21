import React, { useEffect, useState } from 'react';
import { webUpdate } from '../updateCheck';

// Set at build time on Vercel (vercel-build). Empty in local runs and in the desktop app's bundled client, whose
// update checks live in its main process.
const BUILD_ID = import.meta.env.VITE_BUILD_ID || '';
const POLL_MS = 5 * 60 * 1000;

// No cookies: the policy is public, and a locked or ended session must not change what it says
const fetchPolicy = () => fetch('/api/client-policy', { credentials: 'omit' })
  .then((response) => (response.ok ? response.json() : null))
  .catch(() => null);

/** "Shield was updated": offered after a deploy, required (no dismissing) when the deploy is a security fix. */
const UpdateNotice = () => {
  const [state, setState] = useState(null); // 'available' | 'required' | null
  const [isDismissed, setIsDismissed] = useState(false);

  useEffect(() => {
    if (!BUILD_ID) return undefined;
    let ignore = false;
    const check = async () => {
      const next = webUpdate(BUILD_ID, await fetchPolicy());
      if (!ignore && next) setState((prev) => (prev === 'required' ? prev : next));
    };
    check();
    const timer = setInterval(check, POLL_MS);
    window.addEventListener('focus', check);
    return () => {
      ignore = true;
      clearInterval(timer);
      window.removeEventListener('focus', check);
    };
  }, []);

  if (!state || (state === 'available' && isDismissed)) return null;
  const isRequired = state === 'required';
  return (
    <div className={`update-notice${isRequired ? ' is-required' : ''}`} role={isRequired ? 'alert' : 'status'}>
      <p>{isRequired ? 'Shield was updated with a security fix. Reload to keep using it.' : 'Shield was updated.'}</p>
      <button type="button" className="btn btn-primary btn-sm" onClick={() => window.location.reload()}>Reload</button>
      {!isRequired && (
        <button type="button" className="btn btn-quiet btn-sm" onClick={() => setIsDismissed(true)}>Not now</button>
      )}
    </div>
  );
};

export default UpdateNotice;
