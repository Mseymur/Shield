import React, { useEffect, useRef, useState } from 'react';
import Logo from '../components/Logo';
import { askThisBrowser, describe, passkeysAvailable, readAppRequest } from '../passkeys';
import './Auth.css';

const words = ({ kind, options }) => {
  if (kind === 'get') {
    return { title: 'Sign in to the Shield app', button: 'Use a passkey or security key', done: 'Signed.' };
  }
  const what = [].concat(options.hints).includes('security-key') ? 'a security key' : 'a passkey';
  return { title: `Add ${what} to ${options.user.name}`, button: `Add ${what}`, done: 'Made.' };
};

/**
 * The desktop app's passkey step (desktop/handover.js opens this page). WebAuthn only runs on the website's origin,
 * so the key signs here and the answer is posted to the app on this computer. This page reads no session, asks the
 * server nothing and signs nobody in: only the app that asked can use the answer.
 */
const AppLink = () => {
  const [request] = useState(() => readAppRequest(window.location.hash));
  const [status, setStatus] = useState('idle'); // idle | busy | sent
  const [error, setError] = useState('');
  const formRef = useRef(null);
  const answerRef = useRef(null);

  // Out of the address bar, so it isn't bookmarked or copied (the browser's history has recorded it by now)
  useEffect(() => { window.history.replaceState(null, '', window.location.pathname); }, []);

  if (!request || !passkeysAvailable()) {
    return (
      <main className="content-container"><div className="page-narrow auth">
        <div className="auth-intro">
          <Logo size={40} />
          <h1>{request ? 'This browser can’t use passkeys' : 'Nothing to do here'}</h1>
          <p>{request ? 'Make another browser your default one, then try again in the Shield app.'
            : 'This page finishes a step for the Shield app on your computer. Start again in the app.'}</p>
        </div>
      </div></main>
    );
  }
  const { title, button, done } = words(request);

  const run = async () => {
    setError('');
    setStatus('busy');
    try {
      const credential = await askThisBrowser(request.kind, request.options);
      answerRef.current.value = JSON.stringify(credential);
      setStatus('sent');
      formRef.current.submit();
    } catch (e) {
      setStatus('idle');
      setError(describe(e) || 'That was cancelled. You can try again.');
    }
  };

  return (
    <main className="content-container"><div className="page-narrow auth">
      <div className="auth-intro">
        <Logo size={40} />
        <h1>{title}</h1>
        <p>The Shield app on this computer asked for this. If you didn’t just start it there, close this page.</p>
      </div>
      {error && <p className="form-error" role="alert">{error}</p>}
      {status === 'sent' ? <p role="status">{done} Go back to the Shield app. If nothing happened there, start again in the app.</p> : (
        <button type="button" className="btn btn-primary btn-block btn-lg" onClick={run} disabled={status === 'busy'}>
          {status === 'busy' ? 'Waiting for your device…' : button}
        </button>
      )}
      <form ref={formRef} method="post" action={`http://127.0.0.1:${request.port}/${request.state}`} hidden>
        <input ref={answerRef} type="hidden" name="credential" />
      </form>
    </div></main>
  );
};

export default AppLink;
