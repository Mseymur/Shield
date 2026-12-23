import React, { useState, useEffect, useRef } from 'react';
import { Link, useNavigate, useLocation } from 'react-router-dom';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import { useAuth } from '../contexts/AuthContext';
import { useNotification } from '../contexts/NotificationContext';
import Logo from '../components/Logo';
import BrowserStep from '../components/BrowserStep';
import CodeField, { CODE_LENGTH } from '../components/CodeField';
import { apiFetch, NETWORK_ERROR } from '../api';
import { passkeysAvailable, signInWithPasskey } from '../passkeys';
import './Auth.css';

const SAFE_RETURN_PATH = /^\/(chat(\/\d+)?|profile)$/;

// Two steps on screen, one request to the server: credentials, then the authenticator code.
const Login = () => {
  const [step, setStep] = useState('credentials');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [totpCode, setTotpCode] = useState('');
  const [fieldErrors, setFieldErrors] = useState({});
  const [formError, setFormError] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [isAskingKey, setIsAskingKey] = useState(false);
  const { login, isAuthenticated, signedOutReason } = useAuth();
  const { showSuccess } = useNotification();
  const navigate = useNavigate();
  const location = useLocation();
  const codeRef = useRef(null);
  const usernameRef = useRef(null);

  // Only ever return to one of our own protected pages: never let a crafted path (e.g. "/\evil.example")
  // turn sign-in into an open redirect
  const requested = location.state?.from?.pathname;
  const from = SAFE_RETURN_PATH.test(requested || '') ? requested : '/chat';

  useEffect(() => {
    if (isAuthenticated) {
      navigate(from, { replace: true });
    }
  }, [isAuthenticated, navigate, from]);

  useEffect(() => {
    if (step === 'code') codeRef.current?.focus();
  }, [step]);

  const handleContinue = (e) => {
    e.preventDefault();
    const errors = {};
    if (!username.trim()) errors.username = 'Enter your username.';
    if (!password) errors.password = 'Enter your password.';
    setFieldErrors(errors);
    if (Object.keys(errors).length > 0) {
      (errors.username ? usernameRef.current : document.getElementById('password'))?.focus();
      return;
    }
    setFormError('');
    setStep('code');
  };

  const submit = async (code) => {
    if (isLoading) return;
    if (!new RegExp(`^\\d{${CODE_LENGTH}}$`).test(code)) {
      setFieldErrors({ code: `Enter all ${CODE_LENGTH} digits from your authenticator app.` });
      codeRef.current?.focus();
      return;
    }

    setFieldErrors({});
    setFormError('');
    setIsLoading(true);

    // The password stays here: the server gets a key derived from it (accountSignIn.js, about a second of work)
    let fields;
    try {
      const { signInFields } = await import('../accountSignIn');
      fields = await signInFields(username, password);
    } catch (error) {
      setIsLoading(false);
      setFormError(error.message || NETWORK_ERROR);
      return;
    }
    const { ok, status, data } = await apiFetch('/login', {
      method: 'POST',
      form: { username, totp_code: code, ...fields }
    });

    if (ok) {
      const { finishSignIn } = await import('../accountSignIn');
      await finishSignIn(username, data?.user_id).catch((error) => console.error('Account key:', error));
      setIsLoading(false);
      showSuccess('Signed in');
      login({ username: data?.username || username, user_id: data?.user_id ?? null });
      navigate(from, { replace: true });
      return;
    }

    setIsLoading(false);
    if (status === 0) {
      setFormError(NETWORK_ERROR);
      return;
    }
    // 401 is a wrong password or code; other statuses (e.g. too many attempts) explain themselves.
    setFormError(status === 401 || !data?.error
      ? 'That didn’t work. Check your username, password and code, then try again.'
      : data.error);
    setTotpCode('');
    codeRef.current?.focus();
  };

  const handlePasskey = async () => {
    if (isLoading) return;
    setFormError('');
    setIsLoading(true);
    setIsAskingKey(true);
    const result = await signInWithPasskey();
    setIsLoading(false);
    setIsAskingKey(false);
    if (result.ok) {
      showSuccess('Signed in');
      login({ username: result.data.username, user_id: result.data.user_id });
      navigate(from, { replace: true });
    } else if (!result.cancelled) {
      setFormError(result.error || 'Passkey sign-in didn’t work. Try again or use your password.');
    }
  };

  const handleSubmitCode = (e) => {
    e.preventDefault();
    submit(totpCode);
  };

  const backToCredentials = () => {
    setStep('credentials');
    setTotpCode('');
    setFormError('');
    setFieldErrors({});
  };

  return (
    <div className="page-narrow auth">
      <div className="auth-intro">
        <Logo size={40} />
        {step === 'credentials' ? (
          <>
            <h1>Sign in</h1>
            <p>Enter your username and password. We’ll ask for your authenticator code next.</p>
          </>
        ) : (
          <>
            <h1>Enter your code</h1>
            <p>Open your authenticator app and enter the 6-digit code for Shield.</p>
          </>
        )}
      </div>

      {(formError || signedOutReason) && (
        // Still role="alert": being signed out elsewhere can mean someone else signed in
        <div className={`auth-alert${formError ? '' : ' auth-alert-info'}`} role="alert">
          <FontAwesomeIcon icon={formError ? 'exclamation-triangle' : 'info-circle'} aria-hidden="true" />
          <span>
            {formError || signedOutReason}
            {!formError && (
              <span className="auth-alert-hint">If this wasn’t you, change your password and check your sign-in history in Account.</span>
            )}
          </span>
        </div>
      )}

      {step === 'credentials' ? (
        // Keyed: without it React reuses the code step's "Use a different…" button as this step's submit button
        // in the middle of its click, and the browser then submits, which jumps straight back to the code
        <form key="credentials" className="form" onSubmit={handleContinue} noValidate>
          <div className="form-group">
            <label htmlFor="username">Username</label>
            <input
              ref={usernameRef}
              type="text"
              id="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="username"
              autoCapitalize="none"
              spellCheck="false"
              aria-invalid={!!fieldErrors.username || undefined}
              aria-describedby={fieldErrors.username ? 'username-error' : undefined}
              autoFocus
            />
            {fieldErrors.username && <p id="username-error" className="form-error">{fieldErrors.username}</p>}
          </div>

          <div className="form-group">
            <label htmlFor="password">Password</label>
            <div className="input-row">
              <input
                type={showPassword ? 'text' : 'password'}
                id="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password"
                aria-invalid={!!fieldErrors.password || undefined}
                aria-describedby={fieldErrors.password ? 'password-error' : undefined}
              />
              <button
                type="button"
                className="input-action"
                onClick={() => setShowPassword(v => !v)}
                aria-pressed={showPassword}
              >
                {showPassword ? 'Hide' : 'Show'}
              </button>
            </div>
            {fieldErrors.password && <p id="password-error" className="form-error">{fieldErrors.password}</p>}
          </div>

          <button type="submit" className="btn btn-primary btn-block btn-lg" disabled={isLoading}>Continue</button>
          {passkeysAvailable() && (
            <button type="button" className="btn btn-secondary btn-block btn-lg" onClick={handlePasskey} disabled={isLoading}>
              <FontAwesomeIcon icon="key" aria-hidden="true" /> Sign in with a passkey or security key
            </button>
          )}
          {isAskingKey && <BrowserStep />}
        </form>
      ) : (
        <form key="code" className="form" onSubmit={handleSubmitCode} noValidate>
          <div className="form-group">
            <label htmlFor="totp" className="visually-hidden">Authenticator code</label>
            <CodeField
              id="totp"
              ref={codeRef}
              value={totpCode}
              onChange={setTotpCode}
              onComplete={submit}
              invalid={!!fieldErrors.code || !!formError}
              disabled={isLoading}
              describedBy={fieldErrors.code ? 'code-error' : 'code-help'}
            />
            {fieldErrors.code
              ? <p id="code-error" className="form-error">{fieldErrors.code}</p>
              : <p id="code-help" className="form-text">Signing in as <strong>{username}</strong>. The code changes every 30 seconds.</p>}
          </div>

          <button type="submit" className="btn btn-primary btn-block btn-lg" disabled={isLoading}>
            {isLoading ? (
              <><FontAwesomeIcon icon="sync" className="btn-spinner" aria-hidden="true" /> Signing in…</>
            ) : 'Sign in'}
          </button>
          <button type="button" className="btn btn-quiet btn-block" onClick={backToCredentials} disabled={isLoading}>
            Use a different username or password
          </button>
        </form>
      )}

      <p className="auth-switch">
        New to Shield? <Link to="/signup">Create an account</Link>
      </p>
    </div>
  );
};

export default Login;
