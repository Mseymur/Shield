import React, { useState, useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import { useNotification } from '../contexts/NotificationContext';
import { useAuth } from '../contexts/AuthContext';
import { apiFetch, NETWORK_ERROR } from '../api';
import CodeField, { CODE_LENGTH } from '../components/CodeField';
import './Auth.css';
import './Setup2FA.css';

const COPIED_RESET_MS = 3000;

// Group the secret in chunks of 4 so it is easier to type into an app.
const formatSecret = (secret) => secret.match(/.{1,4}/g)?.join(' ') || secret;

const Setup2FA = () => {
  const [totpSecret, setTotpSecret] = useState('');
  const [qrCodeUrl, setQrCodeUrl] = useState('');
  const [isLoading, setIsLoading] = useState(true);
  const [isCopied, setIsCopied] = useState(false);
  const [verificationCode, setVerificationCode] = useState('');
  const [codeError, setCodeError] = useState('');
  const [isVerifying, setIsVerifying] = useState(false);
  const { showError, showSuccess } = useNotification();
  const { login } = useAuth();
  const navigate = useNavigate();
  const codeRef = useRef(null);

  // The secret and QR code come from the signup response, stored by Signup.
  useEffect(() => {
    const signupData = sessionStorage.getItem('signupData');
    if (signupData) {
      try {
        const parsed = JSON.parse(signupData);
        if (parsed.totp_secret && parsed.qr_code) {
          setTotpSecret(parsed.totp_secret);
          setQrCodeUrl(parsed.qr_code);
          setIsLoading(false);
          return;
        }
      } catch (e) {
        console.error('Error parsing signup data:', e);
      }
    }
    showError('Your sign-up session has ended. Create your account again.');
    navigate('/signup');
  }, [showError, navigate]);

  const handleCopySecret = () => {
    navigator.clipboard.writeText(totpSecret)
      .then(() => {
        setIsCopied(true);
        setTimeout(() => setIsCopied(false), COPIED_RESET_MS);
        showSuccess('Key copied');
      })
      .catch(err => {
        console.error('Failed to copy:', err);
        showError('Couldn’t copy the key. Select it and copy it instead.');
      });
  };

  const failVerification = (message) => {
    setCodeError(message);
    setVerificationCode('');
    codeRef.current?.focus();
  };

  const verify = async (code) => {
    if (isVerifying) return;
    if (!new RegExp(`^\\d{${CODE_LENGTH}}$`).test(code)) {
      failVerification(`Enter all ${CODE_LENGTH} digits from your authenticator app.`);
      return;
    }

    setCodeError('');
    setIsVerifying(true);

    const { ok, status, data } = await apiFetch('/api/verify-2fa', { method: 'POST', form: { totp_code: code } });
    setIsVerifying(false);

    if (status === 0) {
      failVerification(NETWORK_ERROR);
      return;
    }
    if (!ok || !data?.success) {
      failVerification(data?.error || 'That code didn’t match. Enter the current code from your app.');
      return;
    }

    // The account and its session exist from here on: make its account key, sealed with the password's key
    const { finishSignIn } = await import('../accountSignIn');
    await finishSignIn(data.username, data.user_id).catch((error) => console.error('Account key:', error));
    login({ username: data.username, user_id: data.user_id });
    showSuccess('Two-factor sign-in is on');
    sessionStorage.removeItem('signupData');
    navigate('/welcome');
  };

  const handleSubmit = (e) => {
    e.preventDefault();
    verify(verificationCode);
  };

  if (isLoading) {
    return (
      <div className="loading-screen" role="status">
        <div className="spinner" aria-hidden="true" />
        <span className="visually-hidden">Loading</span>
      </div>
    );
  }

  return (
    <div className="page-narrow auth">
      <div className="auth-intro">
        <h1>Set up two-factor sign-in</h1>
        <p>You’ll need this code every time you sign in.</p>
      </div>

      <ol className="setup-steps">
        <li className="setup-step">
          <span className="setup-step-number" aria-hidden="true">1</span>
          <div className="setup-step-body">
            <h2>Get an authenticator app</h2>
            <p>Google Authenticator, Microsoft Authenticator and Authy all work.</p>
          </div>
        </li>

        <li className="setup-step">
          <span className="setup-step-number" aria-hidden="true">2</span>
          <div className="setup-step-body">
            <h2>Scan this QR code</h2>
            <p>In the app, add an account and point your camera at the code.</p>
            {qrCodeUrl ? (
              <div className="setup-qr">
                <img src={qrCodeUrl} alt="QR code to add Shield to your authenticator app" />
              </div>
            ) : (
              <p className="form-error">
                <FontAwesomeIcon icon="exclamation-triangle" aria-hidden="true" />
                <span>The QR code didn’t load. Enter the key instead.</span>
              </p>
            )}
            <details className="setup-manual" open={!qrCodeUrl}>
              <summary>Can’t scan? Enter the key instead</summary>
              <div className="code-display">
                <span>{formatSecret(totpSecret)}</span>
                <button type="button" className="btn-icon" onClick={handleCopySecret} aria-label="Copy key">
                  <FontAwesomeIcon icon={isCopied ? 'check' : 'copy'} aria-hidden="true" />
                </button>
              </div>
            </details>
          </div>
        </li>

        <li className="setup-step">
          <span className="setup-step-number" aria-hidden="true">3</span>
          <div className="setup-step-body">
            <h2>Enter the 6-digit code</h2>
            <form className="form" onSubmit={handleSubmit} noValidate>
              <div className="form-group">
                <label htmlFor="totp" className="visually-hidden">Authenticator code</label>
                <CodeField
                  id="totp"
                  ref={codeRef}
                  value={verificationCode}
                  onChange={setVerificationCode}
                  onComplete={verify}
                  invalid={!!codeError}
                  disabled={isVerifying}
                  describedBy={codeError ? 'code-error' : 'code-help'}
                />
                {codeError
                  ? <p id="code-error" className="form-error">{codeError}</p>
                  : <p id="code-help" className="form-text">The code in your app changes every 30 seconds.</p>}
              </div>
              <button type="submit" className="btn btn-primary btn-block btn-lg" disabled={isVerifying}>
                {isVerifying ? (
                  <><FontAwesomeIcon icon="sync" className="btn-spinner" aria-hidden="true" /> Turning on…</>
                ) : 'Turn on two-factor sign-in'}
              </button>
            </form>
          </div>
        </li>
      </ol>

      <p className="setup-note">
        <FontAwesomeIcon icon="info-circle" aria-hidden="true" />
        <span>
          Keep the key somewhere safe. You’ll need it if you lose access to your authenticator app.
          Your account is created once two-factor sign-in is on.
        </span>
      </p>
    </div>
  );
};

export default Setup2FA;
