import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import Logo from '../components/Logo';
import Sheet from '../components/Sheet';
import Legal from './legal/Legal';
import { TERMS_VERSION } from './legal/version';
import { apiFetch, NETWORK_ERROR } from '../api';
import './Auth.css';

const MIN_USERNAME = 3;
const MIN_PASSWORD = 8;
const FIELD_ORDER = ['username', 'password', 'confirm-password', 'accept-terms'];

const STRENGTH_TEXT = {
  weak: 'Weak. Use a longer password with numbers and symbols.',
  fair: 'Fair. Add a wider mix of characters.',
  good: 'Good. This meets the recommended strength.',
  strong: 'Strong.'
};

const getPasswordStrength = (value) => {
  if (!value) return '';
  const score = [
    value.length >= 8,
    value.length >= 12,
    /[A-Z]/.test(value),
    /[a-z]/.test(value),
    /[0-9]/.test(value),
    /[^A-Za-z0-9]/.test(value)
  ].filter(Boolean).length;
  if (score < 3) return 'weak';
  if (score < 5) return 'fair';
  if (score < 7) return 'good';
  return 'strong';
};

const validate = ({ username, password, confirmPassword, strength, agreed }) => {
  const errors = {};
  if (username.trim().length < MIN_USERNAME) errors.username = `Use at least ${MIN_USERNAME} characters.`;
  if (password.trim().length < MIN_PASSWORD) errors.password = `Use at least ${MIN_PASSWORD} characters.`;
  else if (strength === 'weak') errors.password = 'Choose a stronger password. Add numbers, symbols or more length.';
  if (!confirmPassword) errors['confirm-password'] = 'Enter your password again.';
  else if (password !== confirmPassword) errors['confirm-password'] = 'The passwords don’t match.';
  if (!agreed) errors['accept-terms'] = 'Tick the box to confirm you’re 18 or older and agree to the Terms and Privacy Policy.';
  return errors;
};

const Signup = () => {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [fieldErrors, setFieldErrors] = useState({});
  const [formError, setFormError] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [agreed, setAgreed] = useState(false);
  const [legalPage, setLegalPage] = useState(null); // 'terms' | 'privacy', read in a sheet so the form isn't lost
  const navigate = useNavigate();

  const passwordStrength = getPasswordStrength(password);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (isLoading) return;

    const errors = validate({ username, password, confirmPassword, strength: passwordStrength, agreed });
    setFieldErrors(errors);
    const firstInvalid = FIELD_ORDER.find(field => errors[field]);
    if (firstInvalid) {
      document.getElementById(firstInvalid)?.focus();
      return;
    }

    setFormError('');
    setIsLoading(true);

    // The password stays here: the server gets a key derived from it (accountSignIn.js, about a second of work)
    let fields;
    try {
      const { signUpFields } = await import('../accountSignIn');
      fields = await signUpFields(username, password);
    } catch (error) {
      setIsLoading(false);
      setFormError(error.message || NETWORK_ERROR);
      return;
    }
    const { ok, status, data } = await apiFetch('/signup', {
      method: 'POST',
      form: { username, ...fields, accept_terms: '1', terms_version: TERMS_VERSION }
    });
    setIsLoading(false);

    if (ok && data?.success) {
      // Setup2FA reads the secret and QR code from here. The account (and session) only exist after
      // the code is verified, so Setup2FA signs the user in, not this page.
      sessionStorage.setItem('signupData', JSON.stringify({
        totp_secret: data.totp_secret,
        qr_code: data.qr_code
      }));
      navigate('/setup-2fa');
      return;
    }
    if (status === 0) {
      setFormError(NETWORK_ERROR);
      return;
    }
    setFormError(data?.error || 'Couldn’t create your account. That username may already be taken.');
  };

  const fieldProps = (id) => ({
    id,
    'aria-invalid': !!fieldErrors[id] || undefined,
    'aria-describedby': fieldErrors[id] ? `${id}-error` : undefined
  });

  const fieldError = (id) =>
    fieldErrors[id] && <p id={`${id}-error`} className="form-error">{fieldErrors[id]}</p>;

  return (
    <div className="page-narrow auth">
      <div className="auth-intro">
        <Logo size={40} />
        <h1>Create your account</h1>
        <p>Two-factor sign-in is required. You’ll set it up next with an authenticator app.</p>
      </div>

      {formError && (
        <div className="auth-alert" role="alert">
          <FontAwesomeIcon icon="exclamation-triangle" aria-hidden="true" />
          <span>{formError}</span>
        </div>
      )}

      <form className="form" onSubmit={handleSubmit} noValidate>
        <div className="form-group">
          <label htmlFor="username">Username</label>
          <input
            {...fieldProps('username')}
            type="text"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username"
            autoCapitalize="none"
            spellCheck="false"
            disabled={isLoading}
            autoFocus
          />
          {fieldError('username')}
        </div>

        <div className="form-group">
          <label htmlFor="password">Password</label>
          <div className="input-row">
            <input
              {...fieldProps('password')}
              type={showPassword ? 'text' : 'password'}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="new-password"
              disabled={isLoading}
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
          {fieldError('password')}
          {password && (
            <div className={`password-strength strength-${passwordStrength}`}>
              <div className="password-strength-meter" aria-hidden="true">
                <div className="password-strength-meter-fill"></div>
              </div>
              <p className="password-strength-text" aria-live="polite">{STRENGTH_TEXT[passwordStrength]}</p>
            </div>
          )}
        </div>

        <div className="form-group">
          <label htmlFor="confirm-password">Confirm password</label>
          <input
            {...fieldProps('confirm-password')}
            type={showPassword ? 'text' : 'password'}
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
            autoComplete="new-password"
            disabled={isLoading}
          />
          {fieldError('confirm-password')}
        </div>

        <div className="form-group">
          <label className="check-row" htmlFor="accept-terms">
            <input {...fieldProps('accept-terms')} type="checkbox" checked={agreed} onChange={(e) => setAgreed(e.target.checked)}
              disabled={isLoading} />
            <span>
              I’m 18 or older and I agree to the{' '}
              <button type="button" className="btn-link" onClick={() => setLegalPage('terms')}>Terms</button> and the{' '}
              <button type="button" className="btn-link" onClick={() => setLegalPage('privacy')}>Privacy Policy</button>
            </span>
          </label>
          {fieldError('accept-terms')}
        </div>

        <button type="submit" className="btn btn-primary btn-block btn-lg" disabled={isLoading}>
          {isLoading ? (
            <><FontAwesomeIcon icon="sync" className="btn-spinner" aria-hidden="true" /> Creating account…</>
          ) : 'Create account'}
        </button>
      </form>

      {legalPage && (
        <Sheet title={legalPage === 'terms' ? 'Terms' : 'Privacy Policy'} onClose={() => setLegalPage(null)}>
          <Legal page={legalPage} />
        </Sheet>
      )}

      <p className="auth-switch">
        Already have an account? <Link to="/login">Sign in</Link>
      </p>
    </div>
  );
};

export default Signup;
