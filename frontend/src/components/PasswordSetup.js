import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../contexts/AuthContext';
import { useE2EE } from '../contexts/E2EEContext';
import { LOCAL_KEY_WRONG } from '../e2ee/codes';
import Logo from './Logo';
import '../pages/Auth.css';

/**
 * Once, on a device set up before everything was kept under the password (needsPasswordSetup): the password re-encrypts
 * what Shield keeps here, and from then on it opens only with it. Shown instead of the app (App.js LockGate), after
 * the session and local locks.
 */
const PasswordSetup = () => {
  const { logout } = useAuth();
  const navigate = useNavigate();
  const { setUnlockMethod } = useE2EE();
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [isBusy, setIsBusy] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    if (!password) return;
    setIsBusy(true);
    setError('');
    try {
      await setUnlockMethod('password', password); // needsPasswordSetup turns false, and the gate lets the app through
    } catch (setupError) {
      setPassword('');
      setIsBusy(false);
      if (setupError?.code !== LOCAL_KEY_WRONG) console.error('Couldn’t lock Shield with the password:', setupError);
      setError(setupError?.code === LOCAL_KEY_WRONG ? 'That password didn’t work.' : (setupError?.message || 'That didn’t work. Try again.'));
    }
  };

  // The way out for someone who can't enter the password now
  const handleSignOut = async () => {
    await logout();
    navigate('/login');
  };

  return (
    <div className="page-narrow auth">
      <div className="auth-intro">
        <Logo size={40} />
        <h1>Lock Shield with your password</h1>
        <p>From now on, what Shield keeps on this device opens only with your password. Enter it once to set this up.</p>
      </div>
      <form className="form" onSubmit={submit} noValidate>
        <div className="form-group">
          <label htmlFor="setup-password">Password</label>
          <input id="setup-password" type="password" className="form-control" autoComplete="current-password" autoFocus
            value={password} onChange={(e) => setPassword(e.target.value)} disabled={isBusy}
            aria-invalid={!!error || undefined} aria-describedby={error ? 'setup-error' : undefined} />
          {error && <p id="setup-error" className="form-error" role="alert">{error}</p>}
        </div>
        <button type="submit" className="btn btn-primary btn-block btn-lg" disabled={isBusy || !password}>
          {isBusy ? 'Locking…' : 'Lock with password'}
        </button>
        <button type="button" className="btn btn-quiet btn-block" onClick={handleSignOut} disabled={isBusy}>
          Sign out
        </button>
      </form>
    </div>
  );
};

export default PasswordSetup;
