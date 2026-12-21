import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../contexts/AuthContext';
import { useNotification } from '../contexts/NotificationContext';
import { useE2EE } from '../contexts/E2EEContext';
import { LOCAL_KEY_WRONG } from '../e2ee/codes';
import Logo from './Logo';
import '../pages/Auth.css';

const SIGNED_OUT = 401; // the server ends the session after too many failed attempts, or a sign-in elsewhere

/**
 * Shown instead of the whole app while the session is locked (App.js), so no chat stays rendered behind it. Only the
 * password: it opens the session and what Shield keeps on this device together (a passkey or code can't open the
 * latter, so they'd only lead to a second prompt).
 */
const LockScreen = () => {
  const { logout } = useAuth();
  const { showError } = useNotification();
  const navigate = useNavigate();
  const { unlockLocal } = useE2EE();
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [isBusy, setIsBusy] = useState(false);

  const unlock = async (e) => {
    e.preventDefault();
    if (!password) return;
    setIsBusy(true);
    setError('');
    try {
      await unlockLocal(password); // also unlocks the session and calls unlocked() itself
    } catch (unlockError) {
      setPassword('');
      setIsBusy(false);
      if (unlockError?.status === SIGNED_OUT) {
        showError(unlockError.message || 'Too many attempts. Shield signed you out on this device.');
        navigate('/login');
        return;
      }
      if (unlockError?.code !== LOCAL_KEY_WRONG) console.error('Couldn’t unlock with the password:', unlockError);
      setError(unlockError?.code === LOCAL_KEY_WRONG ? 'That password didn’t work.' : (unlockError?.message || 'That didn’t unlock Shield. Try again.'));
    }
  };

  const handleSignOut = async () => {
    await logout();
    navigate('/login');
  };

  return (
    <div className="page-narrow auth">
      <div className="auth-intro">
        <Logo size={40} />
        <h1>Shield is locked</h1>
        <p>Enter your password to continue.</p>
      </div>
      <form className="form" onSubmit={unlock} noValidate>
        <div className="form-group">
          <label htmlFor="unlock-password">Password</label>
          <input id="unlock-password" type="password" className="form-control" autoComplete="current-password" autoFocus
            value={password} onChange={(e) => setPassword(e.target.value)} disabled={isBusy}
            aria-invalid={!!error || undefined} aria-describedby={error ? 'unlock-error' : undefined} />
          {error && <p id="unlock-error" className="form-error" role="alert">{error}</p>}
        </div>
        <button type="submit" className="btn btn-primary btn-block btn-lg" disabled={isBusy || !password}>
          {isBusy ? 'Unlocking…' : 'Unlock'}
        </button>
        <button type="button" className="btn btn-quiet btn-block" onClick={handleSignOut} disabled={isBusy}>
          Sign out
        </button>
      </form>
    </div>
  );
};

export default LockScreen;
