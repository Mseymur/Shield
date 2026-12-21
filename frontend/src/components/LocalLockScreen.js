import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../contexts/AuthContext';
import { useE2EE } from '../contexts/E2EEContext';
import Logo from './Logo';
import ConfirmDialog from './ConfirmDialog';
import { LOCAL_KEY_UNAVAILABLE, LOCAL_KEY_WRONG } from '../e2ee/codes';
import '../pages/Auth.css';


// Shown instead of the app (App.js) when this device keeps its messages under the password and Shield has just
// opened: nothing on the device can be read until the password unlocks it. Same look as LockScreen.
const LocalLockScreen = () => {
  const { unlockLocal, reset } = useE2EE();
  const { logout } = useAuth();
  const navigate = useNavigate();
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [canReset, setCanReset] = useState(false);
  const [isConfirmingReset, setIsConfirmingReset] = useState(false);
  const [isBusy, setIsBusy] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    if (!password) return;
    setIsBusy(true);
    setError('');
    try {
      await unlockLocal(password); // the context re-renders without localLocked and the app appears
    } catch (unlockError) {
      if (unlockError?.code !== LOCAL_KEY_WRONG) console.error('Couldn’t unlock this device:', unlockError);
      setError(unlockError?.code === LOCAL_KEY_WRONG ? 'That password didn’t work.' : (unlockError?.message || 'Couldn’t unlock. Try again.'));
      setCanReset(unlockError?.code === LOCAL_KEY_UNAVAILABLE && !!reset);
      setPassword('');
      setIsBusy(false);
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
        <p>Enter your password to open your messages on this device.</p>
      </div>
      <form className="form" onSubmit={submit} noValidate>
        <div className="form-group">
          <label htmlFor="local-unlock-password">Password</label>
          <input id="local-unlock-password" type="password" className="form-control" autoComplete="current-password" autoFocus
            value={password} onChange={(e) => setPassword(e.target.value)} disabled={isBusy}
            aria-invalid={!!error || undefined} aria-describedby={error ? 'local-unlock-error' : undefined} />
          {error && <p id="local-unlock-error" className="form-error" role="alert">{error}</p>}
        </div>
        <button type="submit" className="btn btn-primary btn-block btn-lg" disabled={isBusy || !password}>
          {isBusy ? 'Unlocking…' : 'Unlock'}
        </button>
        {canReset && (
          <button type="button" className="btn btn-danger-quiet btn-block" onClick={() => setIsConfirmingReset(true)}>
            Reset encryption on this browser
          </button>
        )}
        <button type="button" className="btn btn-quiet btn-block" onClick={handleSignOut} disabled={isBusy}>Sign out</button>
      </form>
      {isConfirmingReset && (
        <ConfirmDialog
          danger
          busy={isBusy}
          title="Reset encryption on this browser?"
          body="This browser’s keys and its message history are erased, and you’re signed out everywhere else. Members must approve this browser again in each encrypted chat."
          confirmLabel="Reset encryption"
          onConfirm={async () => { setIsBusy(true); await reset(); setIsBusy(false); setIsConfirmingReset(false); }}
          onCancel={() => setIsConfirmingReset(false)}
        />
      )}
    </div>
  );
};

export default LocalLockScreen;
