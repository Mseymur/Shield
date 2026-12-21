import React, { useState } from 'react';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import { useE2EE } from '../contexts/E2EEContext';
import { ACCOUNT_KEY_UNREADABLE } from '../accountSignIn';
import Sheet from './Sheet';
import './PasswordUnlock.css';

const UNLOCK_TEXT = 'Enter your password once to open your chats on this device.';

/** On the chat list, for a device signed in without the password (a passkey, or a long-lived desktop session):
 *  until the password opens the account key here, this device joins no chats. */
const PasswordUnlock = () => {
  const { needsPassword, unlockWithPassword } = useE2EE();
  const [isOpen, setIsOpen] = useState(false);
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [isBusy, setIsBusy] = useState(false);

  if (!needsPassword) return null;

  const close = () => { setIsOpen(false); setPassword(''); setError(''); };
  const submit = async (e) => {
    e.preventDefault();
    if (!password) return;
    setIsBusy(true);
    setError('');
    try {
      await unlockWithPassword(password);
      close(); // the banner goes once needsPassword turns false
    } catch (unlockError) {
      if (unlockError?.code !== ACCOUNT_KEY_UNREADABLE) console.error('Couldn’t unlock with the password:', unlockError);
      setError(unlockError?.code === ACCOUNT_KEY_UNREADABLE ? 'That password didn’t work.' : (unlockError?.message || 'Couldn’t unlock. Try again.'));
    } finally {
      setIsBusy(false);
    }
  };

  return (
    <>
      <div className="unlock-banner" role="status">
        <FontAwesomeIcon icon="lock" aria-hidden="true" />
        <p>{UNLOCK_TEXT}</p>
        <button type="button" className="btn btn-primary btn-sm" onClick={() => setIsOpen(true)}>Enter password</button>
      </div>
      {isOpen && (
        <Sheet title="Enter your password" onClose={close}>
          <form className="form" onSubmit={submit} noValidate>
            <div className="form-group">
              <label htmlFor="unlock-password">Password</label>
              <input id="unlock-password" type="password" className="form-control" autoComplete="current-password" autoFocus
                value={password} onChange={(e) => setPassword(e.target.value)} disabled={isBusy}
                aria-invalid={!!error || undefined} aria-describedby={error ? 'unlock-password-error' : undefined} />
              {error && <p id="unlock-password-error" className="form-error" role="alert">{error}</p>}
            </div>
            <button type="submit" className="btn btn-primary btn-block" disabled={isBusy || !password}>
              {isBusy ? 'Unlocking…' : 'Unlock'}
            </button>
          </form>
        </Sheet>
      )}
    </>
  );
};

export default PasswordUnlock;
