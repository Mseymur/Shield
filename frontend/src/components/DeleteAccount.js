import React, { useCallback, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../contexts/AuthContext';
import { useE2EE } from '../contexts/E2EEContext';
import { useNotification } from '../contexts/NotificationContext';
import CodeField, { CODE_LENGTH } from './CodeField';
import ConfirmDialog from './ConfirmDialog';
import { apiFetch, NETWORK_ERROR } from '../api';
import '../pages/Profile.css'; // .account-muted, .account-actions

/** Delete account: password and a 2FA code, then one more confirmation. On Account, and on the updated-Terms screen. */
const DeleteAccount = ({ startOpen = false }) => {
  const { logout, username } = useAuth();
  const { forget: forgetLocalKeys } = useE2EE();
  const { showSuccess, showError } = useNotification();
  const navigate = useNavigate();
  const [showDeleteAccount, setShowDeleteAccount] = useState(startOpen);
  const [deletePassword, setDeletePassword] = useState('');
  const [deleteTotpCode, setDeleteTotpCode] = useState('');
  const [deleteErrors, setDeleteErrors] = useState({});
  const [isConfirmingDelete, setIsConfirmingDelete] = useState(false);
  const [isDeletingAccount, setIsDeletingAccount] = useState(false);
  const deletePasswordRef = useRef(null);

  const closeDeleteForm = () => {
    setShowDeleteAccount(false);
    setDeletePassword('');
    setDeleteTotpCode('');
    setDeleteErrors({});
  };

  // Validate the form, then ask once more in a dialog before the request goes out.
  const handleDeleteSubmit = (e) => {
    e.preventDefault();
    const errors = {};
    if (!deletePassword) errors.password = 'Enter your password.';
    if (deleteTotpCode.length !== CODE_LENGTH) errors.code = `Enter all ${CODE_LENGTH} digits from your authenticator app.`;
    setDeleteErrors(errors);
    if (errors.password) {
      deletePasswordRef.current?.focus();
      return;
    }
    if (errors.code) return;
    setIsConfirmingDelete(true);
  };

  const cancelDelete = useCallback(() => setIsConfirmingDelete(false), []);

  const handleDeleteAccount = async () => {
    setIsDeletingAccount(true);

    // The password stays here: the server gets the key derived from it
    let fields;
    try {
      const { passwordProofFields } = await import('../accountSignIn');
      fields = await passwordProofFields(username, deletePassword);
    } catch (error) {
      setIsDeletingAccount(false);
      setIsConfirmingDelete(false);
      showError(error.message || 'Couldn’t delete your account. Try again.');
      return;
    }
    const { ok, status, data } = await apiFetch('/api/delete-account', {
      method: 'POST',
      form: { ...fields, totp_code: deleteTotpCode }
    });
    setIsDeletingAccount(false);
    setIsConfirmingDelete(false);

    if (ok) {
      // Erase this browser's encryption keys and decrypted history while we still know whose they are
      await forgetLocalKeys();
      showSuccess('Account deleted');
      await logout();
      navigate('/');
    } else {
      showError(status === 0 ? NETWORK_ERROR : (data?.error || 'Couldn’t delete your account. Check your password and code.'));
    }
  };

  return (
    <>
    <section className="panel panel-danger" aria-labelledby="delete-title">
      <h2 id="delete-title" className="panel-title">Delete account</h2>
      <p className="account-muted">
        Deleting your account removes your chats and messages from Shield for good. This can’t be undone.
      </p>
      {!showDeleteAccount ? (
        <div>
          <button type="button" className="btn btn-danger-quiet" onClick={() => setShowDeleteAccount(true)}>
            Delete account
          </button>
        </div>
      ) : (
        <form className="form" onSubmit={handleDeleteSubmit} noValidate>
          <div className="form-group">
            <label htmlFor="delete-password">Password</label>
            <input
              ref={deletePasswordRef}
              type="password"
              id="delete-password"
              value={deletePassword}
              onChange={(e) => setDeletePassword(e.target.value)}
              autoComplete="current-password"
              disabled={isDeletingAccount}
              aria-invalid={!!deleteErrors.password || undefined}
              aria-describedby={deleteErrors.password ? 'delete-password-error' : undefined}
            />
            {deleteErrors.password && <p id="delete-password-error" className="form-error">{deleteErrors.password}</p>}
          </div>

          <div className="form-group">
            <label htmlFor="delete-totp">Authenticator code</label>
            <CodeField
              id="delete-totp"
              value={deleteTotpCode}
              onChange={setDeleteTotpCode}
              invalid={!!deleteErrors.code}
              disabled={isDeletingAccount}
              describedBy={deleteErrors.code ? 'delete-totp-error' : undefined}
            />
            {deleteErrors.code && <p id="delete-totp-error" className="form-error">{deleteErrors.code}</p>}
          </div>

          <div className="account-actions">
            <button type="submit" className="btn btn-danger" disabled={isDeletingAccount}>
              Delete account permanently
            </button>
            <button type="button" className="btn btn-quiet" onClick={closeDeleteForm} disabled={isDeletingAccount}>
              Cancel
            </button>
          </div>
        </form>
      )}
    </section>
    {isConfirmingDelete && (
      <ConfirmDialog
        danger
        title="Delete your account?"
        body="Your chats and messages will be deleted for good. This can’t be undone. Your username is retired: no one, including you, can sign up with it again."
        confirmLabel={isDeletingAccount ? 'Deleting account…' : 'Delete account'}
        busy={isDeletingAccount}
        onConfirm={handleDeleteAccount}
        onCancel={cancelDelete}
      />
    )}
    </>
  );
};

export default DeleteAccount;
