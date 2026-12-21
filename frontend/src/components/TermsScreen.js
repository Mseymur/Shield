import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../contexts/AuthContext';
import { NETWORK_ERROR } from '../api';
import Logo from './Logo';
import Sheet from './Sheet';
import DeleteAccount from './DeleteAccount';
import Legal from '../pages/legal/Legal';
import '../pages/Auth.css';

// Shown instead of the whole app (App.js) after the Terms change, until this account agrees again or leaves.
const TermsScreen = () => {
  const { acceptTerms, logout } = useAuth();
  const navigate = useNavigate();
  const [legalPage, setLegalPage] = useState(null); // 'terms' | 'privacy', read in a sheet over this screen
  const [isBusy, setIsBusy] = useState(false);
  const [error, setError] = useState('');
  const [isDeleting, setIsDeleting] = useState(false);

  const agree = async () => {
    setIsBusy(true);
    setError('');
    const { ok, status, error: acceptError } = await acceptTerms();
    setIsBusy(false);
    if (!ok) setError(status === 0 ? NETWORK_ERROR : (acceptError || 'Couldn’t save that. Try again.'));
  };

  const notNow = async () => {
    await logout();
    navigate('/');
  };

  return (
    <div className="page-narrow auth">
      <div className="auth-intro">
        <Logo size={40} />
        <h1>We’ve updated our Terms</h1>
        <p>
          To keep using Shield, read and agree to the updated{' '}
          <button type="button" className="btn-link" onClick={() => setLegalPage('terms')}>Terms</button> and{' '}
          <button type="button" className="btn-link" onClick={() => setLegalPage('privacy')}>Privacy Policy</button>.
        </p>
      </div>

      <div className="form">
        {error && <p className="form-error" role="alert">{error}</p>}
        <button type="button" className="btn btn-primary btn-block btn-lg" onClick={agree} disabled={isBusy}>
          {isBusy ? 'Saving…' : 'Agree and continue'}
        </button>
        <button type="button" className="btn btn-quiet btn-block" onClick={notNow} disabled={isBusy}>Not now</button>
        <p className="form-text">Not now signs you out. You can agree next time you sign in.</p>
      </div>

      {isDeleting
        ? <DeleteAccount startOpen />
        : (
          <div className="auth-switch">
            <button type="button" className="btn btn-danger-quiet btn-sm" onClick={() => setIsDeleting(true)}>Delete my account</button>
          </div>
        )}

      {legalPage && (
        <Sheet title={legalPage === 'terms' ? 'Terms' : 'Privacy Policy'} onClose={() => setLegalPage(null)}>
          <Legal page={legalPage} />
        </Sheet>
      )}
    </div>
  );
};

export default TermsScreen;
