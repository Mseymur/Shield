import React, { useState, useEffect, useCallback } from 'react';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import { Link, Navigate, useNavigate, useParams } from 'react-router-dom';
import { useAuth } from '../contexts/AuthContext';
import { useE2EE } from '../contexts/E2EEContext';
import { useNotification } from '../contexts/NotificationContext';
import CodeField, { CODE_LENGTH } from '../components/CodeField';
import ConfirmDialog from '../components/ConfirmDialog';
import { apiFetch, NETWORK_ERROR } from '../api';
import { addPasskey, addSecurityKey, PASSKEY, passkeysAvailable, SECURITY_KEY } from '../passkeys';
import './Profile.css';
import Avatar from '../components/Avatar';
import AppearancePanel from '../components/AppearancePanel';
import PatternPicker from '../components/PatternPicker';
import useOwnPattern from '../useOwnPattern';
import BlockedPeople from '../components/BlockedPeople';
import SafetySettings, { StaySafePanel } from '../components/SafetySettings';
import BackupPanel from '../components/BackupPanel';
import DeleteAccount from '../components/DeleteAccount';
import UnlockSettings from '../components/UnlockSettings';
import PasswordUnlock from '../components/PasswordUnlock';
import BrowserStep from '../components/BrowserStep';
import NotificationsPanel from '../components/NotificationsPanel';

const MIN_PASSWORD_LENGTH = 8;
// The Account hub's rows. Each opens one panel on its own page; the label is the panel's own title.
// when: offered only where it works (passkeys need a real origin; the rest need this browser's encryption client).
const SECTION_GROUPS = ['Profile', 'Sign-in and devices', 'Privacy and safety'];
const SECTIONS = [
  { id: 'account', group: 'Profile', title: 'Account', icon: 'user' },
  { id: 'pattern', group: 'Profile', title: 'Your pattern', icon: 'user-friends' },
  { id: 'appearance', group: 'Profile', title: 'Appearance', icon: 'eye' },
  { id: 'notifications', group: 'Profile', title: 'Notifications', icon: 'bell' },
  { id: 'unlock', group: 'Sign-in and devices', title: 'Lock', icon: 'lock', when: ({ localMode }) => !!localMode },
  { id: 'password', group: 'Sign-in and devices', title: 'Password', icon: 'key' },
  { id: 'twofa', group: 'Sign-in and devices', title: 'Two-factor sign-in', icon: 'mobile-alt', value: 'On' },
  { id: 'passkeys', group: 'Sign-in and devices', title: 'Passkeys and security keys', icon: 'user-lock', when: () => passkeysAvailable() },
  { id: 'devices', group: 'Sign-in and devices', title: 'Devices for encrypted chats', icon: 'desktop', when: ({ e2ee }) => !!e2ee },
  { id: 'history', group: 'Sign-in and devices', title: 'Recent sign-ins', icon: 'history' },
  { id: 'safety', group: 'Privacy and safety', title: 'Privacy and safety', icon: 'shield-alt' },
  { id: 'blocked', group: 'Privacy and safety', title: 'Blocked people', icon: 'user-minus' },
  { id: 'backup', group: 'Privacy and safety', title: 'History backup', icon: 'sync',
    when: ({ e2ee }) => typeof e2ee?.backupStatus === 'function' },
  { id: 'staysafe', group: 'Privacy and safety', title: 'Stay safe', icon: 'info-circle' },
  { id: 'stored', group: 'Privacy and safety', title: 'What Shield stores about you', icon: 'map-signs', to: '/account/stored' },
  { id: 'delete', title: 'Delete account' }, // reached from the hub's last list
];

const formatDate = (dateString) => {
  if (!dateString) return 'Not available';
  const date = new Date(dateString);
  if (Number.isNaN(date.getTime())) return 'Not available';
  return date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
};

const formatDay = (dateString) => {
  if (!dateString) return '';
  const date = new Date(dateString);
  return Number.isNaN(date.getTime()) ? '' : date.toLocaleDateString(undefined, { year: 'numeric', month: 'long', day: 'numeric' });
};

// Password field with a Show/Hide toggle and an inline error.
const PasswordField = ({ id, label, value, onChange, error, autoComplete, disabled }) => {
  const [isShown, setIsShown] = useState(false);
  const errorId = `${id}-error`;
  return (
    <div className="form-group">
      <label htmlFor={id}>{label}</label>
      <div className="input-row">
        <input
          type={isShown ? 'text' : 'password'}
          id={id}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          autoComplete={autoComplete}
          disabled={disabled}
          aria-invalid={!!error || undefined}
          aria-describedby={error ? errorId : undefined}
        />
        <button type="button" className="input-action" onClick={() => setIsShown(v => !v)} aria-pressed={isShown}>
          {isShown ? 'Hide' : 'Show'}
        </button>
      </div>
      {error && <p id={errorId} className="form-error">{error}</p>}
    </div>
  );
};

const Profile = () => {
  const { username, userId, logout } = useAuth();
  const ownPattern = useOwnPattern(userId);
  const { client: e2ee, localMode } = useE2EE();
  const { section } = useParams();
  const { showSuccess, showError } = useNotification();
  const navigate = useNavigate();
  const [isLoading, setIsLoading] = useState(true);
  const [userData, setUserData] = useState({
    username: '',
    created_at: '',
    last_login: '',
    chats_count: 0,
    messages_count: 0
  });

  // Change password
  const [oldPassword, setOldPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [passwordErrors, setPasswordErrors] = useState({});
  const [isChangingPassword, setIsChangingPassword] = useState(false);
  const [showPasswordForm, setShowPasswordForm] = useState(false);

  // Login history
  const [loginHistory, setLoginHistory] = useState([]);
  const [isLoadingHistory, setIsLoadingHistory] = useState(false);

  // Passkeys: changing them needs a fresh authenticator code, so a stolen session can't plant one
  const [passkeys, setPasskeys] = useState([]);
  const [passkeyCode, setPasskeyCode] = useState('');
  const [passkeyName, setPasskeyName] = useState('');
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [adding, setAdding] = useState(null); // PASSKEY or SECURITY_KEY while the browser waits for it
  const [passkeyError, setPasskeyError] = useState('');

  // Browsers set up for encrypted chats
  const [devices, setDevices] = useState(null);
  const [revoking, setRevoking] = useState(null); // device awaiting confirmation
  const [isRevoking, setIsRevoking] = useState(false);

  useEffect(() => {
    const fetchUserData = async () => {
      const { ok, data } = await apiFetch('/api/profile');
      if (ignore) return;
      if (ok) {
        setUserData({
          username: data.username || username,
          created_at: data.created_at || '',
          last_login: data.last_login || '',
          chats_count: data.chats_count || 0,
          messages_count: data.messages_count || 0
        });
      } else {
        showError('Couldn’t load your account. Check your connection and try again.');
      }
      setIsLoading(false);
    };

    let ignore = false;
    fetchUserData();
    return () => { ignore = true; };
  }, [showError, username]);

  const fetchLoginHistory = useCallback(async () => {
    setIsLoadingHistory(true);
    const { ok, data } = await apiFetch('/api/login-history');
    if (ok) setLoginHistory(data.login_history || []);
    else showError('Couldn’t load recent sign-ins. Try again.');
    setIsLoadingHistory(false);
  }, [showError]);

  useEffect(() => {
    fetchLoginHistory();
  }, [fetchLoginHistory]);

  const closePasswordForm = () => {
    setShowPasswordForm(false);
    setOldPassword('');
    setNewPassword('');
    setConfirmPassword('');
    setPasswordErrors({});
  };

  const validatePasswordForm = () => {
    const errors = {};
    if (!oldPassword) errors.old = 'Enter your current password.';
    if (!newPassword) errors.new = 'Enter a new password.';
    else if (newPassword.length < MIN_PASSWORD_LENGTH) errors.new = `Use at least ${MIN_PASSWORD_LENGTH} characters.`;
    if (!confirmPassword) errors.confirm = 'Enter the new password again.';
    else if (newPassword && newPassword !== confirmPassword) errors.confirm = 'The two new passwords don’t match.';
    return errors;
  };

  const handleChangePassword = async (e) => {
    e.preventDefault();

    const errors = validatePasswordForm();
    setPasswordErrors(errors);
    if (Object.keys(errors).length > 0) return;

    setIsChangingPassword(true);

    // Neither password reaches the server: both become derived keys here, and the account key is sealed anew
    let fields;
    try {
      const { changePasswordFields } = await import('../accountSignIn');
      fields = await changePasswordFields(username, userId, oldPassword, newPassword);
    } catch (error) {
      setIsChangingPassword(false);
      showError(error.message || 'Couldn’t change your password. Try again.');
      return;
    }
    const { ok, status, data } = await apiFetch('/api/change-password', { method: 'POST', form: fields });
    setIsChangingPassword(false);

    if (ok) {
      showSuccess('Password changed');
      closePasswordForm();
    } else {
      showError(status === 0 ? NETWORK_ERROR : (data?.error || 'Couldn’t change your password. Try again.'));
    }
  };

  const loadPasskeys = useCallback(async () => {
    const { ok, data } = await apiFetch('/api/passkeys');
    if (ok) setPasskeys(data.passkeys || []);
  }, []);

  useEffect(() => {
    loadPasskeys();
  }, [loadPasskeys]);

  const needCode = () => {
    if (passkeyCode.length === CODE_LENGTH) return false;
    setPasskeyError('Enter a current code from your authenticator app first.');
    return true;
  };

  const handleAddPasskey = async (type) => {
    if (needCode()) return;
    const label = type === SECURITY_KEY ? 'security key' : 'passkey';
    setPasskeyBusy(true);
    setAdding(type);
    setPasskeyError('');
    const add = type === SECURITY_KEY ? addSecurityKey : addPasskey;
    const result = await add(passkeyCode, passkeyName.trim());
    setPasskeyBusy(false);
    setAdding(null);
    setPasskeyCode('');
    if (result.ok) {
      setPasskeyName('');
      showSuccess(type === SECURITY_KEY ? 'Security key added' : 'Passkey added');
      loadPasskeys();
    } else if (!result.cancelled) {
      setPasskeyError(result.error || `Couldn’t add the ${label}. Try again.`);
    }
  };

  const handleRemovePasskey = async (passkey) => {
    if (needCode()) return;
    setPasskeyBusy(true);
    setPasskeyError('');
    const { ok, error } = await apiFetch(`/api/passkeys/${passkey.id}/delete`, { method: 'POST', json: { totp_code: passkeyCode } });
    setPasskeyBusy(false);
    setPasskeyCode('');
    if (ok) {
      showSuccess('Passkey removed');
      loadPasskeys();
    } else {
      setPasskeyError(error || 'Couldn’t remove the passkey. Try again.');
    }
  };

  const loadDevices = useCallback(async () => {
    if (!e2ee) return;
    try {
      setDevices(await e2ee.listDevices());
    } catch (error) {
      console.error('Error loading devices:', error);
      showError('Couldn’t load your devices. Try again.');
    }
  }, [e2ee, showError]);

  useEffect(() => {
    loadDevices();
  }, [loadDevices]);

  const confirmRevoke = async () => {
    setIsRevoking(true);
    try {
      await e2ee.revokeDevice(revoking.id);
      showSuccess('Device removed. Other sessions were signed out.');
      await loadDevices();
    } catch (error) {
      console.error('Error removing device:', error);
      showError('Couldn’t remove that device. Try again.');
    } finally {
      setIsRevoking(false);
      setRevoking(null);
    }
  };

  const handleLogout = async () => {
    const confirmed = await logout();
    if (confirmed) showSuccess('Signed out');
    else showError('Signed out on this device, but Shield couldn’t confirm it. On a shared computer, sign in again and change your password.');
    navigate('/');
  };

  if (isLoading) {
    return <div className="loading-screen" role="status">Loading your account…</div>;
  }

  const memberSince = formatDay(userData.created_at);

  const renderSection = (id) => {
    switch (id) {
      case 'account':
        return (
          <>
          <section className="panel" aria-labelledby="account-title">
            <h2 id="account-title" className="panel-title">Account</h2>
            <dl className="account-info">
              <dt>Username</dt>
              <dd>{userData.username}</dd>
              <dt>Created</dt>
              <dd>{formatDate(userData.created_at)}</dd>
              <dt>Last sign-in</dt>
              <dd>{formatDate(userData.last_login)}</dd>
              <dt>Chats</dt>
              <dd>{userData.chats_count}</dd>
              <dt>Messages sent</dt>
              <dd>{userData.messages_count}</dd>
            </dl>
          </section>
          </>
        );
      case 'pattern':
        return (
          <>
          <PatternPicker />
          </>
        );
      case 'appearance':
        return (
          <>
          <AppearancePanel />
          </>
        );
      case 'notifications':
        return <NotificationsPanel />;
      case 'unlock':
        return (
          <>
          <UnlockSettings />
          </>
        );
      case 'password':
        return (
          <>
          <section className="panel" aria-labelledby="password-title">
            <h2 id="password-title" className="panel-title">Password</h2>
            {!showPasswordForm ? (
              <div>
                <button type="button" className="btn btn-secondary" onClick={() => setShowPasswordForm(true)}>
                  Change password
                </button>
              </div>
            ) : (
              <form className="form" onSubmit={handleChangePassword} noValidate>
                <PasswordField
                  id="old-password"
                  label="Current password"
                  value={oldPassword}
                  onChange={setOldPassword}
                  error={passwordErrors.old}
                  autoComplete="current-password"
                  disabled={isChangingPassword}
                />
                <PasswordField
                  id="new-password"
                  label="New password"
                  value={newPassword}
                  onChange={setNewPassword}
                  error={passwordErrors.new}
                  autoComplete="new-password"
                  disabled={isChangingPassword}
                />
                <PasswordField
                  id="confirm-password"
                  label="New password again"
                  value={confirmPassword}
                  onChange={setConfirmPassword}
                  error={passwordErrors.confirm}
                  autoComplete="new-password"
                  disabled={isChangingPassword}
                />
                <div className="account-actions">
                  <button type="submit" className="btn btn-primary" disabled={isChangingPassword}>
                    {isChangingPassword ? (
                      <><FontAwesomeIcon icon="sync" className="btn-spinner" aria-hidden="true" /> Changing password…</>
                    ) : 'Change password'}
                  </button>
                  <button type="button" className="btn btn-quiet" onClick={closePasswordForm} disabled={isChangingPassword}>
                    Cancel
                  </button>
                </div>
              </form>
            )}
          </section>
          </>
        );
      case 'twofa':
        return (
          <>
          <section className="panel" aria-labelledby="twofa-title">
            <div className="account-panel-head">
              <h2 id="twofa-title" className="panel-title">Two-factor sign-in</h2>
              <span className="badge badge-success">On</span>
            </div>
            <p className="account-muted">
              Every time you sign in, Shield asks for your password and a 6-digit code from your authenticator app.
              Two-factor sign-in is required on every account.
            </p>
          </section>
          </>
        );
      case 'passkeys':
        return (
          <>
          {passkeysAvailable() && (
            <section className="panel" aria-labelledby="passkeys-title">
              <h2 id="passkeys-title" className="panel-title">Passkeys and security keys</h2>
              <p className="account-muted">
                Sign in with Touch ID, Face ID, Windows Hello or a security key instead of your password and code. A
                passkey only works on Shield’s real website, so a fake sign-in page can’t steal it.
              </p>
              {passkeys.length > 0 && (
                <ul className="list account-history">
                  {passkeys.map((passkey) => (
                    <li key={passkey.id} className="list-row">
                      <div className="list-row-main">
                        <span className="list-row-title">{passkey.name}</span>
                        <span className="list-row-meta">
                          {passkey.type === SECURITY_KEY ? 'Security key' : 'Passkey'} · Added {formatDay(passkey.created_at)}
                          {passkey.last_used_at ? ` · Last used ${formatDate(passkey.last_used_at)}` : ' · Not used yet'}
                          {passkey.synced ? ' · Synced across your devices' : ''}
                        </span>
                      </div>
                      <button type="button" className="btn btn-danger-quiet btn-sm" disabled={passkeyBusy}
                        onClick={() => handleRemovePasskey(passkey)}>
                        Remove
                      </button>
                    </li>
                  ))}
                </ul>
              )}
              <div className="form-group">
                <label htmlFor="passkey-code">Authenticator code (needed to add or remove a passkey or security key)</label>
                <CodeField id="passkey-code" value={passkeyCode} onChange={setPasskeyCode} disabled={passkeyBusy}
                  invalid={!!passkeyError} describedBy={passkeyError ? 'passkey-error' : undefined} />
              </div>
              <div className="form-group">
                <label htmlFor="passkey-name">Name (optional)</label>
                <input id="passkey-name" type="text" maxLength={60} placeholder="e.g. MacBook Touch ID or YubiKey"
                  value={passkeyName} onChange={(e) => setPasskeyName(e.target.value)} disabled={passkeyBusy} />
              </div>
              {passkeyError && <p id="passkey-error" className="form-error" role="alert">{passkeyError}</p>}
              <div className="account-actions">
                <button type="button" className="btn btn-primary" onClick={() => handleAddPasskey(PASSKEY)} disabled={passkeyBusy}>
                  <FontAwesomeIcon icon="key" aria-hidden="true" /> {adding === PASSKEY ? 'Waiting for your device…' : 'Add a passkey'}
                </button>
                <button type="button" className="btn btn-secondary" onClick={() => handleAddPasskey(SECURITY_KEY)}
                  disabled={passkeyBusy} aria-describedby="security-key-help">
                  <FontAwesomeIcon icon="key" aria-hidden="true" /> {adding === SECURITY_KEY ? 'Insert or tap your key…' : 'Add a security key'}
                </button>
              </div>
              {adding && <BrowserStep />}
              <p id="security-key-help" className="form-text">
                A security key is a USB or NFC key such as a YubiKey. It needs to support FIDO2 and have a PIN set, which
                you enter each time you sign in. Older U2F-only keys won’t work.
              </p>
            </section>
          )}
          </>
        );
      case 'devices':
        return (
          <>
          {e2ee && (
            <section className="panel" aria-labelledby="devices-title">
              <h2 id="devices-title" className="panel-title">Devices for encrypted chats</h2>
              <p className="account-muted">
                Each browser where you use Shield has its own keys. Remove any you don’t recognise or no longer use: it
                loses access to your encrypted chats and every other session is signed out.
              </p>
              {devices === null ? (
                <p className="account-muted">Loading devices…</p>
              ) : (
                <ul className="list account-history">
                  {devices.map((device) => (
                    <li key={device.id} className="list-row">
                      <div className="list-row-main">
                        <span className="list-row-title">{device.current ? 'This browser' : `Device ${device.id}`}</span>
                        <span className="list-row-meta">
                          Added {formatDay(device.created_at)} · Last active {formatDate(device.last_seen_at)}
                        </span>
                      </div>
                      {device.current ? (
                        <span className="badge badge-accent">Current</span>
                      ) : (
                        <button type="button" className="btn btn-danger-quiet btn-sm" onClick={() => setRevoking(device)}>
                          Remove
                        </button>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </section>
          )}
          </>
        );
      case 'history':
        return (
          <>
          <section className="panel" aria-labelledby="history-title">
            <div className="account-panel-head">
              <h2 id="history-title" className="panel-title">Recent sign-ins</h2>
              <button type="button" className="btn btn-quiet btn-sm" onClick={fetchLoginHistory} disabled={isLoadingHistory}>
                <FontAwesomeIcon icon="sync" className={isLoadingHistory ? 'btn-spinner' : undefined} aria-hidden="true" />
                {isLoadingHistory ? 'Refreshing…' : 'Refresh'}
              </button>
            </div>
            {loginHistory.length === 0 ? (
              <p className="account-muted">{isLoadingHistory ? 'Loading recent sign-ins…' : 'No sign-ins recorded yet.'}</p>
            ) : (
              <ul className="list account-history">
                {loginHistory.map((entry, index) => (
                  <li key={`${entry.timestamp}-${index}`} className="list-row">
                    <div className="list-row-main">
                      <span className="list-row-title">{entry.browser} on {entry.os}</span>
                      <span className="list-row-meta">
                        {entry.location || 'Unknown location'} · {formatDate(entry.timestamp)}
                      </span>
                      {entry.ip_address && <span className="list-row-meta mono">{entry.ip_address}</span>}
                    </div>
                    {!entry.success && <span className="badge badge-danger">Failed</span>}
                  </li>
                ))}
              </ul>
            )}
          </section>
          </>
        );
      case 'safety':
        return (
          <>
          <SafetySettings />
          </>
        );
      case 'staysafe':
        return (
          <>
          <StaySafePanel />
          </>
        );
      case 'blocked':
        return (
          <>
          <BlockedPeople />
          </>
        );
      case 'backup':
        return (
          <>
          {/* History backup appears once this browser's encryption client offers it */}
          {typeof e2ee?.backupStatus === 'function' && <BackupPanel client={e2ee} />}
          </>
        );
      case 'delete':
        return (
          <>
          <DeleteAccount />
          </>
        );
      default:
        return null;
    }
  };

  if (section) {
    const meta = SECTIONS.find((s) => s.id === section);
    if (!meta) return <Navigate to="/profile" replace />;
    return (
      <div className="page account account-subpage">
        <div className="account-subpage-bar">
          <Link to="/profile" className="btn-icon" aria-label="Back to account">
            <FontAwesomeIcon icon="arrow-left" aria-hidden="true" />
          </Link>
          <h1>{meta.title}</h1>
        </div>
        {renderSection(section)}
      {revoking && (
        <ConfirmDialog
          danger
          busy={isRevoking}
          title="Remove this device?"
          body="It loses access to your encrypted chats, and every other session of your account is signed out. Do this for a lost or stolen device."
          confirmLabel="Remove device"
          onConfirm={confirmRevoke}
          onCancel={() => setRevoking(null)}
        />
      )}
      </div>
    );
  }

  // The hub, as in the messaging apps people know: who you are, at most one thing that needs you, then short lists
  const offered = (s) => !s.when || s.when({ e2ee, localMode });
  return (
    <div className="page account">
      <header className="account-hero">
        <Avatar seed={`user:${userId}`} variant={ownPattern} label={userData.username} className="account-hero-avatar" />
        <h1>{userData.username}</h1>
        {memberSince && <p className="account-muted">Member since {memberSince}</p>}
      </header>

      <PasswordUnlock />

      {SECTION_GROUPS.map((group) => (
        <section key={group} className="account-group" aria-labelledby={`group-${group}`}>
          <h2 id={`group-${group}`} className="account-group-title">{group}</h2>
          <ul className="settings-list">
            {SECTIONS.filter((s) => s.group === group && offered(s)).map((s) => (
              <li key={s.id}>
                <Link to={s.to || `/profile/${s.id}`} className="settings-list-row">
                  <FontAwesomeIcon icon={s.icon} className="settings-list-icon" aria-hidden="true" />
                  <span className="settings-list-label">{s.title}</span>
                  {s.value && <span className="settings-list-value">{s.value}</span>}
                  <FontAwesomeIcon icon="chevron-right" className="settings-list-chevron" aria-hidden="true" />
                </Link>
              </li>
            ))}
          </ul>
        </section>
      ))}

      <ul className="settings-list">
        <li>
          <button type="button" className="settings-list-row" onClick={handleLogout}>
            <FontAwesomeIcon icon="sign-out-alt" className="settings-list-icon" aria-hidden="true" />
            <span className="settings-list-label">Sign out</span>
          </button>
        </li>
        <li>
          <Link to="/profile/delete" className="settings-list-row is-danger">
            <FontAwesomeIcon icon="trash-alt" className="settings-list-icon" aria-hidden="true" />
            <span className="settings-list-label">Delete account</span>
            <FontAwesomeIcon icon="chevron-right" className="settings-list-chevron" aria-hidden="true" />
          </Link>
        </li>
      </ul>
    </div>
  );
};

export default Profile;
