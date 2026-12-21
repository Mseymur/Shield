import React, { useCallback, useEffect, useState } from 'react';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import ConfirmDialog from './ConfirmDialog';
import { apiFetch } from '../api';
import './ChatSettings.css';

const LOCK_TEXT = 'Your history is locked with this key before it leaves this device. Shield can’t open it and can’t '
  + 'recover the key. Without it, the backup can’t be restored.';
const SCOPE_TEXT = 'Disappearing messages, deleted messages and chats set not to keep messages on this device aren’t included.';
const RESTORE_ERRORS = { WRONG_KEY: 'That recovery key doesn’t open your backup.', NO_BACKUP: 'There’s no backup to restore.' };
const KEY_GROUP = 4;
const pinWarning = (name) => `${name}’s account key is different from the one in your backup. Compare safety numbers with `
  + 'them before trusting this chat.';

// Names for the people whose account key differs from the backup's: friends by name, anyone else as "Someone"
async function namesFor(userIds = []) {
  if (!userIds.length) return [];
  const { ok, data } = await apiFetch('/api/contacts');
  const byId = new Map((ok ? data?.contacts || [] : []).map((friend) => [friend.user_id, friend.username]));
  return userIds.map((id) => byId.get(id) || 'Someone');
}

// Forgive spaces, dashes and case; show and send the key as XXXX-XXXX-…
export const normaliseKey = (raw) => raw.replace(/[^0-9a-z]/gi, '').toUpperCase().match(new RegExp(`.{1,${KEY_GROUP}}`, 'g'))?.join('-') ?? '';
const groups = (key) => normaliseKey(key).split('-');

const relative = (when) => {
  const seconds = Math.round((new Date(when).getTime() - Date.now()) / 1000);
  const steps = [[60, 'second'], [60, 'minute'], [24, 'hour'], [30, 'day'], [12, 'month'], [Infinity, 'year']];
  let value = seconds;
  for (const [size, unit] of steps) {
    if (Math.abs(value) < size) return new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' }).format(value, unit);
    value = Math.round(value / size);
  }
  return '';
};

/** History backup, sealed on this device with a recovery key only the user holds. */
const BackupPanel = ({ client, onKeyShown }) => {
  const [status, setStatus] = useState(null);
  const [newKey, setNewKey] = useState('');
  const [saved, setSaved] = useState(false);
  const [restoreKey, setRestoreKey] = useState('');
  const [confirmOff, setConfirmOff] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [copied, setCopied] = useState(false);
  const [restored, setRestored] = useState(null);
  const [pinConflicts, setPinConflicts] = useState([]);

  const load = useCallback(() => client.backupStatus().then(setStatus).catch((loadError) => {
    console.error('Couldn’t read backup status:', loadError);
    setError('Couldn’t check your backup. Try again later.');
  }), [client]);
  useEffect(() => { load(); }, [load]);
  // The key is shown once, so a host page can hold back its own ways to leave until it's saved
  useEffect(() => { onKeyShown?.(Boolean(newKey)); }, [newKey, onKeyShown]);

  const run = async (work, failure) => {
    setBusy(true); setError('');
    try { await work(); } catch (runError) { console.error(failure, runError); setError(failure); }
    setBusy(false);
  };
  const turnOn = () => run(async () => { setNewKey(await client.enableBackup()); setSaved(false); }, 'Couldn’t turn on backup. Try again.');
  const done = () => { setNewKey(''); load(); };
  const turnOff = () => run(async () => { await client.disableBackup(); setConfirmOff(false); await load(); }, 'Couldn’t turn off backup. Try again.');
  const restore = (e) => {
    e.preventDefault();
    setBusy(true); setError('');
    client.restoreBackup(restoreKey) // the client forgives spaces, dashes and case
      .then(async (result) => {
        setRestoreKey(''); setRestored(result?.restored ?? 0);
        setPinConflicts(await namesFor(result?.pinConflicts));
        load();
      })
      .catch((restoreError) => {
        console.error('Restore failed:', restoreError);
        setError(RESTORE_ERRORS[restoreError?.code] || 'Couldn’t restore your history. Try again.');
      })
      .finally(() => setBusy(false));
  };
  const copyKey = async () => {
    try { await navigator.clipboard.writeText(normaliseKey(newKey)); setCopied(true); setTimeout(() => setCopied(false), 2000); }
    catch { setError('Couldn’t copy. Select the key and copy it yourself.'); }
  };

  return (
    <section className="panel" aria-labelledby="backup-title">
      <h2 id="backup-title" className="panel-title">History backup</h2>

      {newKey ? (
        <>
          <p>Your recovery key. You’ll only see it this once.</p>
          <div className="recovery-key" aria-label={`Recovery key: ${normaliseKey(newKey).split('').join(' ')}`}>
            {groups(newKey).map((group, i) => <span key={i} aria-hidden="true">{group}</span>)}
          </div>
          <div className="backup-actions">
            <button type="button" className="btn btn-secondary btn-sm" onClick={copyKey}>
              <FontAwesomeIcon icon={copied ? 'check' : 'copy'} aria-hidden="true" /> {copied ? 'Copied' : 'Copy'}
            </button>
          </div>
          <p className="form-text">{LOCK_TEXT}</p>
          <label className="check-row">
            <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} />
            <span>I saved my recovery key somewhere safe</span>
          </label>
          <button type="button" className="btn btn-primary" onClick={done} disabled={!saved}>Done</button>
        </>
      ) : status === null ? (
        !error && <p className="form-text">Checking your backup…</p>
      ) : status.canRestore ? (
        <form className="form" onSubmit={restore}>
          <p>Restore your history</p>
          <p className="form-text">You have a backup. Enter your recovery key to unlock it on this device.</p>
          <div className="form-group">
            <label htmlFor="restore-key">Recovery key</label>
            <input id="restore-key" className="form-control mono" value={restoreKey} onChange={(e) => setRestoreKey(e.target.value)}
              placeholder="XXXX-XXXX-XXXX-XXXX-XXXX-XXXX" autoCapitalize="characters" autoComplete="off" autoCorrect="off" spellCheck={false}
              data-1p-ignore="" data-lpignore="true" data-form-type="other" />
          </div>
          <button type="submit" className="btn btn-primary" disabled={busy || !restoreKey.trim()}>
            {busy ? 'Restoring…' : 'Restore'}
          </button>
        </form>
      ) : status.enabled ? (
        <>
          <p className="backup-status"><FontAwesomeIcon icon="check-circle" aria-hidden="true" />
            {status.updatedAt ? `Backed up ${relative(status.updatedAt)}` : 'Backup is on'}</p>
          {restored !== null && (
            <p role="status">
              {restored === 0 ? 'Your backup didn’t have any messages to restore yet.'
                : `Restored your history for ${restored} ${restored === 1 ? 'chat' : 'chats'}. Chats you’re in fill in as they open.`}
            </p>
          )}
          <p className="form-text">{SCOPE_TEXT}</p>
          <div className="backup-actions">
            <button type="button" className="btn btn-danger-quiet btn-sm" onClick={() => setConfirmOff(true)} disabled={busy}>Turn off</button>
          </div>
        </>
      ) : (
        <>
          <p>Back up your chat history</p>
          <p className="form-text">{LOCK_TEXT} {SCOPE_TEXT}</p>
          <button type="button" className="btn btn-primary" onClick={turnOn} disabled={busy}>{busy ? 'Turning on…' : 'Turn on backup'}</button>
        </>
      )}

      {pinConflicts.map((name, i) => <p key={i} className="backup-warning" role="alert">{pinWarning(name)}</p>)}
      {error && <p className="form-error" role="alert">{error}</p>}
      {confirmOff && (
        <ConfirmDialog title="Turn off backup?" body="Deletes your backup from Shield’s server. History on this device stays."
          confirmLabel="Turn off backup" danger busy={busy} onConfirm={turnOff} onCancel={() => setConfirmOff(false)} />
      )}
    </section>
  );
};

export default BackupPanel;
