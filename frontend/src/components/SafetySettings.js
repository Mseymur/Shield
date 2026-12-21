import React, { useEffect, useState } from 'react';
import { useAuth } from '../contexts/AuthContext';
import { apiFetch, NETWORK_ERROR } from '../api';

// Values the server accepts (safety.py); null means off / never
export const AUTOLOCK = [
  { value: null, label: 'Off' },
  { value: 1, label: 'After 1 minute' },
  { value: 5, label: '5 minutes' },
  { value: 15, label: '15 minutes' },
  { value: 60, label: '1 hour' },
];
const AWAY = [
  { value: null, label: 'Never' },
  { value: 30, label: '1 month' },
  { value: 90, label: '3 months' },
  { value: 180, label: '6 months' },
  { value: 365, label: '1 year' },
];

const formatLongDate = (iso) => new Date(iso).toLocaleDateString(undefined, { dateStyle: 'long' });

export const ChoiceGroup = ({ name, legend, options, value, onChange, disabled }) => (
  <fieldset className="choice-group" disabled={disabled}>
    <legend className="form-label">{legend}</legend>
    <div className="choices choices-row">
      {options.map((option) => (
        <label key={option.label} className="choice">
          <input type="radio" name={name} checked={value === option.value} onChange={() => onChange(option.value)} />
          <span className="choice-label">{option.label}</span>
        </label>
      ))}
    </div>
  </fieldset>
);

// Auto-lock and "delete my account if I'm away": stored on the server, so they apply on every device.
// Shared by this panel (away) and Lock (auto-lock).
export function useSafetySettings() {
  const { setAutolockMinutes } = useAuth();
  const [settings, setSettings] = useState(null);
  const [error, setError] = useState('');
  const [isSaving, setIsSaving] = useState(false);

  useEffect(() => {
    let ignore = false;
    apiFetch('/api/safety/settings').then(({ ok, data, status }) => {
      if (ignore) return;
      if (ok) setSettings(data);
      else setError(status === 0 ? NETWORK_ERROR : 'Couldn’t load these settings. Try again.');
    });
    return () => { ignore = true; };
  }, []);

  const save = (name) => async (value) => {
    setIsSaving(true);
    setError('');
    const result = await apiFetch('/api/safety/settings', { method: 'POST', json: { [name]: value } });
    setIsSaving(false);
    if (!result.ok) {
      setError(result.status === 0 ? NETWORK_ERROR : 'Couldn’t save that setting. Try again.');
      return;
    }
    setSettings(result.data);
    setAutolockMinutes(result.data.autolock_minutes ?? null);
  };
  return { settings, error, isSaving, save };
}

const SafetySettings = () => {
  const { settings, error, isSaving, save } = useSafetySettings();

  return (
    <section className="panel" aria-labelledby="safety-title">
      <h2 id="safety-title" className="panel-title">Privacy and safety</h2>
      {settings === null && !error && <p className="account-muted">Loading settings…</p>}
      {settings && (
        <>
          <ChoiceGroup name="away" legend="Delete my account if I’m away for" options={AWAY}
            value={settings.inactive_delete_days} onChange={save('inactive_delete_days')} disabled={isSaving} />
          <p className="form-text">
            {settings.erase_after
              ? `If you don’t open Shield before ${formatLongDate(settings.erase_after)}, your account and all your messages will be erased.`
              : 'Your account stays until you delete it.'}
          </p>
        </>
      )}
      {error && <p className="form-error" role="alert">{error}</p>}
    </section>
  );
};

export const StaySafePanel = () => (
  <section className="panel" aria-labelledby="stay-safe-title">
    <h2 id="stay-safe-title" className="panel-title">Stay safe</h2>
    <ul className="list">
      <li className="list-row">Shield staff will never ask for your password, authenticator codes or passkeys.</li>
      <li className="list-row">Verify safety numbers before sharing anything private.</li>
      <li className="list-row">Anyone can pretend to be someone else, so check in person or on a call.</li>
    </ul>
  </section>
);

export default SafetySettings;
