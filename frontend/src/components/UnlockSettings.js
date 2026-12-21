import React from 'react';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import { useE2EE } from '../contexts/E2EEContext';
import { AUTOLOCK, ChoiceGroup, useSafetySettings } from './SafetySettings';
import './UnlockSettings.css';

/**
 * Settings → Lock. What Shield keeps on this device opens only with the password (set up once, by PasswordSetup), and
 * it locks on every open, so the only choice left is how soon it locks again.
 */
const UnlockSettings = () => {
  const { localMode } = useE2EE();
  const { settings, error, isSaving, save } = useSafetySettings();
  if (!localMode) return null; // an encryption client without local-store modes: nothing to show yet

  return (
    <section className="panel" aria-labelledby="unlock-title">
      <h2 id="unlock-title" className="panel-title">Lock</h2>
      <p className="unlock-status" role="status">
        <FontAwesomeIcon icon="lock" aria-hidden="true" />
        <span>Messages on this device open only with your password.</span>
      </p>
      {settings && (
        <>
          <ChoiceGroup name="autolock" legend="Auto-lock" options={AUTOLOCK} value={settings.autolock_minutes}
            onChange={save('autolock_minutes')} disabled={isSaving} />
          <p className="form-text">Locks Shield after this long without use. Unlock with your password.</p>
        </>
      )}
      {error && <p className="form-error" role="alert">{error}</p>}
    </section>
  );
};

export default UnlockSettings;
