import React, { useEffect, useState } from 'react';
import { useAuth } from '../contexts/AuthContext';
import { useNotification } from '../contexts/NotificationContext';
import { apiFetch } from '../api';
import { saveOwnPattern } from '../ownPattern';
import Avatar, { PATTERN_VARIANTS } from './Avatar';

const TOO_SOON = 429;

// Pick one of the PATTERN_VARIANTS patterns derived from your own account ID. Changing it is limited to once a
// day, and other members' devices show "<you> changed their pattern" when they next see you.
const PatternPicker = () => {
  const { userId, username } = useAuth();
  const { showSuccess } = useNotification();
  const [current, setCurrent] = useState(null);
  const [chosen, setChosen] = useState(0);
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    let ignore = false;
    apiFetch('/api/account/stored').then(({ ok, data, error: loadError }) => {
      if (ignore) return;
      if (!ok) { setError(loadError); return; }
      const variant = data.account?.pattern_variant ?? 0;
      setCurrent(variant);
      setChosen(variant);
      saveOwnPattern(userId, variant);
    });
    return () => { ignore = true; };
  }, [userId]);

  const save = async () => {
    setSaving(true);
    setError('');
    const { ok, status, data, error: saveError } = await apiFetch('/api/account/pattern', { method: 'POST', json: { variant: chosen } });
    setSaving(false);
    if (!ok) {
      setError(status === TOO_SOON ? 'You can change your pattern once a day. Try again tomorrow.' : saveError);
      return;
    }
    setCurrent(data.pattern_variant);
    saveOwnPattern(userId, data.pattern_variant);
    showSuccess('Pattern changed');
  };

  return (
    <section className="panel" aria-labelledby="pattern-title">
      <h2 id="pattern-title" className="panel-title">Your pattern</h2>
      <p className="form-text">
        People recognise you by this pattern instead of a photo. These six are generated from your account ID. Patterns
        help people recognise you; they don’t prove who you are. Safety numbers do.
      </p>
      <fieldset className="choice-group" disabled={current === null || saving}>
        <legend className="visually-hidden">Choose your pattern</legend>
        <div className="choices pattern-choices">
          {Array.from({ length: PATTERN_VARIANTS }, (_, variant) => (
            <label key={variant} className="choice pattern-choice">
              <input
                type="radio"
                name="pattern"
                aria-label={`Pattern ${variant + 1}${variant === current ? ', current' : ''}`}
                value={variant}
                checked={chosen === variant}
                onChange={() => setChosen(variant)}
              />
              <Avatar seed={`user:${userId}`} variant={variant} label={username} className="avatar-lg" />
              <span className="choice-label">{variant === current ? 'Current' : variant + 1}</span>
            </label>
          ))}
        </div>
      </fieldset>
      {error && <p className="form-error" role="alert">{error}</p>}
      <p className="form-text">Members see a note in their chats when you change it. You can change it once a day.</p>
      <button type="button" className="btn btn-primary" onClick={save} disabled={current === null || saving || chosen === current}>
        {saving ? 'Saving…' : 'Use this pattern'}
      </button>
    </section>
  );
};

export default PatternPicker;
