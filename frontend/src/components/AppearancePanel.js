import React, { useEffect, useState } from 'react';
import { readAppearance, saveAppearance, onAppearanceChange } from '../appearance';

const THEMES = [
  { value: 'dark', label: 'Dark' },
  { value: 'light', label: 'Light' },
  { value: 'system', label: 'Match system' }
];

// Saved in this browser only; nothing is sent to Shield's server.
const AppearancePanel = () => {
  const [appearance, setAppearance] = useState(readAppearance);
  useEffect(() => onAppearanceChange(setAppearance), []);

  const choose = (key) => (e) => setAppearance(saveAppearance({ [key]: e.target.value }));

  return (
    <section className="panel" aria-labelledby="appearance-title">
      <h2 id="appearance-title" className="panel-title">Appearance</h2>
      <fieldset className="choice-group">
        <legend className="form-label">Theme</legend>
        <div className="choices choices-row">
          {THEMES.map((theme) => (
            <label key={theme.value} className="choice">
              <input type="radio" name="appearance-theme" value={theme.value} checked={appearance.theme === theme.value} onChange={choose('theme')} />
              <span className="choice-label">{theme.label}</span>
            </label>
          ))}
        </div>
      </fieldset>
      <p className="form-text">Saved on this device only.</p>
    </section>
  );
};

export default AppearancePanel;
