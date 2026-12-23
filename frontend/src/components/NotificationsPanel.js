import React, { useState } from 'react';
import { BLOCKED, ON, UNSUPPORTED, turnOff, turnOn, useNotifyState } from '../notify';

const EXPLAIN = {
  [BLOCKED]: 'Notifications for Shield are blocked on this device. Allow them in your browser’s or computer’s settings, then come back.',
  [UNSUPPORTED]: 'This browser can’t show Shield’s notifications. They work in a browser on a computer and in the desktop app.',
};

// Saved on this device only (notify.js); the server isn't told
const NotificationsPanel = () => {
  const state = useNotifyState();
  const [failed, setFailed] = useState(null); // found out only by trying: permission given, but none can be shown
  const [isBusy, setIsBusy] = useState(false);
  const isOn = state === ON;
  const problem = EXPLAIN[failed ?? state];

  const toggle = async () => {
    if (isOn) {
      turnOff();
      return;
    }
    setIsBusy(true);
    const result = await turnOn();
    setIsBusy(false);
    setFailed(result === UNSUPPORTED ? result : null);
  };

  return (
    <section className="panel" aria-labelledby="notifications-title">
      <h2 id="notifications-title" className="panel-title">Notifications</h2>
      {isOn && <p><span className="badge badge-success">On</span></p>}
      <p className="account-muted">
        Tells you “New message” while Shield is open in the background, never who wrote or what. Nothing while Shield is
        closed or locked, so a short auto-lock (Account, Lock) also means fewer notifications.
      </p>
      {problem ? <p className="form-text" role="status">{problem}</p> : (
        <button type="button" className={`btn ${isOn ? 'btn-secondary' : 'btn-primary'}`} onClick={toggle} disabled={isBusy}>
          {isOn ? 'Turn off' : 'Turn on'}
        </button>
      )}
      <p className="form-text">
        {isOn && 'Nothing appeared just now? Allow Shield in your computer’s notification settings. '}
        Saved on this device only.
      </p>
    </section>
  );
};

export default NotificationsPanel;
