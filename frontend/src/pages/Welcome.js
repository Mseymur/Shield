import React, { useEffect, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useAuth } from '../contexts/AuthContext';
import { useE2EE } from '../contexts/E2EEContext';
import BackupPanel from '../components/BackupPanel';
import useOwnPattern from '../useOwnPattern';
import { BackupVisual, FriendVisual, PasskeyVisual, PatternVisual, QuorumVisual } from './WelcomeVisuals';
import BrowserStep from '../components/BrowserStep';
import { addPasskey, passkeysAvailable } from '../passkeys';
import './Auth.css';
import './Welcome.css';

// Copy here is the landing page's and the Friends sheet's, so it makes no claim they don't.
const ROOM_STEPS = [
  ['Create a room', 'Name it. The keys to its messages stay on members’ devices.'],
  ['Share its code', 'Send it any way you like. It only lets someone ask, and carries the key to the name.'],
  ['Approve who comes in', 'Groups need every member’s signed yes. Communities, the owner’s. The server can’t add new people.'],
  ['Compare safety numbers', 'Check in person, mark verified. If keys change, you’re warned.'],
];

const Intro = ({ username, seed, variant }) => (
  <>
    <PatternVisual seed={seed} variant={variant} username={username} />
    <h1 tabIndex={-1}>Your account is ready</h1>
    <p>
      {username ? <>Two-factor sign-in is on for <strong>{username}</strong>.</> : 'Two-factor sign-in is on.'}
      {' '}Every sign-in needs your code.
    </p>
    <p>New chats are end-to-end encrypted, so only members’ devices can read them.</p>
    <p className="welcome-muted">The server still sees who’s in the chat and who sends a message when, but never what it says.</p>
  </>
);

const Rooms = () => (
  <>
    <QuorumVisual />
    <h1 tabIndex={-1}>How a room works</h1>
    <p>A code isn’t enough. Someone inside has to let you in.</p>
    <ol className="welcome-list">
      {ROOM_STEPS.map(([title, body]) => <li key={title}><strong>{title}</strong><span>{body}</span></li>)}
    </ol>
  </>
);

const Friends = ({ seed, variant }) => (
  <>
    <FriendVisual seed={seed} variant={variant} />
    <h1 tabIndex={-1}>Add friends with a code</h1>
    <p>
      Make a code and give it to one person you know. Whoever enters it becomes your friend, so share it only with
      them. It works once, for a day.
    </p>
    <p>You’ll find it under Friends.</p>
  </>
);

const Backup = ({ client, onKeyShown }) => {
  const canBackUp = typeof client?.backupStatus === 'function';
  return (
    <>
      <BackupVisual />
      <h1 tabIndex={-1}>Keep your history</h1>
      <p>History lives on your devices. A new device starts empty unless you restore a backup.</p>
      <p>{canBackUp ? 'You can back it up now, or later under Account. It’s optional.' : 'You can back it up later under Account. It’s optional.'}</p>
      {canBackUp && <BackupPanel client={client} onKeyShown={onKeyShown} />}
    </>
  );
};

const PASSKEY_SAVED_MS = 1200; // long enough to read "Passkey saved." before the next step

// Right after sign-up, while the account has no passkey, the server lets one be added without a code
const Passkey = ({ status, error }) => (
  <>
    <PasskeyVisual />
    <h1 tabIndex={-1}>Sign in faster with a passkey?</h1>
    <p>
      Sign in with Face ID, Touch ID or your device’s PIN instead of your password and code. It’s saved in Apple
      Passwords or your password manager.
    </p>
    <p className="welcome-muted">On a new device, Shield still asks for your password once.</p>
    {status === 'busy' && <BrowserStep />}
    {status === 'saved' && <p className="welcome-saved" role="status">Passkey saved.</p>}
    {error && <p className="form-error" role="alert">{error}</p>}
  </>
);

/** After 2FA setup: short steps, each skippable, ending in the chat list. */
const Welcome = () => {
  const { username, userId } = useAuth();
  const variant = useOwnPattern(userId);
  const seed = userId ? `user:${userId}` : 'example:you'; // signed out (a preview): an example pattern
  const { client } = useE2EE();
  const navigate = useNavigate();
  const [step, setStep] = useState(0);
  const [direction, setDirection] = useState('next'); // the new step slides in from the side you're heading to
  const [isShowingKey, setShowingKey] = useState(false);
  const heading = useRef(null);

  // A passkey first where passkeys work; "Not now" is a real choice that just continues
  const [hasPasskeyStep] = useState(() => passkeysAvailable());
  const [passkey, setPasskey] = useState({ status: 'idle', error: '' }); // idle | busy | saved
  const steps = [
    ...(hasPasskeyStep ? [<Passkey status={passkey.status} error={passkey.error} />] : []),
    <Intro username={username} seed={seed} variant={variant} />,
    <Rooms />,
    <Friends seed={seed} variant={variant} />,
    <Backup client={client} onKeyShown={setShowingKey} />,
  ];
  const isLast = step === steps.length - 1;
  const go = (next) => { setDirection(next > step ? 'next' : 'back'); setStep(next); };
  const savePasskey = async () => {
    setPasskey({ status: 'busy', error: '' });
    const result = await addPasskey(null);
    if (result.ok) {
      setPasskey({ status: 'saved', error: '' });
      setTimeout(() => go(1), PASSKEY_SAVED_MS);
    } else {
      // Closing the browser's own sheet is a choice, not an error: stay on the step quietly
      setPasskey({ status: 'idle', error: result.cancelled ? '' : (result.error || 'Couldn’t save a passkey. Try again.') });
    }
  };

  // Each step replaces the last, so move focus to its heading for screen readers and keyboards
  useEffect(() => { if (step > 0) heading.current?.querySelector('h1')?.focus(); }, [step]);

  return (
    <div className="page-narrow auth welcome">
      <div className="welcome-top">
        <p className="welcome-dots" aria-label={`Step ${step + 1} of ${steps.length}`}>
          {steps.map((_, i) => <span key={i} className={i === step ? 'is-current' : undefined} aria-hidden="true" />)}
        </p>
        {!isLast && <Link to="/chat" className="btn btn-quiet btn-sm welcome-skip">Skip</Link>}
      </div>

      <div className={`welcome-step from-${direction}`} key={step} ref={heading}>
        {steps[step]}
      </div>

      {hasPasskeyStep && step === 0 && (
        <div className="welcome-actions welcome-actions-stack">
          <button type="button" className="btn btn-primary" onClick={savePasskey} disabled={passkey.status !== 'idle'}>
            {passkey.error ? 'Try again' : 'Add a passkey'}
          </button>
          <button type="button" className="btn btn-quiet" onClick={() => go(1)} disabled={passkey.status === 'busy'}>Not now</button>
          <p className="form-text">You can add one later in Account.</p>
        </div>
      )}
      {!isShowingKey && !(hasPasskeyStep && step === 0) && (
        <div className="welcome-actions">
          {step > 0 && <button type="button" className="btn btn-secondary" onClick={() => go(step - 1)}>Back</button>}
          {isLast
            ? <button type="button" className="btn btn-primary" onClick={() => navigate('/chat')}>Done</button>
            : <button type="button" className="btn btn-primary" onClick={() => go(step + 1)}>Next</button>}
        </div>
      )}
    </div>
  );
};

export default Welcome;
