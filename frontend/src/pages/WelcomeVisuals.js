import React, { useEffect, useState } from 'react';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import Avatar, { patternCells } from '../components/Avatar';

// One small picture per onboarding step. Decorative: the step's text says everything, so screen readers skip these.
// Every string here is the landing page's, word for word.

const reducedMotion = () => window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
const CENTRE = 3;
const DOT_DELAY_MS = 45;
const QUORUM = 3;
const QUORUM_STEP_MS = 620;
const EXAMPLE_CODE = '7K2M-Q9XD-4RTB-HP3W';
const KEY_GROUPS = 6;

const Stage = ({ children, className = '' }) => (
  <div className={`welcome-stage ${className}`.trim()} aria-hidden="true">{children}</div>
);

/** Your pattern draws itself in, from the middle column outwards. */
export const PatternVisual = ({ seed, variant, username }) => (
  <Stage>
    <svg className="welcome-pattern" viewBox="0.2 0.2 8.6 8.6">
      {patternCells(seed, variant).map(([x, y]) => (
        <circle key={`${x}-${y}`} cx={x + 1.5} cy={y + 1.5} r="0.38"
          style={{ '--d': `${(Math.abs(x - CENTRE) * 2 + y) * DOT_DELAY_MS}ms` }} />
      ))}
    </svg>
    {username && <span className="welcome-name">{username}</span>}
  </Stage>
);

/** As on the landing page: each member says yes in turn, then the newcomer joins. */
export const QuorumVisual = () => {
  const [approved, setApproved] = useState(() => (reducedMotion() ? QUORUM : 0));
  const joined = approved > QUORUM;

  useEffect(() => {
    if (reducedMotion()) { setApproved(QUORUM + 1); return undefined; }
    const timers = Array.from({ length: QUORUM + 1 }, (_, i) => setTimeout(() => setApproved(i + 1), QUORUM_STEP_MS * (i + 1)));
    return () => timers.forEach(clearTimeout);
  }, []);

  return (
    <Stage className="welcome-quorum">
      <div className="welcome-q-row">
        {Array.from({ length: QUORUM }, (_, i) => <i key={i} className={`welcome-q-dot${i < approved ? ' is-yes' : ''}`} />)}
        <i className={`welcome-q-new${joined ? ' is-in' : ''}`} />
      </div>
      <span className="welcome-q-count">
        {joined ? 'everyone said yes · joined' : `${Math.min(approved, QUORUM)} of ${QUORUM} approved`}
      </span>
    </Stage>
  );
};

/** A code goes from you to one person, and they're connected. */
export const FriendVisual = ({ seed, variant }) => (
  <Stage className="welcome-friend">
    <div className="welcome-friend-row">
      <Avatar seed={seed} variant={variant} className="welcome-friend-you" />
      <span className="welcome-friend-line"><span className="welcome-friend-code mono">{EXAMPLE_CODE}</span></span>
      <Avatar seed="example:friend" className="welcome-friend-them" />
    </div>
    <span className="welcome-note">illustration, not a real code</span>
  </Stage>
);

/** A passkey: one key, arriving. */
export const PasskeyVisual = () => (
  <Stage className="welcome-key">
    <span className="welcome-key-lock"><FontAwesomeIcon icon="key" /></span>
  </Stage>
);

/** The recovery key's groups appear, then the backup locks. */
export const BackupVisual = () => (
  <Stage className="welcome-key">
    <div className="welcome-key-groups">
      {Array.from({ length: KEY_GROUPS }, (_, i) => <span key={i} style={{ '--i': i }}>••••</span>)}
    </div>
    <span className="welcome-key-lock"><FontAwesomeIcon icon="lock" /></span>
  </Stage>
);
