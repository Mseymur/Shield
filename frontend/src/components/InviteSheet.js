import React, { useState } from 'react';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import Sheet from './Sheet';
import { useNotification } from '../contexts/NotificationContext';
import { copyText } from '../copyText';
import { joinCodeWithKey } from '../e2ee/chatName';

const COPIED_MS = 2000;

// The part after the dot is the name key: shown quieter, so the part the server knows stands out
const JoinCode = ({ code }) => {
  const dot = code.indexOf('.');
  if (dot < 0) return <span>{code}</span>;
  return <span>{code.slice(0, dot)}<span className="code-key">{code.slice(dot)}</span></span>;
};

/** The join code to give people, with the chat's name key where this device holds it. */
const InviteSheet = ({ joinCode, nameKey, isE2ee, onClose, onBack }) => {
  const { showError, showSuccess } = useNotification();
  const [isCopied, setIsCopied] = useState(false);
  const code = joinCodeWithKey(joinCode, nameKey);

  const handleCopyCode = async () => {
    try {
      await copyText(code);
      setIsCopied(true);
      setTimeout(() => setIsCopied(false), COPIED_MS);
      showSuccess('Join code copied');
    } catch (error) {
      console.error('Copy failed:', error);
      showError('Couldn’t copy the join code. Select it and copy it instead.');
    }
  };

  return (
    <Sheet title="Invite people" onClose={onClose} onBack={onBack} backLabel="Chat info">
      <div className="form-group">
        <p className="form-label">Join code</p>
        <div className="code-display">
          <JoinCode code={code} />
          <button type="button" className="btn-icon" onClick={handleCopyCode} aria-label="Copy join code">
            <FontAwesomeIcon icon={isCopied ? 'check' : 'copy'} aria-hidden="true" />
          </button>
        </div>
      </div>
      <p className="form-text">
        {isE2ee
          ? `Only share this code with people you trust. A member approves each person before they can read anything.${
            nameKey ? ' The part after the dot unlocks the chat’s name; Shield’s server never sees it.'
              : ' This device doesn’t hold the chat’s name key, so people who join with this code won’t see its name.'}`
          : 'Only share this code with people you trust. Anyone with it can join.'}
      </p>
    </Sheet>
  );
};

export default InviteSheet;
