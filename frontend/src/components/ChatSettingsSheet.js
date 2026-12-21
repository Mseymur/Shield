import React, { useEffect, useState } from 'react';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import Sheet from './Sheet';
import Avatar from './Avatar';
import { VerificationMark } from './MembersSheet';
import ConfirmDialog from './ConfirmDialog';
import { TIMER_CHOICES, timerLabel } from '../e2ee/records';
import './ChatSettings.css';

export const TIMER_TEXT = 'Anyone in this chat can change this. New messages disappear for everyone after this time, on every '
  + 'device and on Shield’s server. People can still take screenshots or copy messages before they go.';
const KEEP_TEXT = 'Off: this device forgets this chat’s messages when you close it. Other people’s devices decide for themselves.';
const CLEAR_TEXT = 'Deletes this chat’s messages from this device only. Other members keep theirs.';
const SAVE_ERROR = 'Couldn’t save that setting. Try again.';

/**
 * Chat info, opened from the room header. An older chat (isEncrypted false) shows only its members and leave / delete.
 * Device-only choices (keep, clear) say so. hero: { avatar, name, subtitle } shown first. members: listed inline (the
 * first few), each opening the members sheet where safety numbers are.
 * onTimer: the room's existing timer handler. actions: [{ label, icon, onClick, danger }] for leave / delete.
 */
const MEMBERS_SHOWN = 6; // the rest are in the members sheet

const ChatSettingsSheet = ({
  client, chatId, timer, onTimer, onSafetyNumbers, onInvite, isDirect = false, isEncrypted = true, hero = null, onCleared,
  actions = [], members = [], isMe = () => false, onMembers, rule = null, isPinned = false, onPin, requestCount = 0, onRequests,
  onClearForEveryone, isOwner = false, verification = {}, onClose,
}) => {
  const shownMembers = members.slice(0, MEMBERS_SHOWN);
  const [keep, setKeep] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [confirmClear, setConfirmClear] = useState(false);
  const [showTimer, setShowTimer] = useState(false); // the timer's choices, on their own screen
  // Device-only settings arrive with the client's per-chat settings; until then the section stays hidden
  const hasDeviceSettings = isEncrypted && typeof client?.chatSettings === 'function';

  useEffect(() => {
    if (!hasDeviceSettings) return undefined;
    let ignore = false;
    client.chatSettings(chatId)
      .then((settings) => { if (!ignore) setKeep(settings.keepOnDevice !== false); })
      .catch((loadError) => {
        console.error('Couldn’t read chat settings:', loadError);
        if (!ignore) setError('Couldn’t load this chat’s settings.');
      });
    return () => { ignore = true; };
  }, [client, chatId, hasDeviceSettings]);

  const toggleKeep = async () => {
    const next = !keep;
    setBusy(true); setError('');
    try {
      await client.setKeepOnDevice(chatId, next);
      setKeep(next);
    } catch (saveError) {
      console.error('Couldn’t change keep-on-device:', saveError);
      setError(SAVE_ERROR);
    }
    setBusy(false);
  };

  // For everyone: what you may delete (yours, or everything as the owner) leaves every device; the rest leaves this one
  const clearHistory = async (scope) => {
    setBusy(true); setError('');
    try {
      // For everyone, the one instruction also clears this device; for me, only this device
      if (scope === 'everyone') await onClearForEveryone();
      else await client.clearHistory(chatId);
      setConfirmClear(false);
      onCleared?.();
    } catch (clearError) {
      console.error('Couldn’t clear history:', clearError);
      setError('Couldn’t clear this chat’s history. Try again.');
      setConfirmClear(false);
    }
    setBusy(false);
  };

  // Two ways to clear, as messaging apps offer: for everyone first (what people here usually want), then just for me
  if (confirmClear === true) {
    return (
      <Sheet key="clear" title="Clear chat history?" onClose={() => setConfirmClear(false)}
        onBack={() => setConfirmClear(false)} backLabel="Chat info">
        {/* Two plain buttons, not a menu list: "for everyone" is the filled one, the choice most people want here */}
        <div className="sheet-actions sheet-actions-stack clear-choices">
          {onClearForEveryone && (
            <button type="button" className="btn btn-danger" onClick={() => setConfirmClear('everyone')} autoFocus>
              <FontAwesomeIcon icon="trash-alt" aria-hidden="true" /> Delete for everyone
            </button>
          )}
          <button type="button" className="btn btn-secondary" onClick={() => setConfirmClear('me')}>Delete for me</button>
        </div>
      </Sheet>
    );
  }
  if (confirmClear) {
    const forEveryone = confirmClear === 'everyone';
    return (
      <ConfirmDialog
        danger
        busy={busy}
        title={forEveryone ? 'Delete for everyone?' : 'Delete for me?'}
        body={forEveryone
          ? `${isOwner ? 'Deletes every message in this chat from everyone’s devices.' : 'Deletes your messages from everyone’s devices and clears the rest from this one.'} Anyone who already saw or copied a message keeps it.`
          : CLEAR_TEXT}
        confirmLabel={forEveryone ? 'Delete for everyone' : 'Delete for me'}
        onConfirm={() => clearHistory(confirmClear)}
        onCancel={() => setConfirmClear(true)}
      />
    );
  }

  if (showTimer) {
    return (
      <Sheet key="timer" title="Disappearing messages" onClose={onClose} onBack={() => setShowTimer(false)} backLabel="Chat info">
        <fieldset className="choice-group">
          <legend className="visually-hidden">Disappearing messages</legend>
          <div className="choices choices-row">
            {TIMER_CHOICES.map((seconds) => (
              <label key={seconds} className="choice">
                <input type="radio" name="disappearing" value={seconds} checked={timer === seconds}
                  onChange={() => { onTimer(seconds); setShowTimer(false); }} />
                <span className="choice-label">{seconds ? timerLabel(seconds) : 'Off'}</span>
              </label>
            ))}
          </div>
        </fieldset>
        <p className="form-text">{TIMER_TEXT}</p>
      </Sheet>
    );
  }

  return (
    <Sheet key="info" title="Chat info" onClose={onClose}>
      {/* Who or what this is first, as a contact page in a messaging app: pattern, name, how it's protected */}
      {hero && (
        <div className="chat-info-hero">
          {hero.avatar}
          <p className="chat-info-name"><bdi>{hero.name}</bdi></p>
          <p className="chat-info-sub">{hero.subtitle}</p>
          {rule && <p className="chat-info-rule">{rule}</p>}
        </div>
      )}

      {/* One short list, as messaging apps' chat info: each row says what it is and, where it has one, its value.
          Explanations live where the choice is made (the timer's screen, the note under "keep" when it's off). */}
      <ul className="settings-list chat-info-list" aria-label="This chat">
        {requestCount > 0 && onRequests && (
          <li>
            <button type="button" className="settings-list-row" onClick={onRequests}>
              <FontAwesomeIcon icon="user-plus" className="settings-list-icon" aria-hidden="true" />
              <span className="settings-list-label">Requests</span>
              <span className="badge badge-accent">{requestCount}</span>
              <FontAwesomeIcon icon="chevron-right" className="settings-list-chevron" aria-hidden="true" />
            </button>
          </li>
        )}
        {onPin && (
          <li>
            <button type="button" className="settings-list-row" onClick={onPin}>
              <FontAwesomeIcon icon="thumbtack" className="settings-list-icon" aria-hidden="true" />
              <span className="settings-list-label">{isPinned ? 'Unpin' : 'Pin to top'}</span>
            </button>
          </li>
        )}
        {isEncrypted && (
          <li>
            <button type="button" className="settings-list-row" onClick={() => setShowTimer(true)}>
              <FontAwesomeIcon icon="clock" className="settings-list-icon" aria-hidden="true" />
              <span className="settings-list-label">Disappearing messages</span>
              <span className="settings-list-value">{timer ? timerLabel(timer) : 'Off'}</span>
              <FontAwesomeIcon icon="chevron-right" className="settings-list-chevron" aria-hidden="true" />
            </button>
          </li>
        )}
        {hasDeviceSettings && (
          <li>
            <label className="settings-list-row">
              <FontAwesomeIcon icon="mobile-alt" className="settings-list-icon" aria-hidden="true" />
              <span className="settings-list-label">Keep messages on this device</span>
              <span className="settings-switch">
                <input type="checkbox" role="switch" checked={keep ?? true} disabled={keep === null || busy} onChange={toggleKeep}
                  aria-describedby={keep === false ? 'chat-info-keep-note' : undefined} />
              </span>
            </label>
          </li>
        )}
        {hasDeviceSettings && (
          <li>
            <button type="button" className="settings-list-row is-danger" onClick={() => setConfirmClear(true)} disabled={busy}>
              <FontAwesomeIcon icon="trash-alt" className="settings-list-icon" aria-hidden="true" />
              <span className="settings-list-label">Clear chat history</span>
            </button>
          </li>
        )}
      </ul>
      {keep === false && <p id="chat-info-keep-note" className="form-text chat-info-note">{KEEP_TEXT}</p>}

      {/* Who's in it, listed here as messaging apps' group info does; safety numbers are one tap further */}
      {!isDirect && shownMembers.length > 0 && (
        <section className="settings-group" aria-labelledby="chat-info-members">
          <h3 id="chat-info-members" className="list-caption">
            {members.length} {members.length === 1 ? 'member' : 'members'}
          </h3>
          <ul className="settings-list chat-info-list">
            {shownMembers.map((member) => {
              const row = (
                <>
                  <Avatar seed={`user:${member.id}`} variant={member.pattern_variant} label={member.username}
                    className="chat-info-member-avatar" />
                  <span className="settings-list-label"><bdi>{member.username}</bdi></span>
                  {member.is_owner && <span className="badge">Owner</span>}
                  {isMe(member) && <span className="badge badge-accent">You</span>}
                  {isEncrypted && !isMe(member) && <VerificationMark state={verification[member.id]} />}
                </>
              );
              return (
                <li key={member.id}>
                  {/* Every member opens the members sheet: block, remove (owners) and, when encrypted, safety numbers */}
                  <button type="button" className="settings-list-row" onClick={() => (onMembers ? onMembers(member.id) : onSafetyNumbers())}>{row}</button>
                </li>
              );
            })}
          </ul>
        </section>
      )}

      {/* The same grouped rows as Account and Friends; only when there's something in it */}
      {(isDirect || members.length > MEMBERS_SHOWN || onInvite) && (
      <ul className="settings-list chat-info-list" aria-label="People">
        {(isDirect || members.length > MEMBERS_SHOWN) && (
        <li>
          <button type="button" className="settings-list-row" onClick={onSafetyNumbers}>
            <FontAwesomeIcon icon={isDirect ? 'user-lock' : 'users'} className="settings-list-icon" aria-hidden="true" />
            <span className="settings-list-label">
              {!isEncrypted ? 'Members' : isDirect ? 'Safety number' : 'Members and safety numbers'}
            </span>
            <FontAwesomeIcon icon="chevron-right" className="settings-list-chevron" aria-hidden="true" />
          </button>
        </li>
        )}
        {onInvite && (
          <li>
            <button type="button" className="settings-list-row" onClick={onInvite}>
              <FontAwesomeIcon icon="user-plus" className="settings-list-icon" aria-hidden="true" />
              <span className="settings-list-label">Invite people</span>
              <FontAwesomeIcon icon="chevron-right" className="settings-list-chevron" aria-hidden="true" />
            </button>
          </li>
        )}
      </ul>
      )}
      {actions.length > 0 && (
        <ul className="settings-list chat-info-list">
          {actions.map((action) => (
            <li key={action.label}>
              <button type="button" className={`settings-list-row${action.danger ? ' is-danger' : ''}`} onClick={action.onClick}>
                <FontAwesomeIcon icon={action.icon} className="settings-list-icon" aria-hidden="true" />
                <span className="settings-list-label">{action.label}</span>
              </button>
            </li>
          ))}
        </ul>
      )}

      {error && <p className="form-error" role="alert">{error}</p>}
    </Sheet>
  );
};

export default ChatSettingsSheet;
