import React, { useEffect, useRef, useState } from 'react';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import { needsCaution } from '../e2ee/caution';
import Avatar from './Avatar';
import { endsRun, isMenuKey, messageLabel, nextIndex, startsRun } from './messageRuns';
import usePressToOpen from './usePressToOpen';
import Sheet from './Sheet';
import MediaBubble from './MediaBubble';
import FileBubble from './FileBubble';

const formatTime = (timestamp) => {
  if (!timestamp) return '';
  return new Date(timestamp).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
};

const formatDate = (timestamp) => {
  if (!timestamp) return 'Unknown';
  const date = new Date(timestamp);
  const today = new Date();
  const yesterday = new Date(today);
  yesterday.setDate(yesterday.getDate() - 1);
  if (date.toDateString() === today.toDateString()) return 'Today';
  if (date.toDateString() === yesterday.toDateString()) return 'Yesterday';
  return date.toLocaleDateString();
};

const groupMessagesByDate = (messages) => messages.reduce((groups, message) => {
  const date = formatDate(message.timestamp);
  return { ...groups, [date]: [...(groups[date] || []), message] };
}, {});

const prefersReducedMotion = () => window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
const NEAR_BOTTOM_PX = 120; // closer than this to the newest message counts as reading it

// Explicit direction overrides and isolates (U+202A-202E, U+2066-2069) let text masquerade as something else, e.g.
// a filename or a name read backwards. Unicode itself discourages them; message text never needs them.
const BIDI_CONTROLS = /[\u202A-\u202E\u2066-\u2069]/g;
const clean = (text) => String(text ?? '').replace(BIDI_CONTROLS, '');

/**
 * Membership changes, written by this browser from the chat's encryption group (never from message text).
 * Deliberately not a bubble: no message anyone sends can look like one of these.
 */
const SystemEvent = ({ message, onSafetyNumber }) => {
  const newDevice = (message.events ?? []).find((e) => e.kind === 'new-device');
  return (
    <div className="message-system" role="status">
      <FontAwesomeIcon icon="shield-alt" aria-hidden="true" />
      <span>{clean(message.text)}</span>
      {newDevice && onSafetyNumber && (
        <button type="button" className="btn-link" onClick={() => onSafetyNumber(newDevice.userId)}>View safety number</button>
      )}
      <span className="message-time">{formatTime(message.timestamp)}</span>
    </div>
  );
};

// The first line of every chat says what the server can and can't see (wording approved by the security team)
const NOTICES = {
  e2ee: ['End-to-end encrypted.', 'Only members’ devices can read these messages — not Shield’s server.',
    'The server still sees who’s in the chat and who sends a message when, but never what it says.'],
  older: ['Not end-to-end encrypted.', 'This is an older chat. Shield’s server can read its messages, and it sees '
    + 'who’s in the chat and when each message was sent.'],
};

// A chat's encryption state as one short pill, as messaging apps show it; the full notice is one tap away.
// The unencrypted one never looks like the encrypted one: warning colour and a warning sign, never the lock.
const EncryptionPill = ({ kind }) => {
  const [isOpen, setIsOpen] = useState(false);
  const isE2ee = kind === 'e2ee';
  return (
    <>
      <button type="button" className={`message-notice-pill${isE2ee ? '' : ' is-warning'}`} onClick={() => setIsOpen(true)}
        aria-label={`${isE2ee ? 'End-to-end encrypted' : 'Not end-to-end encrypted'}. Details`}>
        <FontAwesomeIcon icon={isE2ee ? 'lock' : 'exclamation-triangle'} aria-hidden="true" />
        <span>{isE2ee ? 'End-to-end encrypted' : 'Not end-to-end encrypted'}</span>
        <FontAwesomeIcon icon="chevron-right" className="message-notice-pill-chevron" aria-hidden="true" />
      </button>
      {isOpen && (
        <Sheet title={isE2ee ? 'End-to-end encrypted' : 'Not end-to-end encrypted'} onClose={() => setIsOpen(false)}>
          <EncryptionNotice kind={kind} />
        </Sheet>
      )}
    </>
  );
};

const EncryptionNotice = ({ kind }) => (
  <div className={`message-notice message-notice-${kind}`} role="note">
    {kind === 'e2ee' && <FontAwesomeIcon icon="lock" aria-hidden="true" />}
    <p>
      <strong>{NOTICES[kind][0]}</strong> {NOTICES[kind][1]}
      {NOTICES[kind][2] && <> <span className="message-notice-muted">{NOTICES[kind][2]}</span></>}
    </p>
  </div>
);

const DELETED_TEXT = {
  own: 'You deleted this message',
  owner: 'This message was deleted by the chat owner',
  author: 'This message was deleted',
};
const deletedText = (message) => (message.own ? DELETED_TEXT.own : DELETED_TEXT[message.deletedBy] ?? DELETED_TEXT.author);

// Under messages that ask for codes, passwords, keys or money, or claim to be Shield (checked in this browser only)
const Caution = () => (
  <p className="message-caution" role="note">
    <FontAwesomeIcon icon="exclamation-triangle" aria-hidden="true" />
    <span>Be careful. Shield never asks for your password, codes or passkeys, and never contacts you in a chat. Don’t
      send codes or money to anyone you haven’t verified.</span>
  </p>
);

const MessageBody = ({ message, showsSender, isRevealed, onReveal, loadMedia, loadFile }) => {
  if (message.deleted) return <p className="message-text message-deleted"><em>{deletedText(message)}</em></p>;
  if (message.blocked && !isRevealed) {
    return (
      <p className="message-text message-deleted">
        <em>Message from someone you blocked</em>{' '}
        <button type="button" className="btn-link" onClick={onReveal}>Show</button>
      </p>
    );
  }
  return (
    <>
      {/* <bdi> and dir="auto" keep right-to-left text from reordering the name, text or time */}
      {showsSender && <p className="message-sender"><bdi>{clean(message.sender)}</bdi></p>}
      {message.media && loadMedia && <MediaBubble media={message.media} load={loadMedia(message.id)} />}
      {message.file && loadFile && <FileBubble file={message.file} load={loadFile(message.id)} isOwn={message.own} />}
      {message.text && <p className="message-text" dir="auto">{clean(message.text)}</p>}
    </>
  );
};

/**
 * messages: [{ id, text, timestamp, sender, senderId, own, system, events?, deleted?, deletedBy?, expiresAt?,
 * blocked?, media?, file? }] sorted by id. onOptions(message, element, point) opens a message's menu (element: where focus returns;
 * point: where a mouse right-click happened, for a menu at the pointer).
 * isDirect: a chat between two friends (no sender names or patterns). notice: 'e2ee' | 'older' | null, the first line.
 * onSafetyNumber(userId): opens that person's safety number, offered after "signed in on a new device".
 * loadMedia(messageId) → () => Promise<{ bytes, mime } | { gone } | null>: a photo message's picture, decrypted on this device.
 * loadFile(messageId) → () => Promise<{ bytes, name } | { gone } | null>: a file message's contents, to save.
 * newAfterId: the newest message read on this device when the chat opened; a "New messages" line goes above the
 * first later message from someone else, and the chat opens there.
 */
const MessageList = ({
  messages, onOptions, empty, isDirect = false, notice = null, onSafetyNumber, newAfterId = null, loadMedia, loadFile,
}) => {
  const endRef = useRef(null);
  const items = useRef(new Map()); // message id -> element, for keyboard moves
  const [revealed, setRevealed] = useState([]); // blocked senders' messages the reader chose to show
  const [activeId, setActiveId] = useState(null); // the one message in the tab order (roving tabindex)
  const open = (message, element, point) => onOptions && !message.deleted && onOptions(message, element, point);
  const pressProps = usePressToOpen(open);

  // Someone reading older messages isn't pulled down when a new one arrives: it's counted on a "jump to latest"
  // button instead. Their own message, the first load, or being near the bottom still scroll to the newest.
  const scrollerRef = useRef(null);
  const isAwayRef = useRef(false);
  const shownCount = useRef(0);
  const [isAway, setIsAway] = useState(false);
  const [unseen, setUnseen] = useState(0);
  // Scroll the history itself: scrollIntoView would also scroll every pane around it (the chat list beside it,
  // the page), pushing the room's own header out of view
  const jumpToLatest = (behavior = prefersReducedMotion() ? 'auto' : 'smooth') => {
    const el = scrollerRef.current;
    el?.scrollTo({ top: el.scrollHeight, behavior });
    setUnseen(0);
  };
  const onScroll = () => {
    const el = scrollerRef.current;
    const away = el.scrollHeight - el.scrollTop - el.clientHeight > NEAR_BOTTOM_PX;
    isAwayRef.current = away;
    setIsAway(away);
    if (!away) setUnseen(0);
  };
  // The first unread message from someone else (never on a first visit: then nothing was read before)
  const firstNewId = newAfterId > 0 ? messages.find((m) => m.id > newAfterId && !m.own && !m.system)?.id : undefined;
  const dividerRef = useRef(null);
  const hasJumpedToNew = useRef(false);
  useEffect(() => {
    if (hasJumpedToNew.current || !dividerRef.current || !scrollerRef.current) return;
    hasJumpedToNew.current = true;
    scrollerRef.current.scrollTop = Math.max(0, dividerRef.current.offsetTop - scrollerRef.current.clientHeight / 3);
  }, [firstNewId]);

  useEffect(() => {
    const added = messages.slice(shownCount.current);
    const isFirstLoad = shownCount.current === 0;
    shownCount.current = messages.length;
    if (!added.length) return;
    if (isFirstLoad) { if (!dividerRef.current) jumpToLatest('auto'); } // with unread, the chat opens at the line
    else if (!isAwayRef.current || added.some((m) => m.own)) jumpToLatest();
    else setUnseen((n) => n + added.filter((m) => !m.system).length);
  }, [messages.length]); // eslint-disable-line react-hooks/exhaustive-deps -- only when messages arrive, not on every poll

  const focusable = messages.filter((m) => !m.system);
  const current = focusable.some((m) => m.id === activeId) ? activeId : focusable[focusable.length - 1]?.id;

  const onKeyDown = (message) => (e) => {
    if (isMenuKey(e)) {
      e.preventDefault();
      open(message, e.currentTarget);
      return;
    }
    const index = nextIndex(e.key, focusable.findIndex((m) => m.id === message.id), focusable.length);
    if (index === null) return;
    e.preventDefault();
    items.current.get(focusable[index].id)?.focus();
  };

  const renderMessage = (message, prev, next) => {
    const run = startsRun(prev, message);
    // The time shows once, under a run's last bubble; a disappearing message always shows its clock
    const showsTime = endsRun(message, next) || !!message.expiresAt;
    const showsSender = !isDirect && !message.own && run;
    const className = ['message', message.own && 'message-own', !run && 'is-continued'].filter(Boolean).join(' ');
    const isRevealed = revealed.includes(message.id);
    const showsText = !message.deleted && (!message.blocked || isRevealed);
    const time = formatTime(message.timestamp);
    const isPhoto = !!message.media && !!loadMedia && !message.deleted && !(message.blocked && !isRevealed);
    return (
      <div
        key={message.id}
        ref={(el) => (el ? items.current.set(message.id, el) : items.current.delete(message.id))}
        className={className}
        role="group"
        aria-label={messageLabel({ ...message, blocked: message.blocked && !isRevealed }, time)}
        tabIndex={message.id === current ? 0 : -1}
        onFocus={() => setActiveId(message.id)}
        onKeyDown={onKeyDown(message)}
        {...pressProps(message)}
      >
        {/* The pattern sits by a run's last bubble, next to its time (as in iMessage and Signal); the name tops it */}
        {!isDirect && !message.own && endsRun(message, next) && (
          <Avatar seed={`user:${message.senderId}`} label={message.sender} className="message-avatar" />
        )}
        {/* A photo is its own bubble: no frame around it, the time over its corner */}
        <div className={`message-bubble${isPhoto ? ' is-photo' : ''}`} title={showsTime ? undefined : time}>
          <MessageBody message={message} showsSender={showsSender} isRevealed={isRevealed} loadMedia={loadMedia} loadFile={loadFile}
            onReveal={() => setRevealed((prev) => [...prev, message.id])} />
          {showsTime && (
            <span className="message-time">
              {message.expiresAt && (
                <>
                  <FontAwesomeIcon icon="clock" aria-hidden="true" />
                  <span className="visually-hidden">Disappearing message. </span>
                </>
              )}
              {time}
            </span>
          )}
          {showsText && !message.own && needsCaution(message.text) && <Caution />}
        </div>
        {onOptions && !message.deleted && (
          <button type="button" className="btn-icon message-actions" aria-haspopup="menu" aria-label="Message actions"
            tabIndex={message.id === current ? 0 : -1} onClick={(e) => open(message, e.currentTarget.closest('.message'))}>
            <FontAwesomeIcon icon="ellipsis-h" aria-hidden="true" />
          </button>
        )}
      </div>
    );
  };

  return (
    <>
      {/* An older chat's warning sits above the history, never inside it: opening at the newest message can't hide it */}
      {notice === 'older' && <EncryptionPill kind="older" />}
      <div className="room-messages" role="log" aria-live="polite" aria-label="Messages" ref={scrollerRef} onScroll={onScroll}>
        {notice === 'e2ee' && <EncryptionPill kind="e2ee" />}
        {messages.length === 0 ? empty : Object.entries(groupMessagesByDate(messages)).map(([date, msgs]) => (
          <section key={date} className="message-group" aria-label={date}>
            <p className="message-date">{date}</p>
            {msgs.map((message, index) => (
            <React.Fragment key={message.id}>
              {message.id === firstNewId && (
                <p className="message-new-divider" role="separator" ref={dividerRef}><span>New messages</span></p>
              )}
              {message.system
                ? <SystemEvent message={message} onSafetyNumber={onSafetyNumber} />
                : renderMessage(message, msgs[index - 1], msgs[index + 1])}
            </React.Fragment>
          ))}
          </section>
        ))}
        <div ref={endRef} />
        {isAway && (
          <button type="button" className="room-jump glass" onClick={() => jumpToLatest()}
            aria-label={unseen ? `Jump to latest, ${unseen} new` : 'Jump to latest'}>
            <FontAwesomeIcon icon="arrow-down" aria-hidden="true" />
            {unseen > 0 && <span className="room-jump-count" aria-hidden="true">{unseen > 99 ? '99+' : unseen}</span>}
          </button>
        )}
      </div>
    </>
  );
};

export default MessageList;
