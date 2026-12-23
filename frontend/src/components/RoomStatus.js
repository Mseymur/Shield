import React from 'react';
import PasswordUnlock from './PasswordUnlock';

export const Spinner = ({ label }) => (
  <div className="room-loading" role="status">
    <div className="spinner" aria-hidden="true" />
    <span className="visually-hidden">{label}</span>
  </div>
);

export const RoomNotice = ({ title, children }) => (
  <div className="room-messages">
    <div className="empty-state room-empty" role="status">
      <h2>{title}</h2>
      {children}
    </div>
  </div>
);

// The person named in an account-key refusal (e2ee/mls.js assertAccountKeys), or null for any other breakage
export const accountKeyName = (reason) => {
  const match = /^(.+?)’s account key /.exec(reason || '') || /^Two account keys for (.+)$/.exec(reason || '');
  return match ? match[1] : null;
};

/** What to say in place of the messages while this device can't show them; null when it can. A function, not a component,
 *  so the room knows whether to draw the messages. */
export function roomStatusNotice({
  isE2ee, isDowngraded, isReady, status, replacedBy, brokenBy, error, onRetry, needsPassword, onRejoin,
}) {
  if (isDowngraded) {
    return (
      <RoomNotice title="Encryption warning">
        <p>Shield’s server now says this chat isn’t end-to-end encrypted, but this browser holds its encryption keys.</p>
        <p>To protect you, sending is turned off here. Nothing was sent without encryption.</p>
      </RoomNotice>
    );
  }
  if (isE2ee && error) {
    return (
      <RoomNotice title="Encrypted chats are unavailable">
        <p>{error}</p>
        {onRetry && <button type="button" className="btn btn-secondary" onClick={onRetry}>Try again</button>}
      </RoomNotice>
    );
  }
  if (isE2ee && (!isReady || status === 'loading')) return <Spinner label="Loading messages" />;
  if (isE2ee && status === 'pending' && needsPassword) {
    return (
      // Signed in without the password here, or the page reloaded before the device signed itself
      <RoomNotice title="Connecting this device">
        <PasswordUnlock />
      </RoomNotice>
    );
  }
  if (isE2ee && status === 'pending') {
    return (
      // Nobody approves anything: the device joins by itself (external commit), or a member's device adds it
      <RoomNotice title="Connecting this device">
        <p>This device joins the chat by itself in a moment. Nobody has to approve it.</p>
        <p>Earlier messages won’t appear here.</p>
      </RoomNotice>
    );
  }
  if (isE2ee && status === 'unconfirmed') {
    return (
      // A friend chat whose redeemer couldn't prove they held one of this device's friend codes (friendship.js)
      <RoomNotice title="Couldn’t confirm this friend">
        <p>This chat says you added each other with a friend code, but this device couldn’t confirm that code was one
          you made. It won’t join the chat.</p>
        <p>If you did give them a code, make a new one on this device and ask them to add you again.</p>
      </RoomNotice>
    );
  }
  if (isE2ee && status === 'replaced') {
    return (
      // This device was replaced while its own sign-in never ended: nobody here switched devices (re-audit N1)
      <RoomNotice title="Another device joined this chat as you">
        <p>Device #{replacedBy ?? '?'} took this device’s place in the chat while you were still signed in
          here. If that wasn’t you, change your password now and remove that device in Account → Devices.</p>
        <button type="button" className="btn btn-secondary"
          onClick={onRejoin}>
          That was me: use this device again
        </button>
      </RoomNotice>
    );
  }
  if (isE2ee && status === 'removed') {
    return (
      // The server still lets us in, so we weren't removed: a device we signed in on later replaced this one
      <RoomNotice title="Rejoining this chat">
        <p>You signed in on another device, which took this one’s place in the chat. It’s rejoining by itself now.</p>
        <p>Messages it already had are kept.</p>
      </RoomNotice>
    );
  }
  if (isE2ee && status === 'broken' && brokenBy) {
    return (
      // No reset offered: it would erase this browser's pins, and a fresh device would then trust the fake one
      <RoomNotice title="This browser can’t read this chat anymore">
        <p>
          <bdi>{brokenBy}</bdi>’s device wasn’t signed by their account, so Shield stopped following this chat on
          this device. That device can’t read your messages.
        </p>
        <p>
          Tell <bdi>{brokenBy}</bdi> outside Shield. Then start a new chat with the people you trust, and compare
          safety numbers there.
        </p>
      </RoomNotice>
    );
  }
  if (isE2ee && status === 'error') {
    return (
      <RoomNotice title="Couldn’t load messages">
        <p>Check your connection. Shield keeps trying in the background.</p>
      </RoomNotice>
    );
  }
  return null;
}
