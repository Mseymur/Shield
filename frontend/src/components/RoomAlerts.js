import React from 'react';

/** Above the messages: safety numbers that changed, patterns that changed, and new people to verify. */
const RoomAlerts = ({ changedContacts, patternChanges, newcomers, onVerify, onDismissNewcomers }) => (
  <>
    {changedContacts.length > 0 && (
      <p className="room-legacy-note room-security-alert" role="alert">
        {changedContacts.map((member) => member.username).join(', ')}
        {changedContacts.length === 1 ? '’s safety number has' : '’ safety numbers have'} changed since you
        verified. Compare again in Members before sharing anything sensitive.
      </p>
    )}
    {patternChanges.length > 0 && (
      <p className="room-legacy-note room-pattern-note" role="status">
        {patternChanges.map((member) => member.username).join(' and ')} changed
        {patternChanges.length === 1 ? ' their pattern' : ' their patterns'}. Patterns help you recognise
        people; safety numbers are what prove who they are.
      </p>
    )}
    {newcomers.length > 0 && (
      <div className="room-legacy-note" role="note">
        <p>
          {newcomers.map((member) => member.username).join(', ')} joined. Compare safety numbers with
          {newcomers.length === 1 ? ' them' : ' each of them'} in Members, in person or on a call, before sharing
          anything private.
        </p>
        <div className="room-note-actions">
          <button type="button" className="btn btn-secondary btn-sm" onClick={onVerify}>
            Verify people
          </button>
          <button type="button" className="btn btn-quiet btn-sm" onClick={onDismissNewcomers}>Not now</button>
        </div>
      </div>
    )}
  </>
);

export default RoomAlerts;
