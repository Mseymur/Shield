import React from 'react';
import Sheet from './Sheet';
import Avatar from './Avatar';

const describe = (request) => (request.is_member ? `${request.username} · new device` : `${request.username} wants to join`);

// In a group someone new needs every member's yes; the server reports who has approved so far
const needsVotes = (request) => !request.is_member && (request.required?.length ?? 0) > 1;
const waitingOnOthers = (request, myId) => !request.ready && (request.approved_by ?? []).includes(myId);
const approveLabel = (request, busy, isDone) => {
  if (busy?.id === request.id && busy.action === 'approve') return 'Approving…';
  return isDone ? 'Approved' : 'Approve';
};

/**
 * requests: [{ id, username, is_member, required, approved_by, ready, created_at }]. myId: this user's id.
 * busy: { id, action } while a request is being approved or declined.
 */
const JoinRequestsSheet = ({
  requests, myId, busy, onApprove, onDecline, onClose, onBack,
}) => (
  <Sheet title="Join requests" onClose={onClose} onBack={onBack} backLabel="Chat info">
    {requests.length === 0 ? (
      <p className="sheet-body">No one is waiting to join.</p>
    ) : (
      <>
        <p className="sheet-body">
          Only approve people you know. They’ll see every message sent from now on.
        </p>
        <ul className="list room-members">
          {requests.map((request) => (
            <li key={request.id} className="list-row room-request">
              <Avatar seed={`user:${request.user_id}`} variant={request.pattern_variant} label={request.username} />
              <span className="list-row-main">
                <span className="list-row-title">{describe(request)}</span>
                {request.is_member && (
                  <span className="list-row-meta">Already a member. Approve only if they just signed in on a new browser.</span>
                )}
                {needsVotes(request) && (
                  <span className="list-row-meta">
                    Approved by {(request.approved_by ?? []).length} of {request.required.length} members.
                    {waitingOnOthers(request, myId) ? ' Waiting for the others.' : ' Everyone has to approve.'}
                  </span>
                )}
              </span>
              <span className="room-request-actions">
                <button
                  type="button"
                  className="btn btn-danger-quiet"
                  onClick={() => onDecline(request)}
                  disabled={!!busy}
                >
                  {busy?.id === request.id && busy.action === 'decline' ? 'Declining…' : 'Decline'}
                </button>
                <button
                  type="button"
                  className={waitingOnOthers(request, myId) ? 'btn btn-secondary btn-done' : 'btn btn-primary'}
                  onClick={() => onApprove(request)}
                  disabled={!!busy || waitingOnOthers(request, myId)}
                >
                  {approveLabel(request, busy, waitingOnOthers(request, myId))}
                </button>
              </span>
            </li>
          ))}
        </ul>
      </>
    )}
  </Sheet>
);

export default JoinRequestsSheet;
