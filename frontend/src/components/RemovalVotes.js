import React, { useState } from 'react';

/**
 * Votes to remove someone from a group, as cards above the history (the server never lists
 * a vote to the person it's about). Everyone else has to agree; one "Disagree" ends it.
 * votes: [{ id, targetName, startedBy, agreed, needed, myVote }]. onVote(vote, agree) → Promise.
 */
const RemovalVotes = ({ votes, onVote }) => {
  const [busyId, setBusyId] = useState(null);
  if (!votes.length) return null;
  const vote = async (item, agree) => {
    setBusyId(item.id);
    try { await onVote(item, agree); } finally { setBusyId(null); }
  };
  return (
    <div className="removal-votes">
      {votes.map((item) => (
        <div key={item.id} className="removal-vote" role="group" aria-label={`Vote to remove ${item.targetName}`}>
          <p>
            <bdi>{item.startedBy}</bdi> wants to remove <bdi>{item.targetName}</bdi> · {item.agreed} of {item.needed} agreed
          </p>
          {item.myVote !== 'yes' && (
            <div className="removal-vote-actions">
              <button type="button" className="btn btn-danger btn-sm" onClick={() => vote(item, true)} disabled={busyId === item.id}>Agree</button>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => vote(item, false)} disabled={busyId === item.id}>Disagree</button>
            </div>
          )}
        </div>
      ))}
    </div>
  );
};

export default RemovalVotes;
