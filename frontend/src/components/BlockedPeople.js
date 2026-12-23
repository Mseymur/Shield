import React, { useCallback, useEffect, useState } from 'react';
import { useNotification } from '../contexts/NotificationContext';
import { apiFetch, NETWORK_ERROR } from '../api';
import Avatar from './Avatar';

// People this account blocked (from a chat's member list). Unblocking needs no confirmation: it's easy to redo.
const BlockedPeople = () => {
  const { showSuccess, showError } = useNotification();
  const [blocks, setBlocks] = useState(null);
  const [loadError, setLoadError] = useState('');
  const [busyId, setBusyId] = useState(null);

  const load = useCallback(async () => {
    const { ok, data, status } = await apiFetch('/api/safety/blocks');
    if (ok) {
      setBlocks(data.blocks || []);
      setLoadError('');
    } else {
      setLoadError(status === 0 ? NETWORK_ERROR : 'Couldn’t load the people you blocked. Try again.');
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  const unblock = async (person) => {
    setBusyId(person.user_id);
    const result = await apiFetch(`/api/safety/blocks/${person.user_id}/delete`, { method: 'POST' });
    setBusyId(null);
    if (!result.ok) {
      showError(result.status === 0 ? NETWORK_ERROR : `Couldn’t unblock ${person.username}. Try again.`);
      return;
    }
    showSuccess(`${person.username} unblocked`);
    setBlocks((prev) => prev.filter((b) => b.user_id !== person.user_id));
  };

  return (
    <section className="panel" aria-labelledby="blocked-title">
      <h2 id="blocked-title" className="panel-title">Blocked people</h2>
      <p className="account-muted">
        People you block can’t join chats you own or send you join requests. What they write to you directly never
        arrives, not even if you unblock them later. They aren’t told.
      </p>
      {loadError && <p className="form-error" role="alert">{loadError}</p>}
      {blocks?.length === 0 && <p className="account-muted">You haven’t blocked anyone.</p>}
      {blocks?.length > 0 && (
        <ul className="list account-history">
          {blocks.map((person) => (
            <li key={person.user_id} className="list-row">
              <Avatar seed={`user:${person.user_id}`} label={person.username} />
              <div className="list-row-main">
                <span className="list-row-title">{person.username}</span>
              </div>
              <button type="button" className="btn btn-quiet btn-sm" disabled={busyId !== null}
                onClick={() => unblock(person)}>
                Unblock
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
};

export default BlockedPeople;
