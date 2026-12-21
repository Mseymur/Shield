import React, { useCallback, useEffect, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import { useNotification } from '../contexts/NotificationContext';
import { useE2EE } from '../contexts/E2EEContext';
import { apiFetch, NETWORK_ERROR } from '../api';
import { formatCode } from '../e2ee/friends';
import { OWN_CODE } from '../e2ee/friendship';
import Avatar from '../components/Avatar';
import usePressToOpen from '../components/usePressToOpen';
import Menu, { moveMenuFocus } from '../components/Menu';
import Sheet from '../components/Sheet';
import ConfirmDialog from '../components/ConfirmDialog';

// Friends (contacts.py): people add each other with a single-use friend code, never by searching usernames.
// The code is made on this device and only its hash goes to the server (e2ee/friends.js, e2ee/friendship.js).

const NOT_WORKING = 'That code didn’t work. Check it with your friend and try again.';
const timeOf = (iso) => new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
const dayOf = (iso) => new Date(iso).toLocaleDateString([], { weekday: 'short', day: 'numeric', month: 'short' });
const failure = (error, fallback) => (error?.status === 0 || error?.message === 'Failed to fetch' ? NETWORK_ERROR
  : error?.status === 429 ? 'Too many tries. Wait a while, then try again.'
    : error?.message === OWN_CODE ? OWN_CODE : fallback);

// What you can do sits above who you know, as a short list (as contacts screens in messaging apps do)
const FriendActions = ({ onAdd, onCode, disabled }) => (
  <ul className="settings-list">
    <li>
      <button type="button" className="settings-list-row" onClick={onAdd} disabled={disabled}>
        <FontAwesomeIcon icon="user-plus" className="settings-list-icon" aria-hidden="true" />
        <span className="settings-list-label">Add a friend</span>
      </button>
    </li>
    <li>
      <button type="button" className="settings-list-row" onClick={onCode} disabled={disabled}>
        <FontAwesomeIcon icon="key" className="settings-list-icon" aria-hidden="true" />
        <span className="settings-list-label">Your code</span>
        <FontAwesomeIcon icon="chevron-right" className="settings-list-chevron" aria-hidden="true" />
      </button>
    </li>
  </ul>
);

// Right-click or long-press on the row opens the same menu as its "More" button
// The chat opens with the friend it's meant for, and the room checks it on this device (ChatRoom: directPeer).
// chat_id null: the server couldn't confirm your direct chat with them, so the row doesn't link anywhere.
const FriendRow = ({ friend, onMenu, menuProps }) => {
  const body = (
    <>
      <Avatar seed={`user:${friend.user_id}`} variant={friend.pattern_variant} label={friend.username} />
      <span className="list-row-main">
        <span className="list-row-title"><bdi>{friend.username}</bdi></span>
        {!friend.chat_id && (
          <span className="list-row-meta">Add each other again with a new friend code to open your chat.</span>
        )}
      </span>
    </>
  );
  return (
  <li className="friend-row">
    {friend.chat_id ? (
      <Link to={`/chat/${friend.chat_id}`} state={{ friendId: friend.user_id, friendName: friend.username }}
        className="list-row" {...menuProps}>{body}</Link>
    ) : <div className="list-row" {...menuProps}>{body}</div>}
    <button type="button" className="btn-icon" aria-label={`More for ${friend.username}`} onClick={() => onMenu(friend)}>
      <FontAwesomeIcon icon="ellipsis-h" aria-hidden="true" />
    </button>
  </li>
  );
};

/** Your code: made here, shown here only, works once within a day. */
function YourCodeSheet({ client, onClose }) {
  const { showSuccess, showError } = useNotification();
  const [code, setCode] = useState(undefined); // undefined while loading; null when there is none
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let ignore = false;
    client.friendCode().then((c) => { if (!ignore) setCode(c); }, () => { if (!ignore) setCode(null); });
    return () => { ignore = true; };
  }, [client]);

  const run = async (action, fallback) => {
    setBusy(true);
    try {
      await action();
    } catch (error) {
      showError(failure(error, fallback));
    } finally {
      setBusy(false);
    }
  };
  const make = () => run(async () => setCode(await client.issueFriendCode()), 'Couldn’t make a code. Try again.');
  const stop = () => run(async () => { await client.revokeFriendCode(); setCode(null); }, 'Couldn’t stop the code.');
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(formatCode(code.code));
      showSuccess('Code copied');
    } catch {
      showError('Couldn’t copy. Select the code and copy it instead.');
    }
  };
  const share = () => navigator.share({ text: `My Shield friend code: ${formatCode(code.code)}` }).catch(() => {});

  return (
    <Sheet title="Your friend code" onClose={onClose}>
      <div className="sheet-body friend-code-body">
        {code === undefined && <div className="spinner" role="status" aria-label="Loading your code" />}
        {code === null && (
          <p className="form-text">
            Make a code and give it to one person you know. Whoever enters it becomes your friend, so share it only
            with them. It works once, for a day.
          </p>
        )}
        {code && code.code && (
          <>
            <div className="code-display">
              <span className="mono">{formatCode(code.code)}</span>
              <button type="button" className="btn-icon" aria-label="Copy code" onClick={copy}>
                <FontAwesomeIcon icon="copy" aria-hidden="true" />
              </button>
            </div>
            <p className="form-text">Works once, until {dayOf(code.expiresAt)} {timeOf(code.expiresAt)}.</p>
            {navigator.share && (
              <button type="button" className="btn btn-secondary" onClick={share}>
                <FontAwesomeIcon icon="share-alt" aria-hidden="true" /> Share
              </button>
            )}
          </>
        )}
        {code && !code.code && (
          <p className="form-text">
            You have a code that works until {timeOf(code.expiresAt)}, made on another device. Make a new one to see it
            here.
          </p>
        )}
      </div>
      <div className="sheet-actions">
        {code && <button type="button" className="btn btn-danger-quiet" onClick={stop} disabled={busy}>Stop this code</button>}
        <button type="button" className={code ? 'btn btn-quiet' : 'btn btn-primary'} onClick={make} disabled={busy}>
          {code ? 'Make a new code' : 'Make a code'}
        </button>
      </div>
    </Sheet>
  );
}

/** Enter a friend's code, see whose it is, then add them. */
function AddFriendSheet({ client, onClose, onAdded }) {
  const [typed, setTyped] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [peer, setPeer] = useState(null);

  const lookUp = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      setPeer(await client.previewFriend(typed));
    } catch (err) {
      setError(failure(err, NOT_WORKING));
    } finally {
      setBusy(false);
    }
  };

  const add = async () => {
    setBusy(true);
    try {
      const { chat } = await client.addFriend(typed);
      onAdded(chat);
    } catch (err) {
      setPeer(null);
      setError(failure(err, NOT_WORKING));
      setBusy(false);
    }
  };

  if (peer) {
    return (
      <ConfirmDialog
        title={`Add ${peer.username} as a friend?`}
        body={(
          <>
            <span className="friend-confirm-who">
              <Avatar seed={`user:${peer.user_id}`} variant={peer.pattern_variant} label={peer.username} />
              <bdi>{peer.username}</bdi>
            </span>
            <span className="friend-confirm-note">Patterns help you recognise people; safety numbers prove who they are.</span>
          </>
        )}
        confirmLabel={busy ? 'Adding…' : 'Add friend'}
        busy={busy}
        onConfirm={add}
        onCancel={() => { if (!busy) setPeer(null); }}
      />
    );
  }

  return (
    <Sheet title="Add a friend" onClose={onClose}>
      <form className="form" onSubmit={lookUp} noValidate>
        <div className="form-group">
          <label htmlFor="friend-code">Friend code</label>
          {/* Not a sign-in code: tell browsers and password managers not to offer saved codes here */}
          <input type="text" id="friend-code" name="friend" className="mono" value={typed} onChange={(e) => setTyped(e.target.value)}
            placeholder="XXXX-XXXX-XXXX-XXXX" autoCapitalize="characters" autoComplete="off" autoCorrect="off" spellCheck={false}
            data-1p-ignore="" data-lpignore="true" data-form-type="other"
            disabled={busy} aria-invalid={!!error || undefined}
            aria-describedby={error ? 'friend-code-error' : 'friend-code-help'} autoFocus />
          {error
            ? <p id="friend-code-error" className="form-error">{error}</p>
            : <p id="friend-code-help" className="form-text">Ask your friend for their friend code.</p>}
        </div>
        <div className="sheet-actions">
          <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy}>Cancel</button>
          <button type="submit" className="btn btn-primary" disabled={busy || !typed.trim()}>Continue</button>
        </div>
      </form>
    </Sheet>
  );
}

/** Remove or block one friend, each after a confirmation. */
function FriendMenu({ friend, onClose, onDone }) {
  const navigate = useNavigate();
  const { showSuccess, showError } = useNotification();
  const [confirming, setConfirming] = useState(null); // 'remove' | 'block'
  const [busy, setBusy] = useState(false);

  const act = async () => {
    setBusy(true);
    const result = confirming === 'remove'
      ? await apiFetch(`/api/contacts/${friend.user_id}/remove`, { method: 'POST' })
      : await apiFetch('/api/safety/blocks', { method: 'POST', json: { user_id: friend.user_id } });
    setBusy(false);
    if (!result.ok) {
      showError(result.status === 0 ? NETWORK_ERROR : 'That didn’t work. Try again.');
      return;
    }
    showSuccess(confirming === 'remove' ? 'Friend removed' : `${friend.username} blocked`);
    onDone();
  };

  if (confirming) {
    const remove = confirming === 'remove';
    return (
      <ConfirmDialog
        title={remove ? `Remove ${friend.username}?` : `Block ${friend.username}?`}
        body={remove
          ? 'You’ll stop being friends. Your chat stays, and they aren’t told.'
          : 'You’ll stop being friends and they can’t message you or use your friend codes. They aren’t told.'}
        confirmLabel={remove ? 'Remove friend' : 'Block'}
        danger
        busy={busy}
        onConfirm={act}
        onCancel={() => { if (!busy) setConfirming(null); }}
      />
    );
  }

  return (
    <Menu title={friend.username} point={friend.point} onClose={onClose}>
      <div className="sheet-actions sheet-actions-stack" role="menu" aria-label={`Actions for ${friend.username}`}
        onKeyDown={moveMenuFocus}>
        {friend.chat_id && (
          <button type="button" role="menuitem" className="btn btn-secondary" autoFocus
            onClick={() => navigate(`/chat/${friend.chat_id}`, { state: { friendId: friend.user_id, friendName: friend.username } })}>
            Open chat
          </button>
        )}
        <button type="button" role="menuitem" className="btn btn-danger" onClick={() => setConfirming('remove')}>Remove friend</button>
        <button type="button" role="menuitem" className="btn btn-danger" onClick={() => setConfirming('block')}>Block</button>
      </div>
    </Menu>
  );
}

const Friends = () => {
  const navigate = useNavigate();
  const { showSuccess } = useNotification();
  const { client, ready, error: e2eeError } = useE2EE();
  const [friends, setFriends] = useState(null);
  const [loadFailed, setLoadFailed] = useState(false);
  const [open, setOpen] = useState(null); // 'add' | 'code'
  const [menuFor, setMenuFor] = useState(null);
  const pressProps = usePressToOpen((friend, element, point) => setMenuFor({ ...friend, point }));

  const load = useCallback(async () => {
    const { ok, data } = await apiFetch('/api/contacts');
    setLoadFailed(!ok);
    if (ok) setFriends(data.contacts || []);
  }, []);

  useEffect(() => { load(); }, [load]);

  const openSheet = (which) => setOpen(which);
  // The phone tab bar's round button lands here with state.openAdd; clear it so Back doesn't reopen.
  const location = useLocation();
  useEffect(() => {
    if (!location.state?.openAdd) return;
    setOpen('add');
    navigate('.', { replace: true, state: null });
  }, [location.state, navigate]);
  const added = (chat) => {
    setOpen(null);
    showSuccess('Friend added');
    navigate(`/chat/${chat.id}`);
  };
  const actions = <FriendActions onAdd={() => openSheet('add')} onCode={() => openSheet('code')} disabled={!ready} />;

  const body = () => {
    if (loadFailed) {
      return (
        <div className="empty-state">
          <h2>Couldn’t load your friends</h2>
          <p>Check your connection and try again.</p>
          <button type="button" className="btn btn-secondary" onClick={load}>Try again</button>
        </div>
      );
    }
    if (friends === null) return <div className="chats-loading"><div className="spinner" role="status" aria-label="Loading friends" /></div>;
    if (friends.length === 0) {
      return (
        <div className="empty-state">
          <h2>No friends yet</h2>
          <p>Share your code with someone you know, or add theirs.</p>
        </div>
      );
    }
    return (
      <div className="panel chats-panel">
        <ul className="list">{friends.map((f) => <FriendRow key={f.user_id} friend={f} onMenu={setMenuFor} menuProps={pressProps(f)} />)}</ul>
      </div>
    );
  };

  return (
    <div className="page">
      <div className="page-header">
        <h1>Friends</h1>
      </div>
      {actions}
      {e2eeError && <p className="form-error" role="alert">Encryption isn’t ready on this device, so friend codes can’t be used yet.</p>}
      {body()}
      {open === 'code' && ready && <YourCodeSheet client={client} onClose={() => setOpen(null)} />}
      {open === 'add' && ready && <AddFriendSheet client={client} onClose={() => setOpen(null)} onAdded={added} />}
      {menuFor && (
        <FriendMenu friend={menuFor} onClose={() => setMenuFor(null)}
          onDone={() => { setMenuFor(null); load(); }} />
      )}
    </div>
  );
};

export default Friends;
