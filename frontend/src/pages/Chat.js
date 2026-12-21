import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import { useAuth } from '../contexts/AuthContext';
import { useNotification } from '../contexts/NotificationContext';
import { useE2EE } from '../contexts/E2EEContext';
import PasswordUnlock from '../components/PasswordUnlock';
import ChatRowMenu from '../components/ChatRowMenu';
import usePressToOpen from '../components/usePressToOpen';
import usePinnedChats, { PIN_LIMIT } from '../usePinnedChats';
import { apiFetch, NETWORK_ERROR } from '../api';
import Sheet from '../components/Sheet';
import ConfirmDialog from '../components/ConfirmDialog';
import { ChatRow, PendingRow, kindOf } from '../components/ChatRow';
import './Chat.css';
import { encryptName, newNameKey, decryptName, splitJoinCode } from '../e2ee/chatName';
import { cleanChatName, displayChatName } from '../e2ee/nameRules';
import { nameText, useChatNames } from '../useChatNames';
import { useChatPreviews } from '../useChatPreviews';
import { useBlockedIds } from './chatRoomData';

const LIST_POLL_MS = 10000;
// Fixed when the chat is created: members' devices enforce a community's rule from its encryption group itself
const CHAT_KINDS = [
  { value: 'group', label: 'Group', hint: 'Someone new joins only after every member approves.' },
  { value: 'community', label: 'Community', hint: 'Only you add and remove people.' },
];
const SETUP_PENDING = 'Encryption is still being set up on this browser. Try again in a moment.';

// Round icon buttons beside the title, as in messaging apps; on phones the tab bar's round button is New chat
const ChatActions = ({ onCreate, onJoin }) => (
  <div className="chats-actions">
    <button type="button" className="btn-round" onClick={onJoin} aria-label="Join with code" title="Join with code">
      <FontAwesomeIcon icon="sign-in-alt" aria-hidden="true" />
    </button>
    <button type="button" className="btn-round btn-round-primary chats-new" onClick={onCreate} aria-label="New chat" title="New chat">
      <FontAwesomeIcon icon="plus" aria-hidden="true" />
    </button>
  </div>
);

// Chips under the search: all chats, or one kind. Shown only when the list holds more than one kind.
const KIND_CHIPS = [['all', 'All'], ['direct', 'Personal'], ['group', 'Groups'], ['community', 'Communities']];

// Chats whose name (as this device decrypted it) or friend's username contains the query; nothing leaves the device
const matches = (query, ...texts) => !query || texts.some((t) => t?.toLowerCase().includes(query));

const E2EEError = ({ error, retry }) => (
  <div className="panel panel-danger" role="alert">
    <p>{error}</p>
    {retry && (
      <div>
        <button type="button" className="btn btn-secondary" onClick={retry}>Try again</button>
      </div>
    )}
  </div>
);

const Chat = ({ activeChatId = null }) => {
  const navigate = useNavigate();
  const location = useLocation();
  const { userId } = useAuth();
  const { showSuccess, showError } = useNotification();
  const { client, ready, error: e2eeError, retry } = useE2EE();
  const [chats, setChats] = useState([]);
  const [pendingJoins, setPendingJoins] = useState([]);
  const [isLoading, setIsLoading] = useState(true);
  const [loadFailed, setLoadFailed] = useState(false);
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [showJoinModal, setShowJoinModal] = useState(false);
  const [newChatName, setNewChatName] = useState('');
  const [chatKind, setChatKind] = useState('group');
  const [chatCode, setChatCode] = useState('');
  const [createError, setCreateError] = useState('');
  const [joinError, setJoinError] = useState('');
  const [joinPreview, setJoinPreview] = useState(null);
  const [isCreating, setIsCreating] = useState(false);
  const [isJoining, setIsJoining] = useState(false);

  const loadChats = useCallback(async () => {
    const listedAt = Date.now();
    const result = await apiFetch('/api/chats');
    const list = result.data?.chats;
    if (result.ok && Array.isArray(list)) {
      setChats(list);
      setLoadFailed(false);
      // Chats deleted by their owner (or left, or removed from) are erased from this browser too, once the server
      // confirms each one: a broken or empty response must never wipe anything
      client?.forgetChatsNotIn(list.map((c) => c.id), listedAt)
        .catch((error) => console.error('Couldn’t tidy local chats:', error));
    } else {
      setLoadFailed(true);
    }
    setIsLoading(false);
  }, [client]);

  const loadPendingJoins = useCallback(async () => {
    if (!client) return;
    try {
      setPendingJoins(await client.pendingJoins());
    } catch (error) {
      console.error('Error loading pending joins:', error);
    }
  }, [client]);

  useEffect(() => { loadChats(); }, [loadChats]);
  useEffect(() => { loadPendingJoins(); }, [loadPendingJoins]);

  // New messages move previews and badges; a pending row only turns into a chat when a member approves
  const hasPending = pendingJoins.length > 0;
  useEffect(() => {
    const interval = setInterval(() => {
      loadChats();
      if (hasPending) loadPendingJoins();
    }, LIST_POLL_MS);
    return () => clearInterval(interval);
  }, [hasPending, loadChats, loadPendingJoins]);

  const retryLoad = () => {
    setIsLoading(true);
    loadChats();
  };

  const openCreate = () => { setCreateError(''); setShowCreateModal(true); };
  const openJoin = () => { setJoinError(''); setShowJoinModal(true); };
  const closeCreate = () => { if (!isCreating) setShowCreateModal(false); };

  // The phone tab bar's New chat button lands here with state.openCreate; clear it so Back doesn't reopen.
  useEffect(() => {
    if (!location.state?.openCreate) return;
    setCreateError('');
    setShowCreateModal(true);
    navigate('.', { replace: true, state: null });
  }, [location.state, navigate]);
  const closeJoin = () => { if (!isJoining) setShowJoinModal(false); };

  const handleCreateChat = async (e) => {
    e.preventDefault();
    const { name, error: nameError } = cleanChatName(newChatName);
    if (nameError) {
      setCreateError(nameError);
      return;
    }
    if (!ready) {
      setCreateError(e2eeError || SETUP_PENDING);
      return;
    }

    setCreateError('');
    setIsCreating(true);
    // The name is encrypted here; its key travels only in the join code and between members' devices
    const nameKey = newNameKey();
    const result = await apiFetch('/api/chats/create', {
      method: 'POST',
      // A community is for many people from the start; a group starts as two and its owner can open it up
      form: { name_ct: await encryptName(nameKey, name), is_group: chatKind === 'community' ? '1' : '0', kind: chatKind },
    });
    if (!result.ok) {
      setCreateError(result.status === 0 ? NETWORK_ERROR
        : (result.status === 400 && result.data?.error) || 'Couldn’t create the chat. Try again.');
      setIsCreating(false);
      return;
    }

    const { chat } = result.data;
    if (chat?.is_e2ee !== true || chat.kind !== chatKind) {
      // We asked for an end-to-end encrypted chat of a given kind; never use one the server created differently
      console.error('Server created a chat that is not end-to-end encrypted:', chat?.id);
      setCreateError('Shield’s server didn’t create the encrypted chat you asked for, so it wasn’t opened. Try again later.');
      setIsCreating(false);
      return;
    }
    try {
      await client.rememberNameKey(chat.id, nameKey);
      await client.createGroup(chat.id, chatKind);
    } catch (error) {
      console.error('Error creating encryption group:', error);
      setChats(prev => [chat, ...prev]);
      setCreateError('The chat was created, but this browser couldn’t set up its encryption. Delete it and try again.');
      setIsCreating(false);
      return;
    }

    setIsCreating(false);
    setNewChatName('');
    setShowCreateModal(false);
    showSuccess('Chat created');
    navigate(`/chat/${chat.id}`);
  };

  const handleJoinChat = async (e) => {
    e.preventDefault();
    if (!chatCode.trim()) {
      setJoinError('Enter a join code.');
      return;
    }
    // The server needs this browser's encryption keys before it accepts a join request.
    if (!ready) {
      setJoinError(e2eeError || SETUP_PENDING);
      return;
    }

    setJoinError('');
    setIsJoining(true);
    // Show who is really behind a code before acting on it: an invite can claim to be anything. Only the part
    // before the dot goes to the server; the name key after it stays on this device.
    const { serverCode, nameKey } = splitJoinCode(chatCode);
    const result = await apiFetch('/api/chats/preview', { method: 'POST', form: { chat_code: serverCode } });
    setIsJoining(false);
    if (!result.ok) {
      setJoinError(result.status === 0 ? NETWORK_ERROR : (result.data?.error || 'That join code didn’t work. Check it and try again.'));
      return;
    }
    const { chat } = result.data;
    if (chat.already_member) {
      setChatCode('');
      setShowJoinModal(false);
      navigate(`/chat/${chat.id}`);
      return;
    }
    if (chat.read_only) {
      setJoinError('That’s an older chat. It’s read-only now and can’t take new members.');
      return;
    }
    const plain = nameKey && chat.name_ct ? await decryptName(nameKey, chat.name_ct) : chat.name;
    setJoinPreview({ ...chat, serverCode, nameKey, resolved: plain ? displayChatName(plain) : null });
  };

  const confirmJoin = async () => {
    setIsJoining(true);
    const { serverCode, nameKey } = joinPreview;
    const result = await apiFetch('/api/chats/join', { method: 'POST', form: { chat_code: serverCode } });
    setIsJoining(false);
    setJoinPreview(null);
    if (!result.ok) {
      setJoinError(result.status === 0 ? NETWORK_ERROR : (result.data?.error || 'That join code didn’t work. Check it and try again.'));
      return;
    }

    const { chat, pending } = result.data;
    if (nameKey) await client.rememberNameKey(chat.id, nameKey);
    setChatCode('');
    setShowJoinModal(false);
    if (pending) {
      setPendingJoins(prev => (prev.some(p => p.chat_id === chat.id) ? prev
        : [{ chat_id: chat.id, chat_name: chat.name, name_ct: chat.name_ct }, ...prev]));
      showSuccess('Request sent. A member needs to approve you.');
      return;
    }
    setChats(prev => (prev.some(c => c.id === chat.id) ? prev : [chat, ...prev]));
    showSuccess('Joined chat');
  };

  const waiting = useMemo(() => pendingJoins.filter(p => !chats.some(c => c.id === p.chat_id)), [pendingJoins, chats]);
  const chatNames = useChatNames(client, chats);
  const pendingNames = useChatNames(client, waiting, 'chat_id');
  const blockedIds = useBlockedIds();
  const previews = useChatPreviews(client, chats, userId, blockedIds);
  const [menu, setMenu] = useState(null); // { chat, point }: the chat whose menu is open, and where
  const pressProps = usePressToOpen((chat, element, point) => setMenu({ chat, point }));
  const dropChat = (chatId) => setChats((prev) => prev.filter((c) => c.id !== chatId));
  const [pins, togglePin] = usePinnedChats(userId);
  // Pinned chats first, in the order they were pinned; the rest keep the server's order
  const ordered = useMemo(() => [
    ...pins.map((id) => chats.find((c) => c.id === id)).filter(Boolean),
    ...chats.filter((c) => !pins.includes(c.id)),
  ], [chats, pins]);
  const [query, setQuery] = useState('');
  const [kind, setKind] = useState('all');
  const q = query.trim().toLowerCase();
  const kindsHeld = new Set(chats.map(kindOf));
  const chips = KIND_CHIPS.filter(([id]) => id === 'all' || kindsHeld.has(id));
  const shown = ordered.filter((chat) => (kind === 'all' || kindOf(chat) === kind)
    && matches(q, nameText(chatNames[chat.id]), chat.peer?.username));
  const shownWaiting = kind === 'all' ? waiting.filter((p) => matches(q, nameText(pendingNames[p.chat_id]))) : [];
  const pin = (chat) => {
    if (!togglePin(chat.id)) showError(`You can pin up to ${PIN_LIMIT} chats. Unpin one first.`);
  };

  const renderBody = () => {
    if (isLoading) {
      return (
        <div className="chats-loading" role="status">
          <div className="spinner" aria-hidden="true" />
          <span className="visually-hidden">Loading chats</span>
        </div>
      );
    }

    if (loadFailed) {
      return (
        <div className="empty-state">
          <h2>Couldn’t load your chats</h2>
          <p>Check your connection and try again.</p>
          <button type="button" className="btn btn-secondary" onClick={retryLoad}>Try again</button>
        </div>
      );
    }

    if (chats.length === 0 && waiting.length === 0) {
      return (
        <div className="empty-state">
          <h2>No chats yet</h2>
          <p>Start a chat and share its join code, or join one with a code someone sent you.</p>
          <button type="button" className="btn btn-primary" onClick={openCreate}>
            <FontAwesomeIcon icon="plus" aria-hidden="true" /> Start a chat
          </button>
        </div>
      );
    }

    return (
      <>
      <input type="search" className="form-control chats-search" placeholder="Search" aria-label="Search chats"
        value={query} onChange={(e) => setQuery(e.target.value)} />
      {chips.length > 2 && (
        <div className="chips" role="group" aria-label="Show">
          {chips.map(([id, label]) => (
            <button key={id} type="button" className="chip" aria-pressed={kind === id} onClick={() => setKind(id)}>{label}</button>
          ))}
        </div>
      )}
      {shown.length + shownWaiting.length === 0 && (
        <p className="chats-no-match">{q ? `No chats match “${query.trim()}”.` : 'No chats of this kind.'}</p>
      )}
      <div className="panel chats-panel" hidden={shown.length + shownWaiting.length === 0}>
        <ul className="list">
          {shownWaiting.map(pending => (
            <PendingRow key={`pending-${pending.chat_id}`} pending={pending} resolved={pendingNames[pending.chat_id]} />
          ))}
          {shown.map(chat => (
            <ChatRow key={chat.id} chat={chat} resolved={chatNames[chat.id]} summary={previews[chat.id] ?? null}
              isPinned={pins.includes(chat.id)} isActive={chat.id === activeChatId}
              menuProps={pressProps(chat)} onMenu={(point) => setMenu({ chat, point })}
              isMenuOpen={menu?.chat.id === chat.id} />
          ))}
        </ul>
      </div>
      </>
    );
  };

  return (
    <div className="page">
      <div className="page-header">
        <h1>Chats</h1>
        <ChatActions onCreate={openCreate} onJoin={openJoin} />
      </div>

      {e2eeError && <E2EEError error={e2eeError} retry={retry} />}
      <PasswordUnlock />

      {renderBody()}

      {menu && (
        <ChatRowMenu chat={menu.chat} resolved={chatNames[menu.chat.id]} client={client} point={menu.point}
          isPinned={pins.includes(menu.chat.id)} onPin={() => { pin(menu.chat); setMenu(null); }}
          onClose={() => setMenu(null)} onGone={dropChat} />
      )}

      {showCreateModal && (
        <Sheet title="New chat" onClose={closeCreate}>
          <form className="form" onSubmit={handleCreateChat} noValidate>
            <div className="form-group">
              <label htmlFor="chat-name">Chat name</label>
              <input
                type="text"
                id="chat-name"
                value={newChatName}
                onChange={e => setNewChatName(e.target.value)}
                disabled={isCreating}
                aria-invalid={!!createError || undefined}
                aria-describedby={createError ? 'chat-name-error' : 'chat-name-help'}
                autoFocus
              />
              {createError
                ? <p id="chat-name-error" className="form-error">{createError}</p>
                : <p id="chat-name-help" className="form-text">New chats are end-to-end encrypted: only members’ devices can read them.</p>}
            </div>
            <fieldset className="choice-group" disabled={isCreating}>
              <legend className="form-label">Who lets people in</legend>
              <div className="choices">
                {CHAT_KINDS.map((kind) => (
                  <label key={kind.value} className="choice">
                    <input type="radio" name="chat-kind" value={kind.value} checked={chatKind === kind.value}
                      onChange={() => setChatKind(kind.value)} />
                    <span className="choice-label">{kind.label}</span>
                    <span className="choice-hint">{kind.hint}</span>
                  </label>
                ))}
              </div>
            </fieldset>
            <div className="sheet-actions">
              <button type="button" className="btn btn-secondary" onClick={closeCreate} disabled={isCreating}>
                Cancel
              </button>
              <button type="submit" className="btn btn-primary" disabled={isCreating}>
                {isCreating ? (
                  <><FontAwesomeIcon icon="sync" className="btn-spinner" aria-hidden="true" /> Creating…</>
                ) : 'Create chat'}
              </button>
            </div>
          </form>
        </Sheet>
      )}

      {joinPreview && (
        <ConfirmDialog
          title={joinPreview.resolved?.text ? `Join “${joinPreview.resolved.text}”?` : 'Join this chat?'}
          body={(
            // Same words as before, one idea per line so the warning can't hide in the paragraph
            <>
              <span className="preview-line preview-meta">
                Created by @{joinPreview.owner} · {joinPreview.member_count} {joinPreview.member_count === 1 ? 'member' : 'members'} · End-to-end encrypted.
              </span>
              <span className="preview-line">
                A member approves your request.
                {!joinPreview.resolved && ' Its name is hidden: this code doesn’t include the key that unlocks it.'}
              </span>
              {joinPreview.resolved?.warning && (
                <span className="preview-line preview-warning">Warning: {joinPreview.resolved.warning}</span>
              )}
              <span className="preview-line">
                Only join chats from people you know. Anyone can give a chat any name, and Shield never contacts you through a chat.
              </span>
            </>
          )}
          confirmLabel="Request to join"
          busy={isJoining}
          onConfirm={confirmJoin}
          onCancel={() => { if (!isJoining) setJoinPreview(null); }}
        />
      )}

      {showJoinModal && !joinPreview && (
        <Sheet title="Join with code" onClose={closeJoin}>
          <form className="form" onSubmit={handleJoinChat} noValidate>
            <div className="form-group">
              <label htmlFor="chat-code">Join code</label>
              <input
                type="text"
                id="chat-code"
                className="mono"
                value={chatCode}
                onChange={e => setChatCode(e.target.value)}
                placeholder="Paste the code you were sent"
                autoCapitalize="none"
                autoComplete="off"
                spellCheck={false}
                disabled={isJoining}
                aria-invalid={!!joinError || undefined}
                aria-describedby={joinError ? 'chat-code-error' : 'chat-code-help'}
                autoFocus
              />
              {joinError
                ? <p id="chat-code-error" className="form-error">{joinError}</p>
                : <p id="chat-code-help" className="form-text">Ask someone in the chat for its join code. For encrypted chats, a member then approves you.</p>}
            </div>
            <div className="sheet-actions">
              <button type="button" className="btn btn-secondary" onClick={closeJoin} disabled={isJoining}>
                Cancel
              </button>
              <button type="submit" className="btn btn-primary" disabled={isJoining}>
                {isJoining ? (
                  <><FontAwesomeIcon icon="sync" className="btn-spinner" aria-hidden="true" /> Joining…</>
                ) : 'Join chat'}
              </button>
            </div>
          </form>
        </Sheet>
      )}
    </div>
  );
};

export default Chat;
