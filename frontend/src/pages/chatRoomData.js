// The chat room's data: the chat, its messages (end-to-end encrypted or older), join requests and what this device
// remembers about the people in it. pulse.js says when each part has something new to load.
import { useState, useEffect, useRef, useCallback } from 'react';
import { apiFetch } from '../api';
import { NO_CHAT } from '../e2ee/codes';
import usePulse, { SOON_MS } from '../pulse';

const PAGE_LIMIT = 200;

// A poll and a refresh after sending can overlap; one at a time so an older response never lands last.
function useSerial(task) {
  const tailRef = useRef(Promise.resolve());
  return useCallback((...args) => {
    const run = () => task(...args);
    tailRef.current = tailRef.current.then(run, run);
    return tailRef.current;
  }, [task]);
}

export function useChat(chatId) {
  const [chat, setChat] = useState(null);
  const [loadState, setLoadState] = useState('loading'); // loading | ready | failed | gone
  const load = useSerial(useCallback(async () => {
    const result = await apiFetch(`/api/chats/${chatId}`);
    if (result.ok) {
      setChat(result.data.chat);
      setLoadState('ready');
    } else if (result.data?.code === NO_CHAT) {
      setLoadState('gone');
    } else if (result.status !== 401) { // 401 signs the user out globally
      setLoadState((state) => (state === 'loading' ? 'failed' : state));
    }
    return result.ok;
  }, [chatId]));
  usePulse(['room'], load, { chatId });
  const retry = () => {
    setLoadState('loading');
    load();
  };
  return { chat, loadState, reload: load, retry };
}

// Older chats: a change feed. Rows are new messages or deletions; the cursor is a change version.
const applyChanges = (messages, rows) => {
  const byId = new Map(messages.map((m) => [m.id, m]));
  rows.forEach((row) => (row.deleted ? byId.delete(row.id) : byId.set(row.id, row)));
  return [...byId.values()].sort((a, b) => a.id - b.id);
};

export function useLegacyMessages(chatId, enabled) {
  const [messages, setMessages] = useState([]);
  const cursorRef = useRef(0);
  const poll = useSerial(useCallback(async () => {
    for (;;) {
      const cursor = cursorRef.current;
      const result = await apiFetch(`/api/chats/${chatId}/messages?after=${cursor}&limit=${PAGE_LIMIT}`);
      if (!result.ok) {
        console.error('Error loading messages:', result.error);
        return false;
      }
      const rows = result.data?.messages || [];
      cursorRef.current = result.data?.cursor ?? cursor;
      setMessages((prev) => applyChanges(prev, rows));
      // A full page means more are waiting. Stop if the cursor didn't move so this can never spin.
      if (rows.length < PAGE_LIMIT || cursorRef.current === cursor) return true;
    }
  }, [chatId]));
  usePulse(['room'], poll, { chatId, enabled }); // read-only, so nothing new comes in
  return { messages, refresh: poll };
}

export const NO_MEMBERS = []; // stable fallback for hooks

// A device record as the room shows it. Every field the room uses must be named here (media too: without it a photo
// arrives as an empty bubble).
export const fromE2EE = (m) => ({
  id: m.id, text: m.body, timestamp: m.at, sender: m.sender?.username || 'Unknown', senderId: m.sender?.userId,
  own: m.own, system: !!m.system, events: m.events, deleted: !!m.deleted, deletedBy: m.deletedBy, expiresAt: m.expiresAt,
  media: m.media,
  // A file's name (made safe by the client) and size only; its keys stay with the client
  file: m.file && { name: m.file.name, bytes: m.file.bytes },
});

const LONGEST_TIMEOUT_MS = 2 ** 31 - 1;

export function useE2EEMessages(chatId, client, enabled) {
  const [state, setState] = useState({ status: 'loading', messages: [], timer: 0 });
  // moved: what pulse.js saw change. New messages alone need no look at the group's people, keys and requests
  const sync = useSerial(useCallback(async (moved) => {
    try {
      const { status, messages, replaced } = await client.sync(chatId, { messagesOnly: moved?.join() === 'messages' });
      const timer = await client.timer(chatId);
      // sync returns the whole local history: replace, don't append
      setState({ status, messages: messages.map(fromE2EE), timer, replaced });
      // Waiting to be let in tries again by itself; after a change, whatever this device had to put off gets its turn
      return status !== 'joined' || moved?.includes('room') ? SOON_MS : undefined;
    } catch (error) {
      console.error('Error syncing chat:', error);
      setState((prev) => (prev.status === 'loading' ? { ...prev, status: 'error' } : prev));
      return false;
    }
  }, [chatId, client]));
  usePulse(['room', 'messages'], sync, { chatId, deviceId: client?.deviceId?.(), enabled: enabled && !!client });
  // Disappearing messages leave the screen on time, with or without news from the server
  const nextExpiry = Math.min(...state.messages.map((m) => m.expiresAt || Infinity));
  useEffect(() => {
    if (nextExpiry === Infinity) return undefined;
    const drop = () => setState((prev) => ({ ...prev, messages: prev.messages.filter((m) => !m.expiresAt || m.expiresAt > Date.now()) }));
    const timer = setTimeout(drop, Math.min(Math.max(nextExpiry - Date.now(), 0) + 1, LONGEST_TIMEOUT_MS));
    return () => clearTimeout(timer);
  }, [nextExpiry]);
  const refresh = useCallback(() => sync(['messages']), [sync]);
  return { ...state, refresh };
}

// null until this browser's own keys have been checked; then true if it holds keys for the chat
export function useKnownE2EE(isKnownE2EE, chatId) {
  const [known, setKnown] = useState(null);
  useEffect(() => {
    if (!isKnownE2EE) return undefined;
    let ignore = false;
    isKnownE2EE(chatId).then(
      (value) => { if (!ignore) setKnown(value); },
      (error) => { console.error('Couldn’t check local encryption keys:', error); },
    );
    return () => { ignore = true; };
  }, [isKnownE2EE, chatId]);
  return known;
}

// People this account blocked: their messages stay collapsed until the reader chooses to see one
export function useBlockedIds() {
  const [blocked, setBlocked] = useState(() => new Set());
  useEffect(() => {
    let ignore = false;
    apiFetch('/api/safety/blocks').then((result) => {
      if (!ignore && result.ok) setBlocked(new Set((result.data?.blocks || []).map((b) => b.user_id)));
    });
    return () => { ignore = true; };
  }, []);
  return blocked;
}

// Shown until the reader verifies someone here or dismisses it (remembered per chat on this device)
// The verify note is only for people who join after you: members present the first time this device opens the chat
// are "known". A newcomer stays listed until they're verified or you choose "Not now".
export function useNewcomers(chatId, memberIds, ready) {
  const key = `shield-known-members-${chatId}`;
  const [known, setKnown] = useState(() => {
    try {
      const stored = JSON.parse(localStorage.getItem(key));
      return Array.isArray(stored) ? stored : null;
    } catch {
      return null;
    }
  });
  const remember = useCallback((ids) => {
    try {
      localStorage.setItem(key, JSON.stringify(ids));
    } catch { /* private mode: remembered for this visit only */ }
    setKnown(ids);
  }, [key]);
  const idList = memberIds.join(',');
  useEffect(() => {
    if (ready && known === null) remember(idList ? idList.split(',').map(Number) : []);
  }, [ready, known, idList, remember]);
  const newcomerIds = known ? memberIds.filter((id) => !known.includes(id)) : [];
  return [newcomerIds, () => remember(memberIds)];
}

// The chat's name, decrypted and checked on this device, and the key that belongs in the code it shares
export function useRoomName(client, chatId, chat) {
  const [room, setRoom] = useState({ resolved: null, nameKey: null });
  const sealed = chat?.name_ct;
  const plain = chat?.name;
  const friend = chat?.peer?.username; // a chat with a friend is shown by their name
  useEffect(() => {
    if (friend) {
      setRoom({ resolved: { text: friend, warning: null }, nameKey: null });
      return undefined;
    }
    if (!client || (!sealed && !plain)) return undefined;
    let ignore = false;
    Promise.all([client.chatName(chatId, { name: plain, name_ct: sealed }), client.nameKey(chatId)])
      .then(([resolved, nameKey]) => { if (!ignore) setRoom({ resolved, nameKey }); })
      .catch((error) => console.error('Couldn’t read the chat name:', error));
    return () => { ignore = true; };
  }, [client, chatId, sealed, plain, friend]);
  return room;
}

export function useJoinRequests(chatId, client, enabled) {
  const [requests, setRequests] = useState([]);
  const load = useCallback(async () => {
    try {
      setRequests(await client.joinRequests(chatId));
      return true;
    } catch (error) {
      console.error('Error loading join requests:', error);
      return false;
    }
  }, [chatId, client]);
  usePulse(['room'], load, { chatId, enabled: enabled && !!client });
  // Members' new devices (they signed in elsewhere) are added by devices in the background; people only see
  // requests from someone new
  return { requests: enabled ? requests.filter((r) => !r.is_member) : [], reload: load };
}

// Votes to remove someone. One that ended (it expired, or the group changed) drops out
export function useRemovalVotes(chatId, client, enabled) {
  const [votes, setVotes] = useState([]);
  const load = useCallback(async () => {
    try {
      setVotes(((await client.removalVotes(chatId)) || []).filter((vote) => vote.current !== false));
      return true;
    } catch (error) {
      console.error('Couldn’t load votes:', error);
      return false;
    }
  }, [chatId, client]);
  usePulse(['room'], load, { chatId, enabled });
  return { votes, reload: load };
}
