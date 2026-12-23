import React, { useState, useEffect, useLayoutEffect, useRef, useCallback } from 'react';
import { useParams, Link, useLocation, useNavigate } from 'react-router-dom';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import { useAuth } from '../contexts/AuthContext';
import { useNotification } from '../contexts/NotificationContext';
import { useE2EE } from '../contexts/E2EEContext';
import usePinnedChats, { PIN_LIMIT } from '../usePinnedChats';
import useWhileVisible from '../useWhileVisible';
import { keyGateWords } from './keyGateWords';
import { apiFetch } from '../api';
import ConfirmDialog from '../components/ConfirmDialog';
import Sheet from '../components/Sheet';
import MessageList from '../components/MessageList';
import MessageMenu from '../components/MessageMenu';
import MembersSheet, { useVerification } from '../components/MembersSheet';
import RemovalVotes from '../components/RemovalVotes';
import RepairNotice from '../components/RepairNotice';
import AttachButton from '../components/AttachButton';
import { fileSize } from '../components/FileBubble';
import JoinRequestsSheet from '../components/JoinRequestsSheet';
import { MAX_FILE_BYTES, timerLabel } from '../e2ee/records';
import ChatSettingsSheet from '../components/ChatSettingsSheet';
import Avatar from '../components/Avatar';
import { joinCodeWithKey } from '../e2ee/chatName';
import { VOTE_ENDED } from '../e2ee/codes';
import { preparePhoto } from '../e2ee/photo';
import {
  NO_MEMBERS, useBlockedIds, useChat, useE2EEMessages, useJoinRequests, useKnownE2EE, useLegacyMessages, useNewcomers,
  useRoomName,
} from './chatRoomData';
import PasswordUnlock from '../components/PasswordUnlock';
import './ChatRoom.css';

const COPIED_MS = 2000;

const VOTES_POLL_MS = 30 * 1000; // a vote someone else starts shows within this, while the room is on screen
const MAX_E2EE_LENGTH = 4000;
const RETRY = 'Check your connection and try again.';

// The part after the dot is the name key: shown quieter, so the part the server knows stands out
const JoinCode = ({ code }) => {
  const dot = code.indexOf('.');
  if (dot < 0) return <span>{code}</span>;
  return <span>{code.slice(0, dot)}<span className="code-key">{code.slice(dot)}</span></span>;
};

const Spinner = ({ label }) => (
  <div className="room-loading" role="status">
    <div className="spinner" aria-hidden="true" />
    <span className="visually-hidden">{label}</span>
  </div>
);

const RoomNotice = ({ title, children }) => (
  <div className="room-messages">
    <div className="empty-state room-empty" role="status">
      <h2>{title}</h2>
      {children}
    </div>
  </div>
);

const copyText = (text) => (navigator.clipboard ? navigator.clipboard.writeText(text) : copyWithTextarea(text));

function copyWithTextarea(text) {
  const textArea = document.createElement('textarea');
  textArea.value = text;
  textArea.style.position = 'fixed';
  textArea.style.left = '-999999px';
  document.body.appendChild(textArea);
  textArea.select();
  const copied = document.execCommand('copy');
  document.body.removeChild(textArea);
  if (!copied) throw new Error('execCommand copy failed');
}

// The person named in an account-key refusal (e2ee/mls.js assertAccountKeys), or null for any other breakage
const accountKeyName = (reason) => {
  const match = /^(.+?)’s account key /.exec(reason || '') || /^Two account keys for (.+)$/.exec(reason || '');
  return match ? match[1] : null;
};

const FLOAT_GAP_PX = 12;

const Room = ({ chatId }) => {
  const navigate = useNavigate();
  const location = useLocation();
  const { username, userId } = useAuth();
  const { showError, showSuccess } = useNotification();
  const {
    client, ready, error: e2eeError, retry: retryE2EE, isKnownE2EE, seenPatterns, brokenReason, needsPassword,
  } = useE2EE();
  const { chat, setChat, loadState, reload: reloadChat, retry: retryChat } = useChat(chatId);
  // This browser, not the server, decides whether a chat is end-to-end encrypted: a server that suddenly
  // calls a chat "not encrypted" must never receive plaintext. Plaintext needs a definite "no keys here".
  const knownE2ee = useKnownE2EE(isKnownE2EE, chatId);
  const isE2ee = !!chat?.is_e2ee || knownE2ee === true;
  const isDowngraded = knownE2ee === true && !!chat && !chat.is_e2ee;
  const plaintextAllowed = !isE2ee && knownE2ee === false;
  const legacy = useLegacyMessages(chatId, loadState === 'ready' && plaintextAllowed);
  const e2ee = useE2EEMessages(chatId, client, isE2ee && !isDowngraded);
  const [brokenBy, setBrokenBy] = useState(null); // whose unsigned device made this device stop following the chat
  useEffect(() => {
    if (e2ee.status !== 'broken' || !brokenReason) return undefined;
    let ignore = false;
    brokenReason(chatId).then((reason) => { if (!ignore) setBrokenBy(accountKeyName(reason)); });
    return () => { ignore = true; };
  }, [e2ee.status, brokenReason, chatId]);
  const isJoined = isE2ee
    ? !isDowngraded && ready && e2ee.status === 'joined'
    : loadState === 'ready' && plaintextAllowed;
  const joinRequests = useJoinRequests(chatId, client, isE2ee && isJoined);
  const [photo, setPhoto] = useState(null); // { prepared, url } chosen in the composer, not sent yet
  const [file, setFile] = useState(null); // or a file (one attachment at a time)
  const [attachError, setAttachError] = useState('');
  // Votes to remove someone (groups only; the client and server keep them from the person they're about)
  const canVote = isE2ee && isJoined && chat?.kind === 'group' && typeof client?.removalVotes === 'function';
  const [votes, setVotes] = useState([]);
  const [voteVersion, setVoteVersion] = useState(0);
  useEffect(() => {
    if (!canVote) return undefined;
    let ignore = false;
    // A vote that ended (it expired, or the group changed) drops out
    client.removalVotes(chatId).then((list) => { if (!ignore) setVotes((list || []).filter((vote) => vote.current !== false)); })
      .catch((error) => console.error('Couldn’t load votes:', error));
    return () => { ignore = true; };
  }, [canVote, client, chatId, e2ee.messages.length, voteVersion]);
  // Votes don't arrive as messages: look again every so often while the room is visible, and when it comes back
  useWhileVisible(() => setVoteVersion((n) => n + 1), VOTES_POLL_MS, canVote);
  // One loader per photo message, kept, so a bubble doesn't fetch again on every render
  const mediaLoaders = useRef(new Map());
  const loadMedia = useCallback((messageId) => {
    if (!mediaLoaders.current.has(messageId)) {
      mediaLoaders.current.set(messageId, () => client.mediaFor(chatId, messageId));
    }
    return mediaLoaders.current.get(messageId);
  }, [client, chatId]);
  // A file is fetched only when its Download is pressed
  const loadFile = useCallback((messageId) => () => client.fileFor(chatId, messageId), [client, chatId]);
  const [pins, togglePin] = usePinnedChats(userId);

  // Opened from a friend in Friends: this must be your direct chat with them, as this device's own signed group
  // says (client.directPeer), never the server. Otherwise typing "to a friend" would reach everyone in a group.
  // undefined while checking, true when it's theirs, false when it isn't. An older chat can't be a direct chat.
  const friendId = location.state?.friendId ?? null;
  const friendName = location.state?.friendName || 'your friend';
  const [isFriendChat, setIsFriendChat] = useState(undefined);
  const [isMismatchAccepted, setIsMismatchAccepted] = useState(false);
  useEffect(() => {
    if (friendId == null || !isJoined) return undefined;
    let ignore = false;
    const check = isE2ee && client?.directPeer ? client.directPeer(chatId) : Promise.resolve(null);
    check.then((peerId) => { if (!ignore) setIsFriendChat(peerId != null && Number(peerId) === Number(friendId)); })
      .catch((error) => {
        console.error('Couldn’t check whose chat this is:', error);
        if (!ignore) setIsFriendChat(false);
      });
    return () => { ignore = true; };
  }, [friendId, isJoined, isE2ee, client, chatId]);
  const isFriendCheckOpen = friendId != null && isJoined && isFriendChat !== true && !isMismatchAccepted;

  const [newMessage, setNewMessage] = useState('');
  const [isSending, setIsSending] = useState(false);
  // share | members | requests | settings; the chat list's "Chat info" opens the room with settings showing
  const [openSheet, setOpenSheet] = useState(location.state?.openSheet ?? null);
  // A sheet opened from Chat info (Members, Requests, Invite) gets a back arrow to it; opened anywhere else, only Close
  const [sheetFromInfo, setSheetFromInfo] = useState(false);
  const [memberToOpen, setMemberToOpen] = useState(null); // a person tapped in Chat info opens on their own screen
  const openFromInfo = (name, memberId = null) => { setSheetFromInfo(true); setMemberToOpen(memberId); setOpenSheet(name); };
  const closeSheets = () => { setSheetFromInfo(false); setOpenSheet(null); };
  const backToInfo = sheetFromInfo ? () => { setSheetFromInfo(false); setOpenSheet('settings'); } : undefined;
  const [confirming, setConfirming] = useState(null); // deleteChat | leave | reset | { remove: member } | { deleteForEveryone: message }
  const [isBusy, setIsBusy] = useState(false);
  const [requestBusy, setRequestBusy] = useState(null);
  const [isCopied, setIsCopied] = useState(false);
  const [messageOptions, setMessageOptions] = useState(null); // the message whose menu is open
  const [optionsPoint, setOptionsPoint] = useState(null); // where it was right-clicked (Menu.js), or null for a sheet
  const [keyGate, setKeyGate] = useState(null); // [{ userId, status }] whose keys changed: asked before the next send
  const inputRef = useRef(null);
  const deviceJoinRequestedRef = useRef(false);
  const blockedIds = useBlockedIds();
  const roomName = useRoomName(client, chatId, chat);
  // Leaving the room: a chat set not to keep messages forgets them now (best effort, never blocks navigation)
  useEffect(() => () => {
    client?.forgetIfNotKept?.(chatId)?.catch?.((error) => console.error('Couldn’t forget this chat’s messages:', error));
  }, [client, chatId]);

  const refreshMessages = isE2ee ? e2ee.refresh : legacy.refresh;
  const isMe = useCallback((member) => (userId ? member.id === userId : member.username === username), [userId, username]);
  const otherIds = (chat?.members || []).filter((member) => !isMe(member)).map((member) => member.id);
  const [newcomerIds, acknowledgeNewcomers] = useNewcomers(chatId, otherIds, isE2ee && isJoined && Array.isArray(chat?.members));
  const [verification, refreshVerification] = useVerification(isE2ee && isJoined ? client : null, chatId, chat?.members || NO_MEMBERS,
    isMe, e2ee.messages.length);
  const changedContacts = (chat?.members || []).filter((member) => verification[member.id] === 'changed');
  // A friend you compared safety numbers with: said in the header, so "Mark as verified" visibly does something. Who the
  // chat is with comes from this device's signed group (directPeer), never from the server's chat.peer alone.
  const [devicePeerId, setDevicePeerId] = useState(null);
  useEffect(() => {
    if (!isE2ee || !isJoined || !client?.directPeer) return undefined;
    let ignore = false;
    client.directPeer(chatId).then((id) => { if (!ignore) setDevicePeerId(id); }).catch(() => { if (!ignore) setDevicePeerId(null); });
    return () => { ignore = true; };
  }, [isE2ee, isJoined, client, chatId]);
  const isPeerVerified = !!chat?.peer && devicePeerId != null && Number(devicePeerId) === Number(chat.peer.user_id)
    && verification[chat.peer.user_id] === 'verified';

  // "jon changed their pattern": decided on this device from its own memory of each person's pattern, never
  // announced by the server or by message text. Recognition only: shown after, and never instead of, the
  // security-code alert above, and without danger styling.
  const [patternChanges, setPatternChanges] = useState([]);
  useEffect(() => {
    if (!seenPatterns || !chat?.members) return undefined;
    let ignore = false;
    seenPatterns(chat.members.filter((member) => !isMe(member)))
      .then((changed) => {
        if (ignore || changed.length === 0) return;
        setPatternChanges((prev) => [...prev, ...changed.filter((c) => !prev.some((p) => p.id === c.id))]);
      })
      .catch((error) => console.error('Pattern check failed:', error));
    return () => { ignore = true; };
  }, [seenPatterns, chat?.members, isMe]);

  useEffect(() => {
    if (loadState !== 'gone') return;
    showError('This chat no longer exists, or you’re no longer in it.');
    navigate('/chat');
  }, [loadState, showError, navigate]);

  // A member whose browser isn't in the group yet asks the other members' devices to add it, once.
  useEffect(() => {
    // 'removed' while the chat still opens for us: a newer device of ours replaced this one; ask to come back
    const needsAdding = e2ee.status === 'pending' || (e2ee.status === 'removed' && loadState === 'ready');
    // A device waiting for the password can't sign a request: the password banner is the one message then, and once
    // unlocked this runs again (or the device simply joins on its next sync)
    if (!isE2ee || !client || needsPassword || !needsAdding || deviceJoinRequestedRef.current) return;
    deviceJoinRequestedRef.current = true;
    client.requestDeviceJoin(chatId).catch((error) => {
      console.error('Error requesting device join:', error);
      showError(`Couldn’t ask the other members’ devices to add this browser. ${RETRY}`);
    });
  }, [isE2ee, client, needsPassword, e2ee.status, loadState, chatId, showError]);

  // Reading the chat here clears its unread count in the list (per device). What had been read when the chat
  // opened is kept first, for the "New messages" line; it stays put while the chat is open (the room remounts per chat)
  const newestId = e2ee.messages[e2ee.messages.length - 1]?.id;
  const readThroughRef = useRef(null);
  const [readThrough, setReadThrough] = useState(null);
  useEffect(() => {
    if (!isE2ee || !isJoined || newestId == null) return;
    (async () => {
      if (readThroughRef.current === null) {
        readThroughRef.current = await client.lastSeen(chatId);
        setReadThrough(readThroughRef.current);
      }
      await client.markSeen(chatId, newestId);
    })().catch((error) => console.error('Couldn’t mark the chat read:', error));
  }, [client, chatId, isE2ee, isJoined, newestId]);

  // Grow the composer with its content; CSS caps it at about five lines.
  useLayoutEffect(() => {
    const el = inputRef.current;
    if (!el) return;
    el.style.height = 'auto';
    el.style.height = `${el.scrollHeight + el.offsetHeight - el.clientHeight}px`;
  }, [newMessage, isJoined]);

  const closeOptions = () => setMessageOptions(null);
  // A long-press doesn't move focus: put it on the message first, so closing the menu returns there
  const openOptions = (message, element, point = null) => {
    element?.focus();
    setOptionsPoint(point);
    setMessageOptions(message);
  };

  const handleCopyMessage = async () => {
    const { text } = messageOptions;
    closeOptions();
    try {
      await copyText(text);
      showSuccess('Copied');
    } catch (error) {
      console.error('Copy failed:', error);
      showError('Couldn’t copy the message.');
    }
  };

  // WhatsApp-style choices: everyone (the author, or the chat owner moderating, after a confirm) or just this device
  const handleMenuDelete = (scope) => {
    const message = messageOptions;
    closeOptions();
    if (scope === 'everyone') setConfirming({ deleteForEveryone: message });
    else deleteMessage(message, scope);
  };

  const deleteMessage = async (message, scope) => {
    try {
      if (scope === 'everyone') await client.deleteMessage(chatId, message.id);
      else await client.deleteForMe(chatId, message.id);
      await refreshMessages();
      showSuccess(scope === 'everyone' ? 'Deleted for everyone' : 'Deleted for you');
    } catch (error) {
      console.error('Error deleting message:', error);
      showError(`Couldn’t delete the message. ${RETRY}`);
    }
  };

  const handleTimer = async (seconds) => {
    try {
      await client.setTimer(chatId, seconds);
      await refreshMessages();
      showSuccess(seconds ? `Disappearing messages: ${timerLabel(seconds)}` : 'Disappearing messages turned off');
    } catch (error) {
      console.error('Error changing disappearing messages:', error);
      showError(`Couldn’t change disappearing messages. ${RETRY}`);
    }
  };

  // Photos: only where this device's encryption client can send them (E2EE, joined). Re-encoded and stripped of
  // location data by the client before anything leaves the device.
  const canSendPhotos = isE2ee && isJoined && typeof client?.sendPhoto === 'function';
  const canSendFiles = isE2ee && isJoined && typeof client?.sendFile === 'function';
  const clearAttachment = () => {
    if (photo) URL.revokeObjectURL(photo.url);
    setPhoto(null);
    setFile(null);
    setAttachError('');
  };
  const choosePhoto = async (picked) => {
    clearAttachment();
    try {
      // Re-drawn and re-encoded here at once, so a photo that can't be sent says so before Send
      setPhoto({ prepared: await preparePhoto(picked), url: URL.createObjectURL(picked) });
    } catch (error) {
      console.error('Couldn’t prepare the photo:', error);
      setAttachError(error.message); // photo.js's own words: "Choose a photo", "That photo is too big", …
    }
  };
  // The client's own limits, said before Send rather than after
  const chooseFile = (picked) => {
    clearAttachment();
    if (picked.size === 0) setAttachError('That file is empty');
    else if (picked.size > MAX_FILE_BYTES) setAttachError('Files can be up to 5 MB');
    else setFile(picked);
  };

  const handleStartVote = () => {
    const member = confirming.startVote;
    return runConfirmed(async () => {
      await client.startRemovalVote(chatId, member.id);
      setVoteVersion((n) => n + 1);
    }, 'Couldn’t start the vote.');
  };
  const handleVote = async (vote, agree) => {
    try {
      const result = await client.castRemovalVote(chatId, vote.id, agree);
      if (result?.removed) {
        showSuccess(`${vote.targetName} was removed by a vote`);
        reloadChat();
      }
    } catch (error) {
      console.error('Couldn’t record the vote:', error);
      // An ended vote says why in the client's words: "This vote has ended" or "The group changed, so this vote ended"
      showError(error.code === VOTE_ENDED ? error.message : `Couldn’t record your vote. ${RETRY}`);
    }
    setVoteVersion((n) => n + 1);
  };

  const handleSendMessage = async (e) => {
    e?.preventDefault();
    const text = newMessage.trim();
    if ((!text && !photo && !file) || isSending) return;
    setIsSending(true);
    try {
      if (isE2ee) {
        // Someone here has a device key this device hasn't seen: ask once before sending to it (receiving never waits)
        const changes = await client.keyChanges(chatId);
        if (changes.length > 0) {
          setKeyGate(changes);
          return;
        }
        // A photo or file first (encrypted, uploaded and announced by the client), then any words as their own message
        if (photo) await client.sendPhoto(chatId, photo.prepared);
        if (file) await client.sendFile(chatId, file);
        clearAttachment();
        if (text) await client.send(chatId, text);
      } else {
        if (!plaintextAllowed) throw new Error('Refusing to send without end-to-end encryption');
        const result = await apiFetch(`/api/chats/${chatId}/messages`, { method: 'POST', form: { message: text } });
        if (!result.ok) throw new Error(result.error);
      }
      setNewMessage('');
      await refreshMessages();
    } catch (error) {
      console.error('Error sending message:', error);
      const what = (photo && 'photo') || (file && 'file') || 'message';
      showError(`Couldn’t send the ${what}. ${RETRY}`);
    } finally {
      setIsSending(false);
    }
  };

  const handleSendAnyway = async () => {
    const userIds = keyGate.map((change) => change.userId);
    setKeyGate(null);
    try {
      await client.acceptKeys(chatId, userIds);
    } catch (error) {
      console.error('Couldn’t accept the new safety numbers:', error);
      showError(`Couldn’t send the message. ${RETRY}`);
      return;
    }
    handleSendMessage();
  };

  const handleComposerKeyDown = (e) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
      e.preventDefault();
      handleSendMessage();
    }
  };

  const handleCopyCode = async () => {
    try {
      const code = joinCodeWithKey(chat.join_code, roomName.nameKey);
      await copyText(code);
      setIsCopied(true);
      setTimeout(() => setIsCopied(false), COPIED_MS);
      showSuccess('Join code copied');
    } catch (error) {
      console.error('Copy failed:', error);
      showError('Couldn’t copy the join code. Select it and copy it instead.');
    }
  };

  // "Allow more than 2 people": a group starts as two, and the server lets no one else in until the owner turns this on
  const setAllowMore = async (isOn) => {
    const result = await apiFetch(`/api/chats/${chatId}/settings`, { method: 'POST', json: { is_group: isOn } });
    if (!result.ok) {
      showError(`Couldn’t change the setting. ${RETRY}`);
      return false;
    }
    setChat((prev) => ({ ...prev, is_group: result.data.chat.is_group }));
    showSuccess(result.data.chat.is_group ? 'Group chat turned on' : 'Group chat turned off');
    return true;
  };
  const handleGroupToggle = (e) => setAllowMore(e.target.checked);

  const closeConfirm = useCallback(() => setConfirming(null), []);

  const runConfirmed = async (work, failure) => {
    setIsBusy(true);
    try {
      await work();
    } catch (error) {
      console.error(failure, error);
      showError(`${failure} ${RETRY}`);
    } finally {
      setIsBusy(false);
      setConfirming(null);
    }
  };

  // A friend's chat: blocked first, so they can't write again, then deleted for both (their device erases it on sync)
  const handleDeleteAndBlock = () => {
    const member = confirming.deleteAndBlock;
    return runConfirmed(async () => {
      const blocked = await apiFetch('/api/safety/blocks', { method: 'POST', json: { user_id: member.id } });
      if (!blocked.ok) throw new Error(blocked.error);
      const deleted = await apiFetch(`/api/chats/${chatId}/delete`, { method: 'POST' });
      if (!deleted.ok) {
        showError('Blocked, but the chat couldn’t be deleted. Try again from Chat info.');
        return;
      }
      showSuccess(`Chat deleted and ${member.username} blocked`);
      navigate('/chat');
    }, 'Couldn’t delete the chat.');
  };

  const handleDeleteChat = () => runConfirmed(async () => {
    const result = await apiFetch(`/api/chats/${chatId}/delete`, { method: 'POST' });
    if (!result.ok) throw new Error(result.error);
    showSuccess('Chat deleted');
    navigate('/chat');
  }, 'Couldn’t delete the chat.');

  // The owner's device takes back the change no device could apply, then everyone's copy catches up. Who sent it is only
  // the server's record, so the owner is asked about them, never told it's certain
  const handleRepair = async () => {
    setIsBusy(true);
    try {
      const senderId = await client.repair(chatId);
      e2ee.refresh();
      reloadChat();
      const sender = chat.kind !== 'direct' && (chat.members || []).find((member) => member.id === senderId);
      if (sender) setConfirming({ remove: sender, brokeChat: true }); // says it's repaired too: a toast would cover it
      else showSuccess('Chat repaired');
    } catch (error) {
      console.error('Couldn’t repair the chat:', error);
      showError(`Couldn’t repair the chat. ${RETRY}`);
    } finally {
      setIsBusy(false);
    }
  };

  const handleLeave = () => runConfirmed(async () => {
    await client.leave(chatId);
    showSuccess('You left the chat');
    navigate('/chat');
  }, 'Couldn’t leave the chat.');

  const handleRemoveMember = () => {
    const member = confirming.remove;
    return runConfirmed(async () => {
      if (isE2ee) {
        await client.removeUser(chatId, member.id);
      } else {
        const result = await apiFetch(`/api/chats/${chatId}/members/${member.id}/remove`, { method: 'POST' });
        if (!result.ok) throw new Error(result.error);
      }
      showSuccess(`${member.username} removed`);
      reloadChat();
    }, `Couldn’t remove ${member.username}.`);
  };

  // isAllowed: the owner just turned on "Allow more than 2 people" for this request
  const handleJoinRequest = async (request, action, isAllowed = false) => {
    // Approving someone into a chat still set to two people: ask the owner to open it up, or they'd never get in
    if (action === 'approve' && !isAllowed && isOwner && request.needs_group) {
      setConfirming({ allowMore: request });
      return;
    }
    setRequestBusy({ id: request.id, action });
    try {
      if (action === 'decline') {
        await client.declineJoinRequest(chatId, request.id);
        showSuccess('Request declined');
      } else if (await client.approveJoinRequests(chatId, [request.id])) {
        showSuccess(request.is_member ? `Added ${request.username}’s new device` : `${request.username} added`);
        reloadChat();
        refreshMessages();
      } else if (!request.ready && !request.is_member) {
        showSuccess(`You approved ${request.username}. They’ll join once every member has approved.`);
      } else {
        showError('That request was already handled.');
      }
    } catch (error) {
      console.error(`Error (${action}) on join request:`, error);
      showError(`Couldn’t ${action} ${request.username}. ${RETRY}`);
    } finally {
      setRequestBusy(null);
      joinRequests.reload();
    }
  };

  // The header and composer float over the history: reserve exactly their height, whatever the text size or a
  // growing message, so nothing hides behind them and no empty band sits under the header
  const roomRef = useRef(null);
  useLayoutEffect(() => {
    const room = roomRef.current;
    if (!room || typeof ResizeObserver === 'undefined') return undefined;
    const bar = room.querySelector('.room-bar');
    const foot = room.querySelector('.room-composer, .room-readonly');
    const measure = () => {
      if (bar) room.style.setProperty('--room-bar-measured', `${bar.offsetTop + bar.offsetHeight + FLOAT_GAP_PX}px`);
      if (foot) room.style.setProperty('--room-composer-measured', `${room.clientHeight - foot.offsetTop + FLOAT_GAP_PX}px`);
    };
    measure();
    const observer = new ResizeObserver(measure);
    [room, bar, foot].filter(Boolean).forEach((element) => observer.observe(element));
    return () => observer.disconnect();
  }, [loadState, isJoined, isE2ee]);

  if (loadState === 'loading' || loadState === 'gone') {
    return <div className="room"><Spinner label="Loading chat" /></div>;
  }

  if (loadState === 'failed') {
    return (
      <div className="room">
        <RoomNotice title="Couldn’t load this chat">
          <p>{RETRY}</p>
          <button type="button" className="btn btn-secondary" onClick={retryChat}>Try again</button>
        </RoomNotice>
      </div>
    );
  }

  const memberCount = chat.members?.length || chat.member_count || 0;
  const isOwner = !!chat.is_owner;
  const ownerName = (chat.members || []).find((m) => m.is_owner)?.username || 'the owner';
  const requestCount = joinRequests.requests.length;
  const peer = chat.peer || null; // a chat with a friend: shown as them, never gains members
  const roomTitle = roomName.resolved?.text || 'Encrypted chat';
  const canOpenInfo = isE2ee && isJoined;
  const legacyMessages = legacy.messages.map((m) => ({
    // senderId too: runs (names, times) and blocking follow the account, as in end-to-end encrypted chats
    id: m.id, text: m.text, timestamp: m.timestamp, sender: m.sender, senderId: m.sender_id,
    own: userId ? m.sender_id === userId : m.sender === username,
  }));
  const now = Date.now();
  const messages = (isE2ee ? e2ee.messages : legacyMessages)
    .filter((m) => !m.expiresAt || m.expiresAt > now)
    .map((m) => (m.senderId && blockedIds.has(m.senderId) ? { ...m, blocked: true } : m));
  const others = (chat.members || []).filter((member) => !isMe(member));
  const newcomers = others.filter((member) => newcomerIds.includes(member.id) && verification[member.id] !== 'verified');
  const showVerifyNudge = isE2ee && isJoined && newcomers.length > 0;
  // Your own messages from any of your devices, or anyone's as the chat owner
  const canDeleteForEveryone = (message) => message.own || (userId && message.senderId === userId) || isOwner;
  // Clear chat history for everyone: one encrypted instruction (the owner's clears everyone's messages, a member's their
  // own); this device clears everything, others see one line saying so
  const clearForEveryone = () => client.clearForEveryone(chatId);
  const nameOf = (id) => (chat.members || []).find((member) => member.id === id)?.username || 'Someone';

  const renderBody = () => {
    if (isDowngraded) {
      return (
        <RoomNotice title="Encryption warning">
          <p>Shield’s server now says this chat isn’t end-to-end encrypted, but this browser holds its encryption keys.</p>
          <p>To protect you, sending is turned off here. Nothing was sent without encryption.</p>
        </RoomNotice>
      );
    }
    if (isE2ee && e2eeError) {
      return (
        <RoomNotice title="Encrypted chats are unavailable">
          <p>{e2eeError}</p>
          {retryE2EE && <button type="button" className="btn btn-secondary" onClick={retryE2EE}>Try again</button>}
        </RoomNotice>
      );
    }
    if (isE2ee && (!ready || e2ee.status === 'loading')) return <Spinner label="Loading messages" />;
    if (isE2ee && e2ee.status === 'pending' && needsPassword) {
      return (
        // Signed in without the password here, or the page reloaded before the device signed itself
        <RoomNotice title="Connecting this device">
          <PasswordUnlock />
        </RoomNotice>
      );
    }
    if (isE2ee && e2ee.status === 'pending') {
      return (
        // Nobody approves anything: the device joins by itself (external commit), or a member's device adds it
        <RoomNotice title="Connecting this device">
          <p>This device joins the chat by itself in a moment. Nobody has to approve it.</p>
          <p>Earlier messages won’t appear here.</p>
        </RoomNotice>
      );
    }
    if (isE2ee && e2ee.status === 'unconfirmed') {
      return (
        // A friend chat whose redeemer couldn't prove they held one of this device's friend codes (friendship.js)
        <RoomNotice title="Couldn’t confirm this friend">
          <p>This chat says you added each other with a friend code, but this device couldn’t confirm that code was one
            you made. It won’t join the chat.</p>
          <p>If you did give them a code, make a new one on this device and ask them to add you again.</p>
        </RoomNotice>
      );
    }
    if (isE2ee && e2ee.status === 'replaced') {
      return (
        // This device was replaced while its own sign-in never ended: nobody here switched devices (re-audit N1)
        <RoomNotice title="Another device joined this chat as you">
          <p>Device #{e2ee.replaced?.byDeviceId ?? '?'} took this device’s place in the chat while you were still signed in
            here. If that wasn’t you, change your password now and remove that device in Account → Devices.</p>
          <button type="button" className="btn btn-secondary"
            onClick={() => client.rejoin(chatId).then(() => e2ee.refresh(), (error) => console.error('Couldn’t rejoin:', error))}>
            That was me: use this device again
          </button>
        </RoomNotice>
      );
    }
    if (isE2ee && e2ee.status === 'removed') {
      return (
        // The server still lets us in, so we weren't removed: a device we signed in on later replaced this one
        <RoomNotice title="Rejoining this chat">
          <p>You signed in on another device, which took this one’s place in the chat. It’s rejoining by itself now.</p>
          <p>Messages it already had are kept.</p>
        </RoomNotice>
      );
    }
    if (isE2ee && e2ee.status === 'broken' && brokenBy) {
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
    if (isE2ee && e2ee.status === 'error') {
      return (
        <RoomNotice title="Couldn’t load messages">
          <p>Check your connection. Shield keeps trying in the background.</p>
        </RoomNotice>
      );
    }
    if (isFriendCheckOpen && isFriendChat === undefined) return <Spinner label="Checking this chat" />;
    if (isFriendCheckOpen) {
      return (
        <RoomNotice title={`This isn’t your chat with ${friendName}`}>
          <p>
            You opened this from <bdi>{friendName}</bdi> in Friends, but it isn’t your personal chat with them. Messages
            here go to everyone in it.
          </p>
          <div className="room-note-actions">
            <button type="button" className="btn btn-primary" onClick={() => navigate(-1)}>Go back</button>
            <button type="button" className="btn btn-quiet" onClick={() => setIsMismatchAccepted(true)}>Open it anyway</button>
          </div>
        </RoomNotice>
      );
    }
    return (
      <>
        {isE2ee && e2ee.status === 'unreadable' && (
          <p className="room-legacy-note" role="status">
            <strong>This version of Shield can’t open this chat.</strong> You can still read it. Update or reload Shield
            to carry on. Don’t leave the chat: that deletes its messages here.
          </p>
        )}
        {isE2ee && e2ee.status === 'broken' && (
          <RepairNotice isOwner={isOwner} ownerName={ownerName} isBusy={isBusy} onRepair={handleRepair}
            onLeave={chat.kind === 'direct' ? undefined : () => setConfirming('leave')} />
        )}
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
        {showVerifyNudge && (
          <div className="room-legacy-note" role="note">
            <p>
              {newcomers.map((member) => member.username).join(', ')} joined. Compare safety numbers with
              {newcomers.length === 1 ? ' them' : ' each of them'} in Members, in person or on a call, before sharing
              anything private.
            </p>
            <div className="room-note-actions">
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => setOpenSheet('members')}>
                Verify people
              </button>
              <button type="button" className="btn btn-quiet btn-sm" onClick={acknowledgeNewcomers}>Not now</button>
            </div>
          </div>
        )}
        <RemovalVotes
          votes={votes.map((v) => ({ ...v, startedBy: typeof v.startedBy === 'number' ? nameOf(v.startedBy) : v.startedBy }))}
          onVote={handleVote}
        />
        <MessageList
          messages={messages}
          onOptions={isE2ee && isJoined ? openOptions : undefined}
          isDirect={!!peer}
          notice={isE2ee ? 'e2ee' : 'older'}
          newAfterId={readThrough}
          loadMedia={typeof client?.mediaFor === 'function' ? loadMedia : undefined}
          loadFile={typeof client?.fileFor === 'function' ? loadFile : undefined}
          onSafetyNumber={isE2ee && isJoined ? () => setOpenSheet('members') : undefined}
          empty={(
            <div className="empty-state room-empty">
              <h2>No messages yet</h2>
              <p>{isE2ee ? 'History lives on your devices: a new browser starts empty.' : 'This older chat is read-only.'}</p>
            </div>
          )}
        />
      </>
    );
  };

  return (
    <div className="room" ref={roomRef}>
      <div className="room-bar">
        <Link to="/chat" className="btn-icon room-back" aria-label="Back to chats">
          <FontAwesomeIcon icon="arrow-left" aria-hidden="true" />
        </Link>
        <div className="room-heading">
          {/* Tapping the pattern or name opens chat info, in every chat (a button over the heading keeps the h1 a heading) */}
          <button type="button" className="room-heading-hit" onClick={() => setOpenSheet('settings')}
            aria-label={`Chat info, ${roomTitle}`} />
          <Avatar seed={peer ? `user:${peer.user_id}` : `chat:${chatId}`} variant={peer?.pattern_variant} label={roomTitle}
            className="room-avatar" />
          <div className="room-heading-text">
            <h1 className={`room-title${roomName.resolved?.text ? '' : ' name-hidden'}`}><bdi>{roomTitle}</bdi></h1>
            {roomName.resolved?.warning ? (
              <p className="room-meta room-name-warning" role="note">
                <FontAwesomeIcon icon="exclamation-triangle" aria-hidden="true" /> {roomName.resolved.warning}
              </p>
            ) : (
              // How many people (a friend's chat needs none) and the timer when messages disappear. The encryption state
              // is said once, by the pill at the top of the history, never again here
              (!peer || isPeerVerified || (isE2ee && e2ee.timer > 0)) && (
              <p className="room-meta room-subtitle">
                {!peer && <span>{memberCount} {memberCount === 1 ? 'member' : 'members'}</span>}
                {isPeerVerified && <span className="room-verified"><FontAwesomeIcon icon="check-circle" aria-hidden="true" /> Verified</span>}
                {isE2ee && e2ee.timer > 0 && (
                  <span className="room-subtitle-timer">
                    <FontAwesomeIcon icon="clock" aria-hidden="true" />
                    <span aria-hidden="true">{timerLabel(e2ee.timer).replace(/ days?$/, 'd').replace(/ hours?$/, 'h')}</span>
                    <span className="visually-hidden">Disappearing messages: {timerLabel(e2ee.timer)}</span>
                  </span>
                )}
              </p>
              )
            )}
          </div>
        </div>
        <div className="room-actions">
          {requestCount > 0 && (
            <button type="button" className="btn btn-secondary btn-sm room-requests" onClick={() => setOpenSheet('requests')}>
              Requests <span className="badge badge-accent">{requestCount}</span>
            </button>
          )}
        </div>
      </div>

      {renderBody()}

      {/* Only end-to-end encrypted chats take new messages: older server-encrypted chats say why, where you'd type */}
      {!isE2ee && loadState === 'ready' && (
        <p className="room-readonly" role="note">
          This chat is read-only now. Start a new chat, which is end-to-end encrypted, to keep talking.
        </p>
      )}
      {isJoined && isE2ee && !isFriendCheckOpen && (
        <form className="room-composer" onSubmit={handleSendMessage}>
          {canSendPhotos && <AttachButton canFile={canSendFiles} onPhoto={choosePhoto} onFile={chooseFile} disabled={isSending} />}
          {attachError && <p className="room-photo-error" role="alert">{attachError}</p>}
          {photo && (
            <div className="room-photo-preview">
              <img src={photo.url} alt="" />
              <button type="button" className="btn-icon" aria-label="Remove the photo" onClick={clearAttachment} disabled={isSending}>
                <FontAwesomeIcon icon="times" aria-hidden="true" />
              </button>
            </div>
          )}
          {file && (
            <div className="room-photo-preview room-file-preview">
              <span className="file-icon" aria-hidden="true"><FontAwesomeIcon icon="file" /></span>
              <span className="file-main">
                <span className="file-name"><bdi>{file.name}</bdi></span>
                <span className="file-size">{fileSize(file.size)}</span>
              </span>
              <button type="button" className="btn-icon" aria-label="Remove the file" onClick={clearAttachment} disabled={isSending}>
                <FontAwesomeIcon icon="times" aria-hidden="true" />
              </button>
            </div>
          )}
          <textarea
            ref={inputRef}
            rows={1}
            className="form-control room-input"
            value={newMessage}
            onChange={(e) => setNewMessage(e.target.value)}
            onKeyDown={handleComposerKeyDown}
            maxLength={isE2ee ? MAX_E2EE_LENGTH : undefined}
            placeholder="Message"
            aria-label="Message"
          />
          <button
            type="submit"
            className="btn btn-primary btn-icon-primary"
            disabled={isSending || (!newMessage.trim() && !photo && !file)}
            aria-label="Send"
          >
            <FontAwesomeIcon icon={isSending ? 'sync' : 'paper-plane'} className={isSending ? 'btn-spinner' : undefined} aria-hidden="true" />
          </button>
        </form>
      )}

      {openSheet === 'share' && (
        <Sheet title="Invite people" onClose={closeSheets} onBack={backToInfo} backLabel="Chat info">
          <div className="form-group">
            <p className="form-label">Join code</p>
            <div className="code-display">
              <JoinCode code={joinCodeWithKey(chat.join_code, roomName.nameKey)} />
              <button type="button" className="btn-icon" onClick={handleCopyCode} aria-label="Copy join code">
                <FontAwesomeIcon icon={isCopied ? 'check' : 'copy'} aria-hidden="true" />
              </button>
            </div>
          </div>
          {isOwner && (
            <label className="check">
              <input type="checkbox" checked={!!chat.is_group} onChange={handleGroupToggle} />
              <span>Allow more than 2 people (group chat)</span>
            </label>
          )}
          <p className="form-text">
            {isE2ee
              ? `Only share this code with people you trust. A member approves each person before they can read anything.${
                roomName.nameKey ? ' The part after the dot unlocks the chat’s name; Shield’s server never sees it.'
                  : ' This device doesn’t hold the chat’s name key, so people who join with this code won’t see its name.'}`
              : 'Only share this code with people you trust. Anyone with it can join.'}
          </p>
        </Sheet>
      )}

      {/* Hidden while a confirmation is open so one Escape doesn't close both. */}
      {openSheet === 'members' && !confirming && (
        <MembersSheet
          chat={chat}
          client={isE2ee && isJoined ? client : null}
          isMe={isMe}
          onClose={closeSheets}
          onBack={backToInfo}
          initialMemberId={memberToOpen ?? (peer && sheetFromInfo ? peer.user_id : null)}
          onInvite={peer ? undefined : () => openFromInfo('share')}
          onRemove={(member) => setConfirming({ remove: member })}
          isDirect={!!peer}
          onDeleteAndBlock={(member) => { closeSheets(); setConfirming({ deleteAndBlock: member }); }}
          onVerified={refreshVerification}
          onStartVote={canVote ? (member) => { closeSheets(); setConfirming({ startVote: member }); } : undefined}
        />
      )}

      {openSheet === 'settings' && (
        <ChatSettingsSheet
          client={client}
          chatId={chatId}
          timer={e2ee.timer}
          onTimer={handleTimer}
          onSafetyNumbers={() => openFromInfo('members')}
          onInvite={peer || !canOpenInfo ? undefined : () => openFromInfo('share')}
          isEncrypted={canOpenInfo}
          onMembers={(memberId) => openFromInfo('members', memberId)}
          rule={peer ? null : chat.kind === 'community'
            ? 'This is a community: only its owner adds and removes people.'
            : chat.is_e2ee ? 'In this group, someone new joins only after every member approves.' : null}
          isPinned={pins.includes(Number(chatId))}
          onPin={() => { if (!togglePin(Number(chatId))) showError(`You can pin up to ${PIN_LIMIT} chats. Unpin one first.`); }}
          requestCount={isOwner || chat.kind !== 'community' ? requestCount : 0}
          onRequests={() => openFromInfo('requests')}
          members={chat.members || []}
          verification={verification}
          isMe={isMe}
          hero={{
            avatar: <Avatar seed={peer ? `user:${peer.user_id}` : `chat:${chatId}`} variant={peer?.pattern_variant}
              label={roomTitle} className="chat-info-avatar" />,
            name: roomTitle,
            subtitle: !isE2ee ? 'not end-to-end encrypted' : peer ? (isPeerVerified ? 'Verified · end-to-end encrypted' : 'end-to-end encrypted')
              : `${memberCount} ${memberCount === 1 ? 'member' : 'members'}`,
          }}
          isDirect={!!peer}
          onCleared={() => { setOpenSheet(null); refreshMessages(); }}
          isOwner={isOwner}
          onClearForEveryone={canOpenInfo ? clearForEveryone : undefined}
          // A friend's chat is either friend's to delete; a group or community only its owner's (chats.delete_chat)
          actions={[isOwner || peer
            ? { label: 'Delete chat', icon: 'trash-alt', danger: true, onClick: () => { setOpenSheet(null); setConfirming('deleteChat'); } }
            : { label: 'Leave chat', icon: 'sign-out-alt', danger: true, onClick: () => { setOpenSheet(null); setConfirming('leave'); } }]}
          onClose={() => setOpenSheet(null)}
        />
      )}

      {messageOptions && (
        <MessageMenu
          message={messageOptions}
          canDeleteForEveryone={canDeleteForEveryone(messageOptions)}
          ownerNote={isOwner && !messageOptions.own && messageOptions.senderId !== userId}
          point={optionsPoint}
          onCopy={handleCopyMessage}
          onDelete={handleMenuDelete}
          onClose={closeOptions}
        />
      )}

      {confirming?.deleteForEveryone && (
        <ConfirmDialog
          danger
          title="Delete for everyone?"
          body="Deletes it from everyone’s devices in this chat. Anyone who already saw or copied it keeps it."
          confirmLabel="Delete for everyone"
          onConfirm={() => { setConfirming(null); deleteMessage(confirming.deleteForEveryone, 'everyone'); }}
          onCancel={closeConfirm}
        />
      )}

      {keyGate && (
        // A verified person's change, or a new account key, leads with checking; either way the draft stays until you choose
        <ConfirmDialog
          {...keyGateWords(keyGate, nameOf)}
          confirmLabel="Send anyway"
          cancelPrimary={keyGate.some((change) => change.status === 'changed' || change.newAccountKey)}
          onCancel={() => { setKeyGate(null); setOpenSheet('members'); }}
          onDismiss={() => setKeyGate(null)}
          onConfirm={handleSendAnyway}
        />
      )}

      {openSheet === 'requests' && (
        <JoinRequestsSheet
          requests={joinRequests.requests}
          myId={userId}
          busy={requestBusy}
          onApprove={(request) => handleJoinRequest(request, 'approve')}
          onDecline={(request) => handleJoinRequest(request, 'decline')}
          isOwner={isOwner}
          ownerName={ownerName}
          onAllowMore={async (request) => { if (await setAllowMore(true)) await handleJoinRequest(request, 'approve', true); }}
          onClose={closeSheets}
          onBack={backToInfo}
        />
      )}

      {confirming?.allowMore && (
        <ConfirmDialog
          busy={isBusy}
          title="Let more than 2 people into this chat?"
          body={`Turns on Allow more than 2 people, then approves ${confirming.allowMore.username}.`}
          confirmLabel="Turn on and approve"
          onConfirm={() => runConfirmed(async () => {
            if (await setAllowMore(true)) await handleJoinRequest(confirming.allowMore, 'approve', true);
          }, 'Couldn’t approve.')}
          onCancel={closeConfirm}
        />
      )}

      {confirming?.startVote && (
        <ConfirmDialog
          busy={isBusy}
          title={`Start a vote to remove ${confirming.startVote.username}?`}
          body={`Everyone else in the group has to agree. ${confirming.startVote.username} isn’t shown the vote.`}
          confirmLabel="Start vote"
          onConfirm={handleStartVote}
          onCancel={closeConfirm}
        />
      )}

      {confirming?.deleteAndBlock && (
        <ConfirmDialog
          danger
          busy={isBusy}
          title={`Delete chat and block ${confirming.deleteAndBlock.username}?`}
          body={`Deletes this chat and its messages for both of you. ${confirming.deleteAndBlock.username}’s device erases it the next time it’s online. Anything they already saw or copied stays with them. They’re blocked and aren’t told.`}
          confirmLabel="Delete and block"
          onConfirm={handleDeleteAndBlock}
          onCancel={closeConfirm}
        />
      )}

      {confirming === 'deleteChat' && (
        <ConfirmDialog
          danger
          busy={isBusy}
          title="Delete this chat?"
          body="Everyone in it loses the chat and its messages. This can’t be undone."
          confirmLabel="Delete chat"
          onConfirm={handleDeleteChat}
          onCancel={closeConfirm}
        />
      )}

      {confirming === 'leave' && (
        <ConfirmDialog
          danger
          busy={isBusy}
          title="Leave this chat?"
          body="You’ll stop receiving its messages, and the ones on this device are deleted. To come back, you’d need the join code and a member’s approval."
          confirmLabel="Leave chat"
          onConfirm={handleLeave}
          onCancel={closeConfirm}
        />
      )}

      {confirming?.remove && (
        <ConfirmDialog
          danger
          busy={isBusy}
          title={`Remove ${confirming.remove.username}?`}
          body={confirming.brokeChat
            ? 'The chat is repaired. According to Shield’s server, they sent the change that stopped this chat. If you keep them, they could do it again.'
            : isE2ee
            ? 'Their devices are removed from the chat’s encryption and can’t read new messages.'
            : 'They’ll lose access to this chat and its messages.'}
          confirmLabel="Remove"
          onConfirm={handleRemoveMember}
          onCancel={closeConfirm}
        />
      )}
    </div>
  );
};

// Keyed by chat id so moving between rooms never carries one room's state into the next.
const ChatRoom = () => {
  const { chatId } = useParams();
  return <Room key={chatId} chatId={chatId} />;
};

export default ChatRoom;
