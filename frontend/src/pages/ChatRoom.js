import React, { useState, useEffect, useLayoutEffect, useRef, useCallback } from 'react';
import { useParams, Link, useLocation, useNavigate } from 'react-router-dom';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import { useAuth } from '../contexts/AuthContext';
import { useNotification } from '../contexts/NotificationContext';
import { useE2EE } from '../contexts/E2EEContext';
import usePinnedChats, { PIN_LIMIT } from '../usePinnedChats';
import { apiFetch } from '../api';
import { copyText } from '../copyText';
import MessageList from '../components/MessageList';
import MessageMenu from '../components/MessageMenu';
import MembersSheet, { useVerification } from '../components/MembersSheet';
import RemovalVotes from '../components/RemovalVotes';
import RepairNotice from '../components/RepairNotice';
import RoomAlerts from '../components/RoomAlerts';
import RoomComposer, { useComposer } from '../components/RoomComposer';
import RoomDialogs from '../components/RoomDialogs';
import { RoomNotice, Spinner, accountKeyName, roomStatusNotice } from '../components/RoomStatus';
import InviteSheet from '../components/InviteSheet';
import JoinRequestsSheet from '../components/JoinRequestsSheet';
import { timerLabel } from '../e2ee/records';
import ChatSettingsSheet from '../components/ChatSettingsSheet';
import Avatar from '../components/Avatar';
import { VOTE_ENDED } from '../e2ee/codes';
import {
  NO_MEMBERS, useBlockedIds, useChat, useE2EEMessages, useJoinRequests, useKnownE2EE, useLegacyMessages, useNewcomers,
  useRemovalVotes, useRoomName,
} from './chatRoomData';
import './ChatRoom.css';

const RETRY = 'Check your connection and try again.';

const FLOAT_GAP_PX = 12;

const Room = ({ chatId }) => {
  const navigate = useNavigate();
  const location = useLocation();
  const { username, userId } = useAuth();
  const { showError, showSuccess } = useNotification();
  const {
    client, ready, error: e2eeError, retry: retryE2EE, isKnownE2EE, seenPatterns, brokenReason, needsPassword,
  } = useE2EE();
  const { chat, loadState, reload: reloadChat, retry: retryChat } = useChat(chatId);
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
  // Votes to remove someone (groups only; the client and server keep them from the person they're about)
  const canVote = isE2ee && isJoined && chat?.kind === 'group' && typeof client?.removalVotes === 'function';
  const { votes, reload: reloadVotes } = useRemovalVotes(chatId, client, canVote);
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
  const [messageOptions, setMessageOptions] = useState(null); // the message whose menu is open
  const [optionsPoint, setOptionsPoint] = useState(null); // where it was right-clicked (Menu.js), or null for a sheet
  const deviceJoinRequestedRef = useRef(false);
  const blockedIds = useBlockedIds();
  const roomName = useRoomName(client, chatId, chat);
  // Leaving the room: a chat set not to keep messages forgets them now (best effort, never blocks navigation)
  useEffect(() => () => {
    client?.forgetIfNotKept?.(chatId)?.catch?.((error) => console.error('Couldn’t forget this chat’s messages:', error));
  }, [client, chatId]);

  const refreshMessages = isE2ee ? e2ee.refresh : legacy.refresh;
  const composer = useComposer(chatId, client, refreshMessages);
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

  const handleStartVote = () => {
    const member = confirming.startVote;
    return runConfirmed(async () => {
      await client.startRemovalVote(chatId, member.id);
      await reloadVotes();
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
    reloadVotes();
  };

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

  const handleJoinRequest = async (request, action) => {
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
  const isAlone = canOpenInfo && !peer && isOwner && memberCount === 1; // nobody finds the way in without its code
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
    const notice = roomStatusNotice({
      isE2ee, isDowngraded, isReady: ready, status: e2ee.status, replacedBy: e2ee.replaced?.byDeviceId, brokenBy, needsPassword,
      error: e2eeError, onRetry: retryE2EE,
      onRejoin: () => client.rejoin(chatId).then(() => e2ee.refresh(), (error) => console.error('Couldn’t rejoin:', error)),
    });
    if (notice) return notice;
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
        <RoomAlerts changedContacts={changedContacts} patternChanges={patternChanges} newcomers={showVerifyNudge ? newcomers : []}
          onVerify={() => setOpenSheet('members')} onDismissNewcomers={acknowledgeNewcomers} />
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
          empty={isAlone ? (
            <div className="empty-state room-empty">
              <h2>It’s just you here</h2>
              <p>Share the join code with people you trust. You approve each of them before they can read anything.</p>
              <button type="button" className="btn btn-primary" onClick={() => setOpenSheet('share')}>
                <FontAwesomeIcon icon="user-plus" aria-hidden="true" /> Invite people
              </button>
            </div>
          ) : (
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
          {isAlone && messages.length > 0 && (
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => setOpenSheet('share')}>Invite</button>
          )}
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
        <RoomComposer composer={composer} client={client} nameOf={nameOf} onCheckPeople={() => setOpenSheet('members')} />
      )}

      {openSheet === 'share' && (
        <InviteSheet joinCode={chat.join_code} nameKey={roomName.nameKey} isE2ee={isE2ee} onClose={closeSheets} onBack={backToInfo} />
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

      {openSheet === 'requests' && (
        <JoinRequestsSheet
          requests={joinRequests.requests}
          myId={userId}
          busy={requestBusy}
          onApprove={(request) => handleJoinRequest(request, 'approve')}
          onDecline={(request) => handleJoinRequest(request, 'decline')}
          onClose={closeSheets}
          onBack={backToInfo}
        />
      )}

      <RoomDialogs
        confirming={confirming}
        isBusy={isBusy}
        isE2ee={isE2ee}
        onCancel={closeConfirm}
        onDeleteForEveryone={(message) => { setConfirming(null); deleteMessage(message, 'everyone'); }}
        onStartVote={handleStartVote}
        onDeleteAndBlock={handleDeleteAndBlock}
        onDeleteChat={handleDeleteChat}
        onLeave={handleLeave}
        onRemove={handleRemoveMember}
      />
    </div>
  );
};

// Keyed by chat id so moving between rooms never carries one room's state into the next.
const ChatRoom = () => {
  const { chatId } = useParams();
  return <Room key={chatId} chatId={chatId} />;
};

export default ChatRoom;
