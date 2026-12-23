import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import Sheet from './Sheet';
import Avatar from './Avatar';
import ConfirmDialog from './ConfirmDialog';
import { apiFetch, NETWORK_ERROR } from '../api';
import { useNotification } from '../contexts/NotificationContext';

const NO_MEMBERS = []; // stable fallback: a fresh [] would re-run the security-code effect every render

// Safety numbers come from this browser's copy of the group: only meaningful once it has joined.
function useSafetyNumbers(client, chatId, members, isMe) {
  const [codes, setCodes] = useState({});
  useEffect(() => {
    if (!client) return undefined;
    let ignore = false;
    const others = members.filter((member) => !isMe(member));
    Promise.all(others.map((member) => client.safetyNumber(chatId, member.id).catch((error) => {
      console.error(`Couldn't compute the safety number for ${member.username}:`, error);
      return null;
    }))).then((numbers) => {
      if (!ignore) setCodes(Object.fromEntries(others.map((member, i) => [member.id, numbers[i]])));
    });
    return () => { ignore = true; };
  }, [client, chatId, members, isMe]);
  return codes;
}

// 'unverified' | 'verified' | 'changed' per member, from keys this browser pinned when the user verified them
export function useVerification(client, chatId, members, isMe, refreshKey) {
  const [statuses, setStatuses] = useState({});
  const [version, setVersion] = useState(0);
  useEffect(() => {
    if (!client) return undefined;
    let ignore = false;
    const others = members.filter((member) => !isMe(member));
    Promise.all(others.map((member) => client.verificationStatus(chatId, member.id).catch(() => 'unverified')))
      .then((values) => {
        if (!ignore) setStatuses(Object.fromEntries(others.map((member, i) => [member.id, values[i]])));
      });
    return () => { ignore = true; };
  }, [client, chatId, members, isMe, refreshKey, version]);
  const refresh = useCallback(() => setVersion((n) => n + 1), []);
  return [statuses, refresh];
}

// Who actually holds keys in the chat's encryption group, from this browser's copy of it (not the server's word)
function useGroupMembers(client, chatId) {
  const [users, setUsers] = useState(null);
  useEffect(() => {
    if (!client) return undefined;
    let ignore = false;
    client.groupMembers(chatId).then(
      (leaves) => {
        if (ignore) return;
        const byUser = new Map(leaves.map((leaf) => [leaf.userId, { id: leaf.userId, username: leaf.username }]));
        setUsers([...byUser.values()]);
      },
      (error) => console.error('Couldn’t read the encryption group:', error),
    );
    return () => { ignore = true; };
  }, [client, chatId]);
  return users;
}

const BLOCK_EFFECT = 'They won’t be able to join chats you own or send you join requests. What they write to you directly never '
  + 'arrives, not even if you unblock them later. They won’t be told.';

// Block someone, after a confirmation. For the chat's owner it's "Remove and block": once the block is saved,
// onBlocked hands over to the existing remove flow, which confirms and removes them.
function useBlock(onBlocked) {
  const { showSuccess, showError } = useNotification();
  const [member, setMember] = useState(null);
  const [isBusy, setIsBusy] = useState(false);
  const confirm = async () => {
    setIsBusy(true);
    const result = await apiFetch('/api/safety/blocks', { method: 'POST', json: { user_id: member.id } });
    setIsBusy(false);
    setMember(null);
    if (!result.ok) {
      showError(result.status === 0 ? NETWORK_ERROR : `Couldn’t block ${member.username}. Try again.`);
      return;
    }
    showSuccess(`${member.username} blocked`);
    onBlocked(member);
  };
  return { member, isBusy, ask: setMember, cancel: () => setMember(null), confirm };
}

/**
 * client: the E2EE client for encrypted chats, null for older server-encrypted ones.
 * isMe(member) tells this user's own row apart.
 */
/** Where safety-number verification stands for one person, the same in Chat info and Members. Changed is the one
 *  warning: red, its full meaning read aloud. */
export const VerificationMark = ({ state }) => {
  if (state === 'verified') {
    return <span className="member-mark is-verified"><FontAwesomeIcon icon="check-circle" aria-hidden="true" /> Verified</span>;
  }
  if (state === 'changed') {
    return (
      <span className="badge badge-danger">
        <span aria-hidden="true">Changed</span>
        <span className="visually-hidden">Safety number changed since you verified</span>
      </span>
    );
  }
  return <span className="member-mark">Not verified</span>;
};

// Members as one tidy list (as Signal's group members): a row per person with what matters at a glance, and each
// person's safety number, verification and remove/block on their own screen. Leave and delete live in Chat info.
// onBack: opened from Chat info. initialMemberId: open straight on one person (a friend's safety number).
// isDirect: a friend's chat, where nobody is removed: its person screen offers Delete chat and block (onDeleteAndBlock)
// instead. onVerified: tells the room, so its header shows the new state at once.
const MembersSheet = ({
  chat, client, isMe, onClose, onBack, onInvite, onRemove, initialMemberId = null, isDirect = false, onDeleteAndBlock, onVerified,
  onStartVote,
}) => {
  const listed = chat.members || NO_MEMBERS;
  const groupUsers = useGroupMembers(client, chat.id);
  const inGroup = useMemo(() => new Set((groupUsers || []).map((u) => u.id)), [groupUsers]);
  // Anyone holding keys whom the server doesn't list is shown too, flagged: a hidden reader must be visible
  const members = useMemo(() => {
    const listedIds = new Set(listed.map((m) => m.id));
    const unlisted = (groupUsers || []).filter((u) => !listedIds.has(u.id)).map((u) => ({ ...u, unlisted: true }));
    return unlisted.length ? [...listed, ...unlisted] : listed;
  }, [listed, groupUsers]);
  const codes = useSafetyNumbers(client, chat.id, members, isMe);
  const [verification, refreshVerification] = useVerification(client, chat.id, members, isMe);
  const [verifyError, setVerifyError] = useState(null);
  const [openId, setOpenId] = useState(initialMemberId); // the person whose screen is open
  const [showInfo, setShowInfo] = useState(false); // "What's a safety number?", from the ⓘ on a person's screen

  const markVerified = async (member) => {
    try {
      await client.verifyContact(chat.id, member.id);
      setVerifyError(null);
      refreshVerification();
      onVerified?.();
    } catch (error) {
      setVerifyError(`Couldn’t mark ${member.username} as verified: ${error.message}`);
    }
  };
  const isOwner = !!chat.is_owner;
  const blocking = useBlock((member) => { if (isOwner) onRemove(member); });

  if (blocking.member) {
    return (
      <ConfirmDialog
        danger
        busy={blocking.isBusy}
        title={`Block ${blocking.member.username}?`}
        body={isOwner ? `${BLOCK_EFFECT} Next, confirm removing them from this chat.` : BLOCK_EFFECT}
        confirmLabel={isOwner ? 'Remove and block' : 'Block'}
        onConfirm={blocking.confirm}
        onCancel={blocking.cancel}
      />
    );
  }

  const person = members.find((m) => m.id === openId);
  // Plain words for what the number is, why to compare it, and when it changes (only with their account key, not a device)
  if (person && showInfo) {
    return (
      <Sheet key="info" title="What’s a safety number?" onClose={onClose} onBack={() => setShowInfo(false)} backLabel="Safety number">
        <div className="safety-info">
          <p>
            It’s a code made from your account’s key and <bdi>{person.username}</bdi>’s. It lets you check you’re really
            talking to them, with nobody in between.
          </p>
          <p>
            Compare it with them in person or on a call. If it’s the same on both screens, mark it verified. Verified people
            show a check in your chats.
          </p>
          <p>
            It stays the same when they sign in on a new phone or laptop, because their account vouches for each of their
            devices. If it ever changes, Shield shows it in red: compare it again before sharing anything private.
          </p>
          <p className="form-text">You don’t have to verify anyone to chat. Messages are end-to-end encrypted either way.</p>
        </div>
      </Sheet>
    );
  }
  if (person) {
    const state = verification[person.id];
    return (
      <Sheet key="person" title="Safety number" onClose={onClose}
        onBack={initialMemberId != null ? onBack : () => setOpenId(null)} backLabel={initialMemberId != null ? 'Chat info' : 'Members'}>
        {/* Who, at a glance: their pattern large, their name, and where verification stands */}
        <div className="member-hero">
          <Avatar seed={`user:${person.id}`} variant={person.pattern_variant} label={person.username} className="member-hero-avatar" />
          <div className="member-hero-text">
            <p className="member-hero-name"><bdi>{person.username}</bdi></p>
            {state === 'verified' && <p className="member-state is-verified"><FontAwesomeIcon icon="check-circle" aria-hidden="true" /> Verified</p>}
            {state === 'changed' && <p className="member-state is-changed">Safety number changed since you verified</p>}
            {state !== 'verified' && state !== 'changed' && client && <p className="member-state">Not verified yet</p>}
            {client && (
              <button type="button" className="btn-link member-info" onClick={() => setShowInfo(true)}>
                <FontAwesomeIcon icon="info-circle" aria-hidden="true" /> What’s a safety number?
              </button>
            )}
            {person.is_owner && <span className="badge">Owner</span>}
            {person.unlisted && <span className="badge badge-danger">Not listed by Shield’s server</span>}
          </div>
        </div>
        {person.unlisted && (
          <p className="form-text">This person holds keys for this chat but the server doesn’t list them. Ask the owner to check.</p>
        )}
        {client && (codes[person.id] ? (
          <>
            <p className="mono member-code-digits">{codes[person.id]}</p>
            <p className="form-text">
              Compare it with <bdi>{person.username}</bdi> in person. If it matches, mark it verified: verified people show a
              check in your chats.
            </p>
          </>
        ) : <p className="form-text">Not available until their device is in the chat.</p>)}
        {verifyError && <p className="form-error" role="alert">{verifyError}</p>}
        <div className="sheet-actions sheet-actions-stack">
          {client && codes[person.id] && state !== 'verified' && (
            <button type="button" className="btn btn-primary" onClick={() => markVerified(person)}>
              {state === 'changed' ? 'Verify again' : 'Mark as verified'}
            </button>
          )}
          {isDirect ? (
            // A friend's chat has no one to remove: either friend can delete it for both, with the other blocked
            onDeleteAndBlock
              ? <button type="button" className="btn btn-danger-quiet" onClick={() => onDeleteAndBlock(person)}>Delete chat and block</button>
              : <button type="button" className="btn btn-danger-quiet" onClick={() => blocking.ask(person)}>Block</button>
          ) : (
            <>
              {isOwner && (
                <button type="button" className="btn btn-danger-quiet" onClick={() => onRemove(person)}>
                  <FontAwesomeIcon icon="user-minus" aria-hidden="true" /> Remove from chat
                </button>
              )}
              {/* In a group, anyone else can ask: it takes everyone else's yes. A community is only its owner's */}
              {!isOwner && chat.kind === 'group' && onStartVote && !isMe(person) && (
                <button type="button" className="btn btn-danger-quiet" onClick={() => onStartVote(person)}>
                  <FontAwesomeIcon icon="user-minus" aria-hidden="true" /> Vote to remove
                </button>
              )}
              <button type="button" className="btn btn-danger-quiet" onClick={() => blocking.ask(person)}>
                {isOwner ? 'Remove and block' : 'Block'}
              </button>
            </>
          )}
        </div>
      </Sheet>
    );
  }

  return (
    <Sheet key="list" title="Members" onClose={onClose} onBack={onBack} backLabel="Chat info">
      {members.length > 0 ? (
        <ul className="settings-list chat-info-list">
          {/* A changed safety number is this screen's one warning: those people come first, never lost in a big group */}
          {[...members].sort((a, b) => (verification[b.id] === 'changed') - (verification[a.id] === 'changed')).map((member) => {
            const state = verification[member.id];
            const row = (
              <>
                <Avatar seed={`user:${member.id}`} variant={member.pattern_variant} label={member.username}
                  className="chat-info-member-avatar" />
                <span className="settings-list-label"><bdi>{member.username}</bdi></span>
                {member.is_owner && <span className="badge">Owner</span>}
                {isMe(member) && <span className="badge badge-accent">You</span>}
                {client && !isMe(member) && <VerificationMark state={state} />}
                {member.unlisted && <span className="badge badge-danger">Not listed</span>}
                {client && groupUsers && !member.unlisted && !inGroup.has(member.id) && <span className="badge">Joining</span>}
                {!isMe(member) && <FontAwesomeIcon icon="chevron-right" className="settings-list-chevron" aria-hidden="true" />}
              </>
            );
            return (
              <li key={member.id}>
                {isMe(member)
                  ? <div className="settings-list-row is-static">{row}</div>
                  : <button type="button" className="settings-list-row" onClick={() => setOpenId(member.id)}>{row}</button>}
              </li>
            );
          })}
        </ul>
      ) : (
        <p className="sheet-body">No members found.</p>
      )}
      {isOwner && chat.is_group && onInvite && (
        <ul className="settings-list chat-info-list">
          <li>
            <button type="button" className="settings-list-row" onClick={onInvite}>
              <FontAwesomeIcon icon="user-plus" className="settings-list-icon" aria-hidden="true" />
              <span className="settings-list-label">Invite people</span>
              <FontAwesomeIcon icon="chevron-right" className="settings-list-chevron" aria-hidden="true" />
            </button>
          </li>
        </ul>
      )}
    </Sheet>
  );
};

export default MembersSheet;
