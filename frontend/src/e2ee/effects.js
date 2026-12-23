// What messages and commits do to this device's history: lines, deletions, the timer, approvals, erased accounts. They
// return what to save; client.js saves it with the group state in one step. device(): this device's
// record; openState(group): a saved chat's group state.
import { isNameKey } from './chatName.js';
import { DIRECT, kindOf, members, membershipChanges } from './mls.js';
import {
  fileRecord, isTimerChoice, mediaRecord, ownFileRecord, mentionsAny, ownMediaRecord, ownTextRecord, systemRecord,
  textRecord, timerEvent, tombstone,
} from './records.js';

export function createEffects({ store, device, openState, nameKey, rememberNameKey }) {
  // A visible line in the chat whenever devices join or leave the encryption group, so a device added
  // without anyone noticing (e.g. by a malicious server plus one member) still shows up in the conversation
  // subjects: everyone the line names, so it can be erased with them
  // approvals: who this device saw approve each newcomer (authenticated messages); the adder counts as approving
  function membershipEvent(before, after, id, at, by, byId = null, approvals = {}, byVote = false) {
    const { added, removed } = membershipChanges(before, after);
    if (!added.length && !removed.length) return [];
    const usersBefore = new Set(members(before).map((m) => m.userId));
    const usersAfter = new Set(members(after).map((m) => m.userId));
    const names = new Map(members(before).map((m) => [m.userId, m.userId === device().userId ? 'you' : m.username]));
    const approvers = (userId) => [...new Set([...(approvals[userId] ?? []), ...(byId ? [byId] : [])])];
    const approvedBy = (userId) => {
      const list = approvers(userId).map((approver) => names.get(approver)).filter(Boolean);
      return list.length ? ` (approved by ${list.join(', ')})` : '';
    };
    const direct = kindOf(after) === DIRECT; // two friends: their first line is a friendship, not an approval
    const addLine = (m) => {
      if (usersBefore.has(m.userId)) return [`${m.username} signed in on a new device`, 'new-device'];
      if (direct) return [`You and ${m.username} are friends now`, 'friend'];
      return [`${by} added ${m.username}${approvedBy(m.userId)}`, 'join'];
    };
    // A device replaced by the same person's new one needs no line of its own: "<name> signed in on a new device"
    const gone = removed.filter((m) => !added.some((a) => a.userId === m.userId));
    const entries = [
      ...added.map((m) => [...addLine(m), m.userId]),
      ...gone.map((m) => [usersAfter.has(m.userId) ? `A device of ${m.username} was removed` : `${m.username} was removed${byVote ? ' by a vote' : ''}`,
        'removed', m.userId]),
    ];
    const lines = [...new Set(entries.map(([line]) => line))];
    const events = entries.map(([, kind, userId]) => ({ kind, userId }))
      .filter((e, i, all) => all.findIndex((o) => o.kind === e.kind && o.userId === e.userId) === i);
    const named = [...added, ...removed].flatMap((m) => [m.userId, ...approvers(m.userId)]);
    const subjects = [...new Set(named.concat(byId ?? []))];
    return [systemRecord(id, at, lines.join(' · '), subjects, events)];
  }

  // A device back in a chat it was removed from (or stopped following) compares with the tree it held then: someone
  // swapped in meanwhile is held back as after a commit, never pinned as on first sight (re-audit P1 residual)
  function heldBefore(existing) {
    if (!existing?.state || !(existing.removed || existing.broken)) return null;
    try {
      return openState(existing);
    } catch {
      return null;
    }
  }

  const isOnHold = (group) => !!group?.broken && !group.removed;
  const backLine = ([event], id, at) => systemRecord(id, at, [event?.body, 'This chat was on hold and works again'].filter(Boolean).join(' · '),
    event?.subjects ?? [], event?.events ?? []);
  // A device that was replaced and comes back has no check on who joined meanwhile (people may have), so the line
  // names them: nobody can be slipped in unseen
  const comeBackLines = (group, after, id) => {
    const before = heldBefore(group);
    if (!before) return [];
    const at = new Date().toISOString();
    const lines = membershipEvent(before, after, id, at, 'Someone');
    if (isOnHold(group)) return [backLine(lines, id, at)];
    const people = (state) => String([...new Set(members(state).map((m) => m.userId))].sort());
    return people(before) === people(after) ? [] : lines;
  };

  /** The server's ids went back (its database was restored from a backup): saved messages from `at` on, where this
   *  device comes back in, would be written over by new ones. They move to just before it, in their order, between two
   *  whole numbers, where no server id ever lands. lines: what this device adds at `at` itself. */
  async function movedAside(chatId, at, lines = []) {
    const ahead = (await store.getMessages(chatId)).filter((m) => m.id > at - 1);
    const records = [...ahead.map((m, i) => ({ ...m, id: at - 1 + (i + 1) / (ahead.length + 1) })), ...lines];
    const taken = new Set(records.map((m) => m.id));
    return { records, left: ahead.map((m) => m.id).filter((id) => !taken.has(id)) };
  }

  /** Before saving what this device itself just sent as `id`: a restored server that still knows the device gives it
   *  numbers it has used already. Returns the group, which goes on from there. */
  async function makeRoom(chatId, id) {
    const group = await store.getGroup(chatId);
    if (id > Math.max(group.lastId, ...group.skipIds)) return group;
    const { records, left } = await movedAside(chatId, id);
    const goingOn = { ...group, lastId: Math.min(group.lastId, id), skipIds: [] };
    await store.saveSync(chatId, goingOn, records, left);
    return goingOn;
  }

  // The friend's side of "You and <name> are friends now" (the owner's side comes from its own add commit). Only on
  // first joining as a friend, not when this person's new device comes in later.
  function friendGreeting(welcome, state, ownerId, kind) {
    if (kind !== DIRECT || ownerId === device().userId) return [];
    if (members(state).filter((m) => m.userId === device().userId).length > 1) return [];
    const owner = members(state).find((m) => m.userId === ownerId);
    if (!owner) return [];
    return [systemRecord(welcome.commit_id, welcome.created_at ?? new Date().toISOString(),
      `You and ${owner.username} are friends now`, [ownerId], [{ kind: 'friend', userId: ownerId }])];
  }

  // Approvals of people who are now in the group have done their job
  const withoutSettledApprovals = (group, state) => {
    const inGroup = new Set(members(state).map((m) => String(m.userId)));
    return { ...group, approvals: Object.fromEntries(Object.entries(group.approvals ?? {}).filter(([id]) => !inGroup.has(id))) };
  };

  const recordApproval = (group, userId, approverId) => {
    const current = group.approvals?.[userId] ?? [];
    if (current.includes(approverId)) return group;
    return { ...group, approvals: { ...(group.approvals ?? {}), [userId]: [...current, approverId] } };
  };

  const me = () => ({ userId: device().userId, username: device().username, deviceId: device().id });

  // What a clear instruction from `by` removes here: earlier messages they may delete (as for a single delete)
  async function clearableIds(chatId, by, ownerId, upTo, pending) {
    const candidates = [...await store.getMessages(chatId), ...pending];
    return [...new Set(candidates.filter((m) => !m.system && m.id <= upTo && tombstone(m, by, ownerId)).map((m) => m.id))];
  }
  const clearedLine = (id, at, by, ownerId, name = by.username) => systemRecord(id, at,
    by.userId === ownerId ? `${name} cleared the chat` : `${name} deleted ${name === 'You' ? 'your' : 'their'} messages`, [by.userId]);

  // A decrypted application payload: a text, a delete-for-everyone (only its author or the chat owner may), or the
  // chat's disappearing-message timer. Returns the group, which a timer change updates.
  async function applyPayload(chatId, group, message, { payload, sender }, added, removed = []) {
    // Clear for everyone: one instruction for every earlier message the sender may delete (their own, or all as the
    // chat's owner), by the same rule as a single delete; the messages go entirely instead of leaving placeholders
    if (payload?.t === 'clear' && Number.isInteger(payload.upTo) && payload.upTo < message.id && sender) {
      removed.push(...await clearableIds(chatId, sender, group.ownerId, payload.upTo, added));
      added.push(clearedLine(message.id, message.created_at, sender, group.ownerId));
      return group;
    }
    if (payload?.t === 'delete' && Number.isInteger(payload.id)) {
      const target = added.findLast((m) => m.id === payload.id) ?? await store.getMessage(chatId, payload.id);
      const placeholder = tombstone(target, sender, group.ownerId);
      if (placeholder) added.push(placeholder);
      return group;
    }
    if (payload?.t === 'namekey' && isNameKey(payload.key) && sender) {
      // The chat's name key, for members' devices that didn't join with a code; the first one received is kept
      if (!(await nameKey(chatId))) await rememberNameKey(chatId, payload.key);
      return group;
    }
    if (payload?.t === 'approve' && Number.isInteger(payload.userId) && sender) {
      return recordApproval(group, payload.userId, sender.userId);
    }
    if (payload?.t === 'timer' && isTimerChoice(payload.seconds) && sender) {
      const by = payload.repeat ? null : sender.username; // a repeat for newcomers isn't anyone's change
      return applyTimer(group, payload.seconds, message, by, sender.userId, added);
    }
    const record = textRecord(message, payload, sender, Date.now(), group.timer)
      ?? mediaRecord(message, payload, sender, Date.now(), group.timer) ?? fileRecord(message, payload, sender, Date.now(), group.timer);
    if (record) added.push(record);
    return group;
  }

  // Every device applies timer changes in the server's order (its own included), so members never disagree
  function applyTimer(group, seconds, message, by, byId, added) {
    if ((group.timer ?? 0) === seconds) return group;
    added.push(timerEvent(message.id, message.created_at, by, seconds, [byId]));
    return { ...group, timer: seconds };
  }

  // Our own timer change, applied when the server's order reaches it (we can't decrypt it from the server)
  function applyOwnTimer(group, message, added) {
    const pending = group.pendingTimers ?? {};
    if (!(message.id in pending)) return group;
    const rest = Object.fromEntries(Object.entries(pending).filter(([id]) => Number(id) !== message.id));
    return applyTimer({ ...group, pendingTimers: rest }, pending[message.id], message, 'You', device().userId, added);
  }

  // Erased accounts, as the server reports them. Applied only to people with no keys left in this group (an erased
  // account's devices are removed from it) and never to ourselves, so a lying server can't make us forget anyone
  // still here. Verification pins are never touched by server data. Returns the ids now applied and the local
  // records to delete.
  async function applyErasures(chatId, group, state, reported) {
    const present = new Set(members(state).map((m) => m.userId));
    const known = new Set(group.erased ?? []);
    const fresh = new Set([...reported].filter((userId) => userId !== device().userId && !present.has(userId) && !known.has(userId)));
    const applied = new Set([...known, ...fresh]);
    if (!fresh.size) return { applied, purged: [] };
    const purged = (await store.getMessages(chatId)).filter((m) => mentionsAny(m, fresh)).map((m) => m.id);
    return { applied, purged };
  }

  // What sending a payload does to our own history (a device can't decrypt its own messages from the server)
  async function ownEffects(chatId, group, payload, id) {
    const now = Date.now();
    if (payload?.t === 'text' && typeof payload.body === 'string') {
      return { records: [ownTextRecord(id, payload.body, me(), payload.ttl, now)], changes: {} };
    }
    if (payload?.t === 'media') return { records: [ownMediaRecord(id, payload, me(), payload.ttl, now)], changes: {} };
    if (payload?.t === 'file') return { records: [ownFileRecord(id, payload, me(), payload.ttl, now)], changes: {} };
    if (payload?.t === 'delete') {
      const placeholder = tombstone(await store.getMessage(chatId, payload.id), me(), group.ownerId);
      return { records: placeholder ? [placeholder] : [], changes: {} };
    }
    if (payload?.t === 'clear') {
      // This device clears everything up to there (the person asked for that here); others apply the rule above
      const ids = (await store.getMessages(chatId)).filter((m) => m.id <= payload.upTo).map((m) => m.id);
      return { records: [clearedLine(id, new Date().toISOString(), me(), group.ownerId, 'You')], changes: {}, deletedIds: ids };
    }
    if (payload?.t === 'timer') {
      return { records: [], changes: { pendingTimers: { ...(group.pendingTimers ?? {}), [id]: payload.seconds } } };
    }
    if (payload?.t === 'approve') return { records: [], changes: { approvals: recordApproval(group, payload.userId, device().userId).approvals } };
    return { records: [], changes: {} };
  }

  return {
    me, membershipEvent, heldBefore, isOnHold, backLine, comeBackLines, movedAside, makeRoom, friendGreeting, withoutSettledApprovals, applyPayload, applyOwnTimer, applyErasures, ownEffects,
  };
}
