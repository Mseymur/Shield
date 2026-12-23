// Removal by vote, in groups: everyone but the person concerned agrees, and every device checks the signatures itself
// (mls.js removalVotePasses). device(): this device's record.
import { VOTE_ENDED } from './codes.js';
import { kindOf, members, newRemovalVote, removalVotePasses, removeByVote, signRemovalVote, voteMemberSet } from './mls.js';

const VOTE_MS = 7 * 24 * 60 * 60 * 1000; // a removal vote lasts a week at most

export function createRemovalVotes({ api, device, currentGroupState, commitWith }) {
  /** Start a vote to remove someone from a group. This device's yes is the first. Returns the vote's id. */
  async function startRemovalVote(chatId, userId) {
    const state = await currentGroupState(chatId);
    if (kindOf(state) !== 'group') throw new Error('Only groups decide removals by vote');
    if (Number(userId) === device().userId || !voteMemberSet(state).includes(Number(userId))) throw new Error('That person isn’t in this group');
    const vote = newRemovalVote(state, userId, Date.now() + VOTE_MS);
    await api.startRemovalVote(chatId, { vote, device_id: device().id, sig: await signRemovalVote(state, vote, device().sigPriv) });
    return vote.id;
  }

  /** Open votes this device may see (never one about this person: the server keeps those back). */
  async function removalVotes(chatId) {
    const [{ votes = [] }, state] = await Promise.all([api.removalVotes(chatId), currentGroupState(chatId)]);
    const names = new Map(members(state).map((m) => [m.userId, m.username]));
    const people = voteMemberSet(state).join(',');
    return votes.filter((entry) => entry?.vote && Array.isArray(entry.signatures)).map(({ vote, signatures, started_by: startedBy }) => {
      const agreed = new Set(signatures.map((s) => s.userId).filter((userId) => userId !== vote.targetId));
      return {
        id: vote.id, targetId: vote.targetId, targetName: names.get(vote.targetId) ?? 'Someone',
        startedBy: names.get(startedBy) ?? 'Someone', agreed: agreed.size, needed: vote.memberSet.length - 1,
        myVote: agreed.has(device().userId) ? 'yes' : null, expiresAt: vote.expiresAt,
        current: vote.memberSet.join(',') === people && vote.expiresAt > Date.now(), // else it ended (the group changed)
      };
    });
  }

  /** agree: sign this device's yes; the last yes commits the removal here. false ends the vote for everyone. */
  async function castRemovalVote(chatId, voteId, agree) {
    if (!agree) {
      await api.voteNo(chatId, voteId);
      return { removed: false };
    }
    const entry = (await api.removalVotes(chatId)).votes?.find((v) => v.vote?.id === voteId);
    const ended = (message) => Object.assign(new Error(message), { code: VOTE_ENDED });
    if (!entry || entry.vote.expiresAt <= Date.now()) throw ended('This vote has ended');
    const state = await currentGroupState(chatId);
    if (entry.vote.memberSet.join(',') !== voteMemberSet(state).join(',')) throw ended('The group changed, so this vote ended');
    const mine = { userId: device().userId, deviceId: device().id, sig: await signRemovalVote(state, entry.vote, device().sigPriv) };
    await api.voteYes(chatId, voteId, { device_id: device().id, sig: mine.sig });
    const removal = { vote: entry.vote, signatures: [...entry.signatures.filter((s) => s.userId !== device().userId), mine] };
    if (!removalVotePasses(state, removal)) return { removed: false }; // others still to agree
    const id = await commitWith(chatId, async (now) => (removalVotePasses(now, removal) ? {
      result: await removeByVote(now, removal), body: { remove_user_ids: [entry.vote.targetId], removal_vote_id: voteId }, vote: voteId,
    } : null));
    return { removed: !!id };
  }

  return {
    startRemovalVote, removalVotes, castRemovalVote,
  };
}
