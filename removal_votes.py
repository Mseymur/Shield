"""Removal votes. In a group, a member can propose removing someone; a member who isn't the owner may then commit the
removal only once every other member has signed yes. The person concerned never sees the vote, only the outcome.
Communities stay owner-only, and the owner can always remove at once (e2ee.py).

The server checks shape and completeness: everyone in the vote's member set but the target has signed. Members'
devices verify the Ed25519 signatures over the vote themselves (the server doesn't know the signed format). A vote
is closed the moment it expires or its member set stops being exactly the chat's members, checked on every access
(_prune), so every membership change closes it without hooks. Tested in tests/test_removal_votes.py."""
import re
import time

from flask import Blueprint, jsonify

from db import db
from e2ee import _b64, _error, _member_chat, _member_ids, _own_device
from security import is_rate_limited, json_body, require_login, too_many_requests

bp = Blueprint('removal_votes', __name__, url_prefix='/api/e2ee')

VOTE_ID = re.compile(r'[0-9a-f]{32}')
MAX_OPEN_MS = 7 * 24 * 3600 * 1000
SIGNATURE_BYTES = 64  # Ed25519
STARTS_PER_DAY = 5
DAY_SECONDS = 24 * 3600


def _now_ms():
    return int(time.time() * 1000)


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _members_text(user_ids):
    return ','.join(str(i) for i in sorted(user_ids))


def _prune(cur, chat):
    """Close every vote in the chat that has expired or was put to members who are no longer exactly its members."""
    cur.execute('DELETE FROM removal_votes WHERE chat_id = %s AND (expires_at_ms <= %s OR member_set <> %s)',
                (chat['chat_id'], _now_ms(), _members_text(_member_ids(cur, chat))))


def _parse_vote(body):
    """(vote, error_response) for the signed vote {id, targetId, memberSet, expiresAt, epoch}."""
    vote = body.get('vote')
    if not isinstance(vote, dict):
        return None, _error('vote is required', 400)
    vote_id, members = vote.get('id'), vote.get('memberSet')
    if not isinstance(vote_id, str) or not VOTE_ID.fullmatch(vote_id):
        return None, _error('vote.id must be 32 lowercase hex characters', 400)
    if not _is_int(vote.get('targetId')) or not _is_int(vote.get('epoch')) or vote['epoch'] < 0:
        return None, _error('vote.targetId and vote.epoch must be integers', 400)
    if (not isinstance(members, list) or len(members) < 2 or not all(_is_int(m) for m in members)
            or any(a >= b for a, b in zip(members, members[1:]))):
        return None, _error('vote.memberSet must be the members’ user ids, sorted, each once', 400)
    expires, now = vote.get('expiresAt'), _now_ms()
    if not _is_int(expires) or not now < expires <= now + MAX_OPEN_MS:
        return None, _error('vote.expiresAt must be within the next 7 days (milliseconds)', 400)
    return {key: vote[key] for key in ('id', 'targetId', 'memberSet', 'expiresAt', 'epoch')}, None


def _signature_error(cur, body, user_id):
    """An error response unless body carries the caller's own device and a signature-shaped sig."""
    if not _is_int(body.get('device_id')) or not _own_device(cur, body['device_id'], user_id):
        return _error('Device not found', 404, code='unknown_device')
    sig = _b64(body.get('sig'), SIGNATURE_BYTES)
    if sig is None or len(sig) != SIGNATURE_BYTES:
        return _error('sig must be a base64 Ed25519 signature', 400)
    return None


def _open_vote(cur, chat, vote_id, user_id):
    """The open vote vote_id in this chat, unless its target is user_id (they never see it)."""
    if not VOTE_ID.fullmatch(vote_id):
        return None
    _prune(cur, chat)
    cur.execute('SELECT * FROM removal_votes WHERE id = %s AND chat_id = %s AND target_user_id <> %s',
                (vote_id, chat['chat_id'], user_id))
    return cur.fetchone()


def carried(cur, chat, vote_id, removes):
    """For e2ee's commit check: vote_id is an open, current vote to remove exactly `removes`, signed by everyone it
    was put to except the target."""
    if not isinstance(vote_id, str) or not VOTE_ID.fullmatch(vote_id) or len(removes) != 1:
        return False
    _prune(cur, chat)
    cur.execute('''SELECT v.member_set, v.target_user_id, array_agg(s.user_id) AS signed
                   FROM removal_votes v JOIN removal_vote_signatures s ON s.vote_id = v.id
                   WHERE v.id = %s AND v.chat_id = %s GROUP BY v.id''', (vote_id, chat['chat_id']))
    vote = cur.fetchone()
    if not vote or vote['target_user_id'] != removes[0]:
        return False
    voters = {int(i) for i in vote['member_set'].split(',')} - {vote['target_user_id']}
    return voters <= set(vote['signed'])


def _vote_json(vote, signatures):
    return {
        'vote': {'id': vote['id'], 'targetId': vote['target_user_id'],
                 'memberSet': [int(i) for i in vote['member_set'].split(',')],
                 'expiresAt': vote['expires_at_ms'], 'epoch': vote['epoch']},
        'started_by': vote['started_by'],
        'signatures': [{'userId': s['user_id'], 'deviceId': s['device_id'], 'sig': s['sig']} for s in signatures],
    }


@bp.route('/chats/<int:chat_id>/removal-votes', methods=['POST'])
@require_login
def start_vote(user_id, chat_id):
    body = json_body()
    with db() as cur:
        chat = _member_chat(cur, chat_id, user_id, lock='FOR UPDATE OF c')
        if not chat:
            return _error('Chat not found', 404, code='no_chat')
        if chat['kind'] != 'group':
            return _error('Only groups vote on removals; in a community the owner decides', 400)
        vote, error = _parse_vote(body)
        error = error or _signature_error(cur, body, user_id)
        if error:
            return error
        target = vote['targetId']
        if target == user_id:
            return _error('To leave a chat, leave it', 400)
        if target == chat['owner_id']:
            return _error('The owner can’t be removed', 400)
        _prune(cur, chat)
        members = _member_ids(cur, chat)
        if target not in members:
            return _error('That person isn’t in this chat', 400)
        if vote['memberSet'] != sorted(members):
            return _error('The chat’s members changed; sync and try again', 409)
        if is_rate_limited(f'removal-vote-start-user:{user_id}', STARTS_PER_DAY, DAY_SECONDS):
            return too_many_requests()
        cur.execute('''INSERT INTO removal_votes (id, chat_id, target_user_id, started_by, member_set, expires_at_ms, epoch)
                       VALUES (%s, %s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING RETURNING id''',
                    (vote['id'], chat_id, target, user_id, _members_text(members), vote['expiresAt'], vote['epoch']))
        if not cur.fetchone():
            return _error('There’s already a vote about this person, or that vote id is taken', 409)
        cur.execute('INSERT INTO removal_vote_signatures (vote_id, user_id, device_id, sig) VALUES (%s, %s, %s, %s)',
                    (vote['id'], user_id, body['device_id'], body['sig']))
    return jsonify({'vote': vote}), 201


@bp.route('/chats/<int:chat_id>/removal-votes', methods=['GET'])
@require_login
def list_votes(user_id, chat_id):
    with db() as cur:
        chat = _member_chat(cur, chat_id, user_id)
        if not chat:
            return _error('Chat not found', 404, code='no_chat')
        _prune(cur, chat)
        cur.execute('''SELECT * FROM removal_votes WHERE chat_id = %s AND target_user_id <> %s
                       ORDER BY created_at, id''', (chat_id, user_id))
        open_votes = cur.fetchall()
        cur.execute('''SELECT vote_id, user_id, device_id, sig FROM removal_vote_signatures WHERE vote_id = ANY(%s)
                       ORDER BY created_at, user_id''', ([v['id'] for v in open_votes],))
        signatures = cur.fetchall()
    return jsonify({'votes': [_vote_json(v, [s for s in signatures if s['vote_id'] == v['id']]) for v in open_votes]})


@bp.route('/chats/<int:chat_id>/removal-votes/<vote_id>/yes', methods=['POST'])
@require_login
def vote_yes(user_id, chat_id, vote_id):
    body = json_body()
    with db() as cur:
        chat = _member_chat(cur, chat_id, user_id, lock='FOR UPDATE OF c')
        vote = chat and _open_vote(cur, chat, vote_id, user_id)
        if not vote:
            return _error('Vote not found', 404)
        error = _signature_error(cur, body, user_id)
        if error:
            return error
        cur.execute('''INSERT INTO removal_vote_signatures (vote_id, user_id, device_id, sig) VALUES (%s, %s, %s, %s)
                       ON CONFLICT DO NOTHING RETURNING vote_id''', (vote_id, user_id, body['device_id'], body['sig']))
        if not cur.fetchone():
            return _error('You already voted', 409)
    return jsonify({'success': True})


@bp.route('/chats/<int:chat_id>/removal-votes/<vote_id>/no', methods=['POST'])
@require_login
def vote_no(user_id, chat_id, vote_id):
    """One member against ends the vote for everyone."""
    with db() as cur:
        chat = _member_chat(cur, chat_id, user_id, lock='FOR UPDATE OF c')
        vote = chat and _open_vote(cur, chat, vote_id, user_id)
        if not vote:
            return _error('Vote not found', 404)
        cur.execute('DELETE FROM removal_votes WHERE id = %s', (vote_id,))
    return jsonify({'success': True})
