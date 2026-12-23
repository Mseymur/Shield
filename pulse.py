"""One small question instead of a dozen: has anything changed for this person's screen?

The app asks this every few seconds and loads something only when its mark differs from last time. A mark is a digest of
what the full answer is built from, so it says nothing by itself; and it covers only what this viewer may already see:
a vote about them, a request they can't handle or a message held back from them must not show even as "something changed".
The app also reloads everything now and then without being told, so a mark that misses something only delays it.
"""
import hashlib
import json

from flask import Blueprint, jsonify, request

from db import db
from e2ee import VISIBLE, _member_chat
from security import is_rate_limited, require_login, too_many_requests

bp = Blueprint('pulse', __name__)
MAX_PER_MINUTE = 240  # an app asks at most about 12 times a minute, so this leaves room for many open tabs and devices

NEWEST = f'(SELECT MAX(x.id) FROM mls_messages x WHERE x.chat_id = c.chat_id AND {VISIBLE})'
NOT_BLOCKED = 'NOT EXISTS (SELECT 1 FROM blocks b WHERE b.blocker_id = %(me)s AND b.blocked_id = d.user_id)'


def _mark(rows):
    return hashlib.sha256(json.dumps(rows, default=str, sort_keys=True).encode()).hexdigest()[:16]


def _list_mark(cur, user_id, device_id):
    """The chat list, and the chats this device still waits to be let into."""
    cur.execute(f'''
        SELECT c.chat_id, c.name_ct, c.user1_id, {NEWEST.replace('%s', '%(me)s')} AS newest,
               ARRAY(SELECT m.user_id FROM chat_members m WHERE m.chat_id = c.chat_id ORDER BY 1) AS members
        FROM chats c
        WHERE c.user1_id = %(me)s OR c.user2_id = %(me)s
           OR EXISTS (SELECT 1 FROM chat_members cm WHERE cm.chat_id = c.chat_id AND cm.user_id = %(me)s)
        ORDER BY c.chat_id''', {'me': user_id})
    chats = cur.fetchall()
    cur.execute('''SELECT r.chat_id FROM join_requests r JOIN devices d ON d.id = r.device_id
                   WHERE d.id = %s AND d.user_id = %s ORDER BY 1''', (device_id, user_id))
    return _mark([chats, cur.fetchall()])


def _newest(cur, user_id, chat_id):
    cur.execute(f'SELECT {NEWEST} AS newest FROM chats c WHERE c.chat_id = %s', (user_id, chat_id))
    return cur.fetchone()['newest'] or 0


# Everything about an open chat but its messages: members and their keys, the group's epoch, requests, votes, Welcomes
ROOM = f'''
    SELECT c.name_ct, c.join_token, c.mls_epoch, c.group_info_epoch,
        ARRAY(SELECT u.id || ':' || COALESCE(u.pattern_variant, 0) FROM users u WHERE u.id = c.user1_id OR EXISTS (
              SELECT 1 FROM chat_members m WHERE m.chat_id = c.chat_id AND m.user_id = u.id) ORDER BY u.id) AS members,
        ARRAY(SELECT e.user_id FROM e2ee_departures e WHERE e.chat_id = c.chat_id ORDER BY 1) AS departures,
        ARRAY(SELECT e.user_id FROM e2ee_erasures e WHERE e.chat_id = c.chat_id ORDER BY 1) AS erased,
        ARRAY(SELECT d.id FROM devices d WHERE d.revoked_at IS NOT NULL AND (d.user_id = c.user1_id OR EXISTS (
              SELECT 1 FROM chat_members m WHERE m.chat_id = c.chat_id AND m.user_id = d.user_id)) ORDER BY 1) AS revoked,
        ARRAY(SELECT r.id || ':' || COALESCE((SELECT string_agg(a.user_id || '@' || a.epoch, ',' ORDER BY a.user_id)
                                              FROM join_request_approvals a WHERE a.request_id = r.id), '')
              FROM join_requests r JOIN devices d ON d.id = r.device_id
              WHERE r.chat_id = c.chat_id AND {NOT_BLOCKED}
                AND (c.kind <> 'community' OR %(me)s IN (c.user1_id, d.user_id) OR d.user_id = c.user1_id OR EXISTS (
                     SELECT 1 FROM chat_members m WHERE m.chat_id = c.chat_id AND m.user_id = d.user_id))
              ORDER BY r.id) AS requests,
        ARRAY(SELECT v.id || ':' || (SELECT COUNT(*) FROM removal_vote_signatures s WHERE s.vote_id = v.id)
              FROM removal_votes v WHERE v.chat_id = c.chat_id AND v.target_user_id <> %(me)s ORDER BY v.id) AS votes,
        ARRAY(SELECT w.id FROM welcomes w JOIN devices d ON d.id = w.device_id
              WHERE d.id = %(device)s AND d.user_id = %(me)s ORDER BY 1) AS welcomes
    FROM chats c WHERE c.chat_id = %(chat)s'''


@bp.route('/api/pulse', methods=['GET'])
@require_login
def pulse(user_id):
    if is_rate_limited(f'pulse-user:{user_id}', MAX_PER_MINUTE, 60):
        return too_many_requests()
    device_id, chat_id = request.args.get('device', 0, type=int), request.args.get('chat', 0, type=int)
    with db() as cur:
        marks = {'list': _list_mark(cur, user_id, device_id)}
        if chat_id:
            is_member = _member_chat(cur, chat_id, user_id)
            cur.execute(ROOM, {'me': user_id, 'device': device_id, 'chat': chat_id})
            # Not (or no longer) theirs: a fixed mark, whatever goes on in it
            marks['room'] = _mark(cur.fetchone()) if is_member else 'none'
            marks['messages'] = _newest(cur, user_id, chat_id) if is_member else 0
    return jsonify(marks)
