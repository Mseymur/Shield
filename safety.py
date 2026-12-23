"""Safety settings: blocking people, the app lock, and erasing an account its owner stopped using.

Blocks are private. Nobody is told they were blocked, and to someone a chat's owner has blocked, that chat's join
code works exactly like an invalid one (chats.py). The app lock is a flag on the server-side session: while it is
set, security.enforce_session answers 423 to everything but check-auth, sign-out and the unlock endpoints (here and
in passkeys.py). Unused accounts are erased by migrate.housekeeping.
"""
from flask import Blueprint, jsonify, session

from account_keys import check_auth
from contacts import forget_pair
from db import db
from security import (claim_totp_step, failed_unlock, is_rate_limited, json_body, require_login, too_many_requests,
                      unlock_rate_limited, unlock_session)

bp = Blueprint('safety', __name__, url_prefix='/api/safety')

MAX_BLOCKS = 1000
WRITES_PER_HOUR = 60
# Setting -> allowed values; None (off / never) is always allowed. Keys double as column names.
SETTINGS = {'autolock_minutes': (1, 5, 15, 60), 'inactive_delete_days': (30, 90, 180, 365)}
INVALID_SETTINGS = 'Choose one of the listed options.'


def _writes_limited(user_id):
    return is_rate_limited(f'safety-write-user:{user_id}', WRITES_PER_HOUR, 3600)


def _is_allowed(value, allowed):
    return type(value) is int and value in allowed  # not isinstance: True == 1 must not pass for 1


# ---- blocking ----

@bp.route('/blocks', methods=['GET'])
@require_login
def list_blocks(user_id):
    with db() as cur:
        cur.execute('''SELECT b.blocked_id AS user_id, u.username, b.created_at
                       FROM blocks b JOIN users u ON u.id = b.blocked_id
                       WHERE b.blocker_id = %s ORDER BY b.created_at DESC, b.blocked_id''', (user_id,))
        blocks = [{**row, 'created_at': row['created_at'].isoformat()} for row in cur.fetchall()]
    return jsonify({'blocks': blocks})


@bp.route('/blocks', methods=['POST'])
@require_login
def add_block(user_id):
    blocked_id = json_body().get('user_id')
    if not _is_allowed(blocked_id, range(1, 2 ** 31)) or blocked_id == user_id:
        return jsonify({'error': 'Choose someone else to block.'}), 400
    if _writes_limited(user_id):
        return too_many_requests()
    with db() as cur:
        cur.execute('SELECT 1 FROM users WHERE id = %s', (blocked_id,))
        if not cur.fetchone():
            return jsonify({'error': 'User not found'}), 404
        cur.execute('SELECT EXISTS (SELECT 1 FROM blocks WHERE blocker_id = %s AND blocked_id = %s) AS already',
                    (user_id, blocked_id))
        if not cur.fetchone()['already']:
            # ponytail: two concurrent blocks at 999 can both pass; the rate limit keeps that overshoot tiny
            cur.execute('SELECT COUNT(*) AS n FROM blocks WHERE blocker_id = %s', (user_id,))
            if cur.fetchone()['n'] >= MAX_BLOCKS:
                return jsonify({'error': f'You can block up to {MAX_BLOCKS} people.'}), 409
            cur.execute('INSERT INTO blocks (blocker_id, blocked_id) VALUES (%s, %s) ON CONFLICT DO NOTHING',
                        (user_id, blocked_id))
        forget_pair(cur, user_id, blocked_id)  # blocking ends a friendship too; their direct chat stays
        # Withdraw their pending requests to join chats the blocker owns, so no other member can let them in
        cur.execute('''DELETE FROM join_requests r USING devices d, chats c
                       WHERE d.id = r.device_id AND c.chat_id = r.chat_id AND d.user_id = %s AND c.user1_id = %s
                         AND c.kind <> 'direct' -- their own new device in a chat they stay in: it would tell them''',
                    (blocked_id, user_id))
    return jsonify({'success': True})


@bp.route('/blocks/<int:blocked_id>/delete', methods=['POST'])
@require_login
def remove_block(user_id, blocked_id):
    if _writes_limited(user_id):
        return too_many_requests()
    with db() as cur:
        cur.execute('DELETE FROM blocks WHERE blocker_id = %s AND blocked_id = %s', (user_id, blocked_id))
    return jsonify({'success': True})


# ---- settings ----

def _settings(cur, user_id):
    cur.execute('''SELECT autolock_minutes, inactive_delete_days,
                          last_active_at + make_interval(days => inactive_delete_days) AS erase_after
                   FROM users WHERE id = %s''', (user_id,))
    row = cur.fetchone()
    return {**row, 'erase_after': row['erase_after'].isoformat() if row['erase_after'] else None}


@bp.route('/settings', methods=['GET'])
@require_login
def get_settings(user_id):
    with db() as cur:
        return jsonify(_settings(cur, user_id))


@bp.route('/settings', methods=['POST'])
@require_login
def update_settings(user_id):
    body = json_body()
    changes = {name: body[name] for name in SETTINGS if name in body}
    if not changes or not all(v is None or _is_allowed(v, SETTINGS[name]) for name, v in changes.items()):
        return jsonify({'error': INVALID_SETTINGS}), 400
    if _writes_limited(user_id):
        return too_many_requests()
    with db() as cur:
        # Column names come from SETTINGS, never from the request
        cur.execute(f"UPDATE users SET {', '.join(f'{name} = %s' for name in changes)} WHERE id = %s",
                    (*changes.values(), user_id))
        return jsonify(_settings(cur, user_id))


# ---- app lock ----

@bp.route('/lock', methods=['POST'])
@require_login
def lock(user_id):
    """Locks this session only (other devices stay as they are). Never rate-limited: locking must always work."""
    with db() as cur:
        cur.execute('UPDATE sessions SET locked_at = CURRENT_TIMESTAMP WHERE id = %s AND user_id = %s',
                    (session.get('sid') or '', user_id))
    return jsonify({'success': True, 'locked': True})


@bp.route('/unlock', methods=['POST'])
@require_login
def unlock(user_id):
    if unlock_rate_limited(user_id):
        return too_many_requests()
    body = json_body()
    with db() as cur:
        if 'auth' in body:
            # Every device keeps its messages under the password (local-store.md), so the password unlocks the session
            # too: one entry opens both
            unlocked = _auth_matches(cur, user_id, body.get('auth'))
        else:
            unlocked = claim_totp_step(cur, user_id, body.get('totp_code'))
        if unlocked:
            unlock_session(cur)
    return jsonify({'success': True}) if unlocked else failed_unlock()


def _auth_matches(cur, user_id, auth):
    cur.execute('SELECT password, kdf_version FROM users WHERE id = %s', (user_id,))
    user = cur.fetchone()
    return bool(user and user['kdf_version'] == 2 and check_auth(user['password'], auth))


@bp.route('/unlock-method', methods=['POST'])
@require_login
def unlock_method(user_id):
    """This device keeps its data with the password, so it unlocks with it too (proved by `auth`, never the password).
    Only this session: another device of the same account still unlocks with the code or a passkey."""
    body = json_body()
    by_password = body.get('password')
    if not isinstance(by_password, bool):
        return jsonify({'error': 'password must be true or false'}), 400
    if unlock_rate_limited(user_id):
        return too_many_requests()
    with db() as cur:
        matches = not by_password or _auth_matches(cur, user_id, body.get('auth'))
        if matches:
            cur.execute('UPDATE sessions SET unlock_by_password = %s WHERE id = %s AND user_id = %s',
                        (by_password, session.get('sid') or '', user_id))
    # A wrong password here counts like a wrong unlock: it answers the same question
    return jsonify({'success': True}) if matches else failed_unlock()
