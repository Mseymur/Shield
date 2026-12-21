"""Friends, added with a single-use friend code instead of a chat's join code.

The code is made on the issuer's device and never leaves the two devices: the server sees only
SHA-256("shield-friend-code-v1|" + code), so it can neither redeem a code itself nor forge the friendship proof.
Handing out a code is the consent. Redeeming it makes both people contacts and opens a 'direct' chat of exactly
two people, owned by the redeemer, with the issuer's devices queued for the redeemer's device to add. The redeemer's
device then stores HMAC(code, group id | redeemer | issuer) here, and the issuer's device accepts the chat's Welcome
only if that proof matches the code it kept (frontend/src/e2ee).

Nothing here reveals whether a code exists, who issued it, or who blocked whom: every failed redemption looks the
same, and redemption is rate-limited hard (that, and 80 random bits per code, is the defence against guessing).
"""
import re

from flask import Blueprint, jsonify

from db import db
from security import (is_ip_rate_limited, is_network_rate_limited, is_rate_limited, json_body, require_login,
                      too_many_requests)

bp = Blueprint('contacts', __name__, url_prefix='/api/contacts')

CODE_HOURS = 24
CODE_HASH = re.compile(r'^[0-9a-f]{64}$')
PROOF = re.compile(r'^[A-Za-z0-9+/]{43}=$')  # base64 of a 32-byte HMAC-SHA256
NOT_WORKING = "That code didn't work"
BLOCKED_EITHER_WAY = '''EXISTS (SELECT 1 FROM blocks b WHERE (b.blocker_id = {a} AND b.blocked_id = {b})
                                                   OR (b.blocker_id = {b} AND b.blocked_id = {a}))'''


def _hash_from_body():
    value = json_body().get('code_hash')
    return value if isinstance(value, str) and CODE_HASH.match(value) else None


def _peer(cur, peer_id):
    cur.execute('SELECT id AS user_id, username, pattern_variant FROM users WHERE id = %s', (peer_id,))
    return dict(cur.fetchone())


def direct_peer(cur, row, user_id):
    """The other person in a direct chat, as seen by user_id (None once they deleted their account)."""
    if row['kind'] != 'direct':
        return None
    if row['user1_id'] != user_id:
        return _peer(cur, row['user1_id'])
    cur.execute('SELECT user_id FROM chat_members WHERE chat_id = %s', (row['chat_id'],))
    member = cur.fetchone()
    return _peer(cur, member['user_id']) if member else None


@bp.route('', methods=['GET'])
@require_login
def list_contacts(user_id):
    with db() as cur:
        # A friend's chat is only ever their direct chat: a row pointing anywhere else (never expected) gives no chat to
        # open, rather than a group where "a message to my friend" would reach everyone in it
        cur.execute('''SELECT k.peer_id AS user_id, u.username, u.pattern_variant,
                              CASE WHEN c.kind = 'direct' THEN k.chat_id END AS chat_id, k.proof, k.created_at,
                              c.user1_id = k.user_id AS i_redeemed
                       FROM contacts k JOIN users u ON u.id = k.peer_id JOIN chats c ON c.chat_id = k.chat_id
                       WHERE k.user_id = %s ORDER BY lower(u.username)''', (user_id,))
        contacts = [{**row, 'created_at': row['created_at'].isoformat()} for row in cur.fetchall()]
    return jsonify({'contacts': contacts})


@bp.route('/code', methods=['GET'])
@require_login
def current_code(user_id):
    with db() as cur:
        cur.execute('''SELECT created_at, expires_at FROM friend_codes
                       WHERE user_id = %s AND expires_at > CURRENT_TIMESTAMP''', (user_id,))
        row = cur.fetchone()
    return jsonify({'code': row and {k: v.isoformat() for k, v in row.items()}})


@bp.route('/code', methods=['POST'])
@require_login
def issue_code(user_id):
    """Store the hash of a code made on the user's device; it replaces any earlier one."""
    code_hash = _hash_from_body()
    if not code_hash:
        return jsonify({'error': 'Make the code on your device and send its hash.'}), 400
    if is_rate_limited(f'friend-code-user:{user_id}', 20, 86400):
        return too_many_requests()
    with db() as cur:
        cur.execute('''INSERT INTO friend_codes (user_id, code_hash, expires_at)
                       VALUES (%s, %s, CURRENT_TIMESTAMP + make_interval(hours => %s))
                       ON CONFLICT (user_id) DO UPDATE SET code_hash = EXCLUDED.code_hash,
                           created_at = CURRENT_TIMESTAMP, expires_at = EXCLUDED.expires_at
                       RETURNING created_at, expires_at''', (user_id, code_hash, CODE_HOURS))
        row = cur.fetchone()
    return jsonify({'code': {k: v.isoformat() for k, v in row.items()}})


@bp.route('/code/revoke', methods=['POST'])
@require_login
def revoke_code(user_id):
    with db() as cur:
        cur.execute('DELETE FROM friend_codes WHERE user_id = %s', (user_id,))
    return jsonify({'success': True})


def _existing_chat(cur, user_id, issuer_id):
    """The pair's direct chat. A contact row that points at any other chat is dropped (for both), so redeeming opens
    a proper direct chat instead of reusing it."""
    cur.execute('''SELECT k.chat_id, c.kind FROM contacts k JOIN chats c ON c.chat_id = k.chat_id
                   WHERE k.user_id = %s AND k.peer_id = %s''', (user_id, issuer_id))
    row = cur.fetchone()
    if row and row['kind'] != 'direct':
        cur.execute('''DELETE FROM contacts WHERE (user_id, peer_id) IN ((%s, %s), (%s, %s))''',
                    (user_id, issuer_id, issuer_id, user_id))
        return None
    return row and row['chat_id']


def _open_direct_chat(cur, redeemer_id, issuer_id):
    """A two-person chat owned by the redeemer, the issuer already a member, their devices queued to be added."""
    import e2ee  # deferred: e2ee imports admission, chats imports this module
    cur.execute('''INSERT INTO chats (encryption_key, join_token, user1_id, is_group, is_e2ee, kind)
                   VALUES (NULL, NULL, %s, FALSE, TRUE, 'direct') RETURNING chat_id''', (redeemer_id,))
    chat_id = cur.fetchone()['chat_id']
    cur.execute('INSERT INTO chat_members (chat_id, user_id, joined_at) VALUES (%s, %s, now()::text)',
                (chat_id, issuer_id))
    cur.execute('''INSERT INTO contacts (user_id, peer_id, chat_id) VALUES (%s, %s, %s), (%s, %s, %s)''',
                (redeemer_id, issuer_id, chat_id, issuer_id, redeemer_id, chat_id))
    e2ee.create_join_requests(cur, chat_id, issuer_id)
    return chat_id


def _guessing_limited(user_id):
    """Previews and redemptions share one budget: each is a guess at a code."""
    return (is_rate_limited(f'friend-redeem-user:{user_id}', 10, 3600) or is_ip_rate_limited('friend-redeem', 30, 3600)
            or is_network_rate_limited('friend-redeem', 100, 3600))


ISSUER_OF_CODE = f'''SELECT f.user_id FROM friend_codes f
                    WHERE f.code_hash = %s AND f.expires_at > CURRENT_TIMESTAMP AND f.user_id <> %s
                      AND NOT {BLOCKED_EITHER_WAY.format(a='f.user_id', b='%s')}'''


@bp.route('/preview', methods=['POST'])
@require_login
def preview(user_id):
    """Whose code this is, before adding them: the holder got it from that person, so this reveals nothing new, and
    it fails and is rate-limited exactly like redeeming. The code stays unused."""
    code_hash = _hash_from_body()
    if not code_hash:
        return jsonify({'error': NOT_WORKING}), 400
    if _guessing_limited(user_id):
        return too_many_requests()
    with db() as cur:
        cur.execute(ISSUER_OF_CODE, (code_hash, user_id, user_id, user_id))
        found = cur.fetchone()
        if not found:
            return jsonify({'error': NOT_WORKING}), 400
        return jsonify({'peer': _peer(cur, found['user_id'])})


@bp.route('/redeem', methods=['POST'])
@require_login
def redeem(user_id):
    code_hash = _hash_from_body()
    if not code_hash:
        return jsonify({'error': NOT_WORKING}), 400
    if _guessing_limited(user_id):
        return too_many_requests()
    from chats import CHAT_COLUMNS, chat_summary  # deferred: chats imports this module
    with db() as cur:
        # One statement consumes the code, so two people racing for it can't both win. Wrong, expired, used,
        # your own and blocked codes all just match nothing; a blocked pair's code is left in place.
        cur.execute(f'DELETE FROM friend_codes WHERE user_id = ({ISSUER_OF_CODE}) RETURNING user_id',
                    (code_hash, user_id, user_id, user_id))
        found = cur.fetchone()
        if not found:
            return jsonify({'error': NOT_WORKING}), 400
        issuer_id = found['user_id']
        chat_id = _existing_chat(cur, user_id, issuer_id) or _open_direct_chat(cur, user_id, issuer_id)
        cur.execute(f'SELECT {CHAT_COLUMNS} FROM chats c WHERE c.chat_id = %s', (chat_id,))
        row = cur.fetchone()
        peer = _peer(cur, issuer_id)
        chat = {**chat_summary(row, user_id, member_count=2), 'peer': peer}
    return jsonify({'chat': chat, 'peer': peer})


@bp.route('/<int:peer_id>/proof', methods=['POST'])
@require_login
def set_proof(user_id, peer_id):
    """The redeemer's device stores the proof once; only the issuer's device can check it (it holds the code)."""
    proof = json_body().get('proof')
    if not isinstance(proof, str) or not PROOF.match(proof):
        return jsonify({'error': 'proof must be a base64 HMAC-SHA256'}), 400
    with db() as cur:
        cur.execute('''SELECT k.chat_id, k.proof FROM contacts k JOIN chats c ON c.chat_id = k.chat_id
                       WHERE k.user_id = %s AND k.peer_id = %s AND c.user1_id = %s''', (user_id, peer_id, user_id))
        row = cur.fetchone()
        if not row:
            return jsonify({'error': 'Contact not found'}), 404
        if row['proof'] is not None:
            return jsonify({'error': 'The proof is already set'}), 409
        cur.execute('''UPDATE contacts SET proof = %s
                       WHERE (user_id, peer_id) IN ((%s, %s), (%s, %s))''', (proof, user_id, peer_id, peer_id, user_id))
    return jsonify({'success': True})


def forget_pair(cur, a, b):
    """Both sides stop being contacts (their direct chat stays). Used by removing and by blocking."""
    cur.execute('DELETE FROM contacts WHERE (user_id, peer_id) IN ((%s, %s), (%s, %s))', (a, b, b, a))


@bp.route('/<int:peer_id>/remove', methods=['POST'])
@require_login
def remove_contact(user_id, peer_id):
    with db() as cur:
        forget_pair(cur, user_id, peer_id)
    return jsonify({'success': True})
