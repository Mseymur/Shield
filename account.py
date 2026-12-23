"""What Shield stores about you, and your identicon pattern choice.

The export lists every row tied to the account as stored, with secrets reduced to what they are: the password
hash to its algorithm, the TOTP secret to "enabled", keys to short fingerprints, session ids left out (each is a
sign-in token). Other people's data stays out: chat members, other people's messages, erasure records.
"""
import base64
import binascii
import hashlib
import re

from flask import Blueprint, jsonify, request, session

from db import db
from security import SESSION_MAX_AGE_DAYS, is_rate_limited, json_body, require_login, too_many_requests

bp = Blueprint('account', __name__, url_prefix='/api/account')

PATTERN_VARIANTS = range(6)
FINGERPRINT_HEX = 16
CREDENTIAL_PREFIX = 8
LOGIN_HISTORY_DAYS = 30  # migrate.LOGIN_HISTORY_RETENTION
NOT_INCLUDED = [
    'Rate-limit counters: keyed by network address, not by you, and kept one day.',
    'Records that someone else deleted their account: those are about other people.',
    'Messages: end-to-end encrypted ones are ciphertext the server can’t read (counted below); members of your '
    'chats are other people.',
    'Whether someone blocked you, or held back messages you sent them: showing it would give the block away.',
]
TWO_FACTOR_STORAGE = 'Encrypted at rest. The server can decrypt it, because it checks your codes.'


def _iso(value):
    return value.isoformat() if hasattr(value, 'isoformat') else value


def _rows(cur, sql, params):
    cur.execute(sql, params)
    return [{key: _iso(value) for key, value in row.items()} for row in cur.fetchall()]


def _fingerprint(key_b64):
    try:
        raw = base64.b64decode(key_b64, validate=True)
    except (binascii.Error, ValueError):
        raw = key_b64.encode()
    return hashlib.sha256(raw).hexdigest()[:FINGERPRINT_HEX]


def _account(cur, user_id):
    cur.execute('''SELECT id, username, password, totp_verified, pattern_variant, autolock_minutes,
                          inactive_delete_days, last_active_at, terms_version, terms_accepted_at
                   FROM users WHERE id = %s''', (user_id,))
    user = cur.fetchone()
    return {
        'user_id': user['id'], 'username': user['username'],
        'password': {'algorithm': user['password'].split(':', 1)[0]},
        'two_factor': {'enabled': bool(user['totp_verified']), 'storage': TWO_FACTOR_STORAGE},
        'pattern_variant': user['pattern_variant'], 'autolock_minutes': user['autolock_minutes'],
        'inactive_delete_days': user['inactive_delete_days'], 'last_active_at': _iso(user['last_active_at']),
        'terms': {'version': user['terms_version'], 'accepted_at': _iso(user['terms_accepted_at'])},
    }


def _devices(cur, user_id):
    cur.execute('''SELECT id, signature_key, created_at, last_seen_at, revoked_at FROM devices
                   WHERE user_id = %s ORDER BY id''', (user_id,))
    return [{'id': d['id'], 'key_fingerprint': _fingerprint(d['signature_key']), 'created_at': _iso(d['created_at']),
             'last_seen_at': _iso(d['last_seen_at']), 'revoked_at': _iso(d['revoked_at'])} for d in cur.fetchall()]


def _passkeys(cur, user_id):
    cur.execute('''SELECT name, credential_id, backed_up, is_security_key, created_at, last_used_at FROM passkeys
                   WHERE user_id = %s ORDER BY id''', (user_id,))
    return [{'name': p['name'], 'credential': p['credential_id'][:CREDENTIAL_PREFIX], 'synced': p['backed_up'],
             'security_key': p['is_security_key'],
             'created_at': _iso(p['created_at']), 'last_used_at': _iso(p['last_used_at'])} for p in cur.fetchall()]


def _sessions(cur, user_id):
    cur.execute('''SELECT id, created_at, locked_at, ended_reason FROM sessions WHERE user_id = %s
                   ORDER BY created_at''', (user_id,))
    return [{'created_at': _iso(s['created_at']), 'locked': s['locked_at'] is not None,
             'ended': s['ended_reason'] is not None, 'this_device': s['id'] == session.get('sid')}
            for s in cur.fetchall()]


def _counts(cur, user_id):
    cur.execute('''SELECT
        (SELECT COUNT(*) FROM key_packages k JOIN devices d ON d.id = k.device_id WHERE d.user_id = %s) AS key_packages,
        (SELECT COUNT(*) FROM welcomes w JOIN devices d ON d.id = w.device_id WHERE d.user_id = %s) AS welcomes,
        (SELECT COUNT(*) FROM mls_messages WHERE sender_user_id = %s AND kind = 'application') AS encrypted_messages,
        (SELECT COUNT(*) FROM messages WHERE sender_id = %s) AS older_server_encrypted_messages''',
                (user_id, user_id, user_id, user_id))
    return dict(cur.fetchone())


@bp.route('/stored', methods=['GET'])
@require_login
def stored(user_id):
    if is_rate_limited(f'export-user:{user_id}', 30, 3600):
        return too_many_requests()
    with db() as cur:
        from chats import name_fields  # deferred: chats imports e2ee, which imports security
        chats = [{**c, **name_fields(c)} for c in _rows(cur, '''
            SELECT c.chat_id, c.chat_name, c.name_ct, c.is_e2ee, c.created_at,
                   CASE WHEN c.user1_id = %s THEN 'owner' ELSE 'member' END AS role
            FROM chats c WHERE c.user1_id = %s OR c.user2_id = %s
               OR EXISTS (SELECT 1 FROM chat_members m WHERE m.chat_id = c.chat_id AND m.user_id = %s)
            ORDER BY c.chat_id''', (user_id,) * 4)]
        export = {
            'account': _account(cur, user_id),
            'passkeys': _passkeys(cur, user_id),
            'sessions': _sessions(cur, user_id),
            'devices': _devices(cur, user_id),
            # Newer chats' names are stored only as ciphertext the server can't read: shown as stored
            'chats': [{'id': c['chat_id'], 'name': c['name'], 'name_encrypted': c['name_ct'], 'role': c['role'],
                       'end_to_end_encrypted': c['is_e2ee'], 'created_at': c['created_at']} for c in chats],
            'join_requests': _rows(cur, '''SELECT r.chat_id, r.device_id, r.created_at FROM join_requests r
                                           JOIN devices d ON d.id = r.device_id WHERE d.user_id = %s ORDER BY r.id''',
                                   (user_id,)),
            'contacts': _rows(cur, '''SELECT k.peer_id AS user_id, u.username, k.chat_id, k.created_at
                                      FROM contacts k JOIN users u ON u.id = k.peer_id WHERE k.user_id = %s
                                      ORDER BY k.created_at''', (user_id,)),
            # Only the hash of your friend code: the code itself never reaches the server
            'friend_code': next(iter(_rows(cur, '''SELECT code_hash, created_at, expires_at FROM friend_codes
                                                   WHERE user_id = %s''', (user_id,))), None),
            'blocks': _rows(cur, '''SELECT b.blocked_id AS user_id, u.username, b.created_at FROM blocks b
                                    JOIN users u ON u.id = b.blocked_id WHERE b.blocker_id = %s ORDER BY b.created_at''',
                            (user_id,)),
            'login_history': _rows(cur, '''SELECT timestamp, ip_address, user_agent, location, success
                                           FROM login_history WHERE user_id = %s ORDER BY id DESC''', (user_id,)),
            # Its size and date only: the backup is sealed with your recovery key, which Shield never has
            # Encrypted photos you sent that some device hasn't fetched yet (deleted once fetched, or after 7 days)
            'media': _rows(cur, '''SELECT count(*) AS count, COALESCE(SUM(size), 0)::int AS size_bytes
                                   FROM media_blobs WHERE uploader_user_id = %s''', (user_id,))[0],
            'history_backup': next(iter(_rows(cur, '''SELECT length(backup) AS size_bytes, updated_at
                                                       FROM history_backups WHERE user_id = %s''', (user_id,))), None),
            'counts': _counts(cur, user_id),
        }
    return jsonify({**export, 'retention': {'login_history_days': LOGIN_HISTORY_DAYS,
                                            'session_max_days': SESSION_MAX_AGE_DAYS},
                    'not_included': NOT_INCLUDED})


MAX_BACKUP_CHARS = 4_000_000  # under Vercel's 4.5 MB request limit; the device trims its oldest history to fit
SEALED = re.compile(r'^[A-Za-z0-9_-]+$')  # base64url, as backup.js seals it: never readable JSON


@bp.route('/backup', methods=['GET'])
@require_login
def get_backup(user_id):
    with db() as cur:
        cur.execute('SELECT backup, updated_at FROM history_backups WHERE user_id = %s', (user_id,))
        row = cur.fetchone()
    if not row:
        return jsonify({'error': 'No backup', 'code': 'no_backup'}), 404
    if request.args.get('meta'):  # just whether there is one, without sending megabytes
        return jsonify({'updated_at': _iso(row['updated_at'])})
    return jsonify({'backup': row['backup'], 'updated_at': _iso(row['updated_at'])})


@bp.route('/backup', methods=['PUT'])
@require_login
def put_backup(user_id):
    """Store this person's sealed history backup, replacing the previous one. The server can't open it."""
    request.max_content_length = MAX_BACKUP_CHARS + 1024  # above the app-wide 64 KB, set before the body is read
    backup = json_body().get('backup')
    if not isinstance(backup, str) or not 0 < len(backup) <= MAX_BACKUP_CHARS or not SEALED.match(backup):
        return jsonify({'error': 'backup must be a sealed backup from your device'}), 400
    if is_rate_limited(f'history-backup-user:{user_id}', 30, 3600):
        return too_many_requests()
    with db() as cur:
        cur.execute('''INSERT INTO history_backups (user_id, backup) VALUES (%s, %s)
                       ON CONFLICT (user_id) DO UPDATE SET backup = EXCLUDED.backup, updated_at = CURRENT_TIMESTAMP''',
                    (user_id, backup))
    return jsonify({'success': True})


@bp.route('/backup', methods=['DELETE'])
@require_login
def delete_backup(user_id):
    with db() as cur:
        cur.execute('DELETE FROM history_backups WHERE user_id = %s', (user_id,))
    return jsonify({'success': True})


@bp.route('/pattern', methods=['POST'])
@require_login
def choose_pattern(user_id):
    """Pick one of the six patterns generated from your own account id. At most once a day, so it can't flicker."""
    variant = json_body().get('variant')
    if type(variant) is not int or variant not in PATTERN_VARIANTS:
        return jsonify({'error': 'Choose one of the six patterns.'}), 400
    if is_rate_limited(f'pattern-user:{user_id}', 1, 86400):
        return too_many_requests()
    with db() as cur:
        cur.execute('UPDATE users SET pattern_variant = %s WHERE id = %s', (variant, user_id))
    return jsonify({'success': True, 'pattern_variant': variant})
