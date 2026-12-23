"""Account keys, server side (docs/security/account-keys.md).

Devices derive two keys from the password: `auth`, sent here instead of the password, and `wrap`, which never leaves
the device and seals the account key. This module hands out the sign-in parameters (salt and key-derivation cost)
without revealing whether a username exists, checks the shape of `auth` and salts, and keeps the account key: its
public half, and its private half sealed by a device. A key, once set, is never replaced through the API.
"""
import base64
import binascii
import hashlib
import hmac
import re

from flask import Blueprint, jsonify
from werkzeug.security import check_password_hash, generate_password_hash

from db import db
from keys import MASTER_KEY, decrypt_text, encrypt_text
from security import is_ip_rate_limited, is_network_rate_limited, json_body, require_login, too_many_requests

bp = Blueprint('account_keys', __name__)

KDF = {'N': 2 ** 16, 'r': 8, 'p': 1}  # devices refuse anything weaker (frontend/src/e2ee/accountKey.js KDF_FLOOR)
USERNAME_PATTERN = re.compile(r'^[A-Za-z0-9_.-]{3,32}$')
AUTH = re.compile(r'^[0-9a-f]{64}$')
SALT_BYTES = 16
PUBLIC_KEY_BYTES = 32
SEALED_BYTES = 12 + 32 + 16  # iv, Ed25519 secret key, GCM tag
_FAKE_SALT_KEY = hmac.new(MASTER_KEY.encode(), b'shield fake kdf salts v1', hashlib.sha256).digest()
# Mixed into every stored `auth` hash, and the sealed account key is encrypted again with MASTER_KEY: someone with a
# copy of the database alone can't test password guesses against either (re-review #7)
_PEPPER_KEY = hmac.new(MASTER_KEY.encode(), b'shield auth pepper v1', hashlib.sha256).digest()


def _peppered(auth):
    return hmac.new(_PEPPER_KEY, auth.encode(), hashlib.sha256).hexdigest()


def hash_auth(auth):
    return generate_password_hash(_peppered(auth))


def check_auth(stored, auth):
    return valid_auth(auth) and check_password_hash(stored, _peppered(auth))


def _b64(value, length=None, at_least=None):
    """Decoded bytes if value is canonical base64 of the right size, else None."""
    if not isinstance(value, str):
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None
    if (length is not None and len(raw) != length) or (at_least is not None and len(raw) < at_least):
        return None
    return raw


def valid_auth(value):
    return isinstance(value, str) and bool(AUTH.match(value))


def valid_salt(value):
    return _b64(value, at_least=SALT_BYTES) is not None and len(value) <= 64


def fake_salt(username):
    """Stable per username, so asking twice can't tell a real account from a made-up one."""
    digest = hmac.new(_FAKE_SALT_KEY, username.lower().encode(), hashlib.sha256).digest()
    return base64.b64encode(digest[:SALT_BYTES]).decode()


@bp.route('/api/auth/params', methods=['POST'])
def sign_in_params():
    """What a device needs before signing in: the same shape for every username, real or not."""
    if is_ip_rate_limited('auth-params', 30, 900) or is_network_rate_limited('auth-params', 300, 900):
        return too_many_requests()
    username = json_body().get('username')
    username = username.strip() if isinstance(username, str) else ''
    if not USERNAME_PATTERN.match(username):  # also: other scripts' letters lowercase differently here and in Postgres
        return jsonify({'version': 2, 'salt': fake_salt(username), 'kdf': KDF})
    with db() as cur:
        # Any capitalisation, like sign-in and like fake_salt: if only the exact one found the account, asking for both
        # "Alice" and "alice" would tell a real account from a made-up one
        cur.execute('''SELECT kdf_version, kdf_salt FROM users WHERE lower(username) = lower(%s)
                       ORDER BY username = %s DESC LIMIT 1''', (username, username))
        user = cur.fetchone()
    real = user and user['kdf_version'] == 2 and user['kdf_salt']
    return jsonify({'version': 2, 'salt': user['kdf_salt'] if real else fake_salt(username), 'kdf': KDF})


@bp.route('/api/account/key', methods=['GET'])
@require_login
def get_account_key(user_id):
    with db() as cur:
        cur.execute('SELECT account_key, account_key_sealed FROM users WHERE id = %s', (user_id,))
        row = cur.fetchone()
    if not row or not row['account_key']:
        return jsonify({'error': 'No account key yet'}), 404
    return jsonify({'public_key': row['account_key'], 'sealed': decrypt_text(row['account_key_sealed'])})


@bp.route('/api/account/key', methods=['PUT'])
@require_login
def set_account_key(user_id):
    """The account key, made on a device. Set once: replacing it would let anyone holding a session swap the key
    that vouches for this person's devices."""
    body = json_body()
    if _b64(body.get('public_key'), length=PUBLIC_KEY_BYTES) is None or _b64(body.get('sealed'), length=SEALED_BYTES) is None:
        return jsonify({'error': 'public_key (32 bytes) and sealed (60 bytes) are required, base64'}), 400
    with db() as cur:
        cur.execute('''UPDATE users SET account_key = %s, account_key_sealed = %s
                       WHERE id = %s AND account_key IS NULL''', (body['public_key'], encrypt_text(body['sealed']), user_id))
        if cur.rowcount != 1:
            return jsonify({'error': 'This account already has a key'}), 409
    return jsonify({'success': True})


def change_auth(cur, user_id, old_stored, new_auth, new_salt, sealed):
    """Change-password in one statement: the new `auth` hash, its salt and the account key sealed with the new
    password's key, only if the stored hash is still the one just checked (two changes at once can't leave a hash and
    a sealed key from different passwords: re-review #6). False when another change got there first. An account with a
    key must send it sealed again: left under the old password, nothing could ever open it."""
    if sealed is not None and _b64(sealed, length=SEALED_BYTES) is None:
        raise ValueError('sealed')
    cur.execute('''UPDATE users SET password = %s, kdf_salt = %s,
                          account_key_sealed = CASE WHEN %s::text IS NULL THEN account_key_sealed ELSE %s END
                   WHERE id = %s AND password = %s AND (%s::text IS NOT NULL OR account_key_sealed IS NULL)''',
                (hash_auth(new_auth), new_salt, sealed, sealed and encrypt_text(sealed), user_id, old_stored, sealed))
    return cur.rowcount == 1
