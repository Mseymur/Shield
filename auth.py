"""Accounts: signup with mandatory TOTP, login, sessions, profile, password change, account deletion."""
import base64
import io
import ipaddress
import logging
import os
import secrets
import time

import geoip2.database
import psycopg2
import pyotp
import qrcode
from qrcode.image.svg import SvgPathFillImage
from flask import Blueprint, g, jsonify, request, session

from db import db, utc_now
from erasure import erase_account
from keys import is_sealed, open_totp_secret, seal_totp_secret
from security import (client_ip, end_session, is_ip_rate_limited, is_network_rate_limited, is_rate_limited,
                      network_bucket, require_login, revoke_other_sessions, start_session, too_many_requests, verify_totp)

from account_keys import USERNAME_PATTERN, change_auth, hash_auth, valid_auth, valid_salt
from account_keys import check_auth as auth_matches

bp = Blueprint('auth', __name__)
log = logging.getLogger(__name__)

TOTP_CODE_LENGTH = 6
LOGIN_HISTORY_LIMIT = 50
MAX_USER_AGENT_LENGTH = 512
INVALID_LOGIN = 'Invalid username, password, or authentication code.'
OLD_APP = 'This version of Shield is no longer supported. Update to continue.'
PASSKEY_ENROL_SECONDS = 10 * 60  # right after sign-up (passkeys.py)
# One answer for taken, lookalike, reserved and retired names, so none of those lists can be enumerated
USERNAME_TAKEN = 'That username is taken or too similar to an existing one.'
# Names that could pose as Shield itself, compared by skeleton (so "Sh1eld_Support" counts). Brand terms match
# anywhere; role words at either end ("admin_bob", "siteadmin"), where a substring would refuse "badminton";
# short generic words only as the whole name ("staffan", "ecosystem" stay free).
RESERVED_BRAND = ['shield', 'verif']
RESERVED_ROLES = ['admin', 'support', 'security', 'official', 'moderator']
RESERVED_NAMES = ['staff', 'system', 'team', 'help', 'root', 'mod', 'noreply', 'everyone', 'owner']
# Taken, pending (unexpired), retired or reserved: every lookalike rule lives in SQL's username_skeleton()
USERNAME_UNAVAILABLE_SQL = '''
    WITH n AS (SELECT username_skeleton(%(name)s) AS sk)
    SELECT EXISTS (SELECT 1 FROM users, n WHERE username_skeleton = n.sk)
        OR EXISTS (SELECT 1 FROM temporary_registrations, n WHERE username_skeleton = n.sk)
        OR EXISTS (SELECT 1 FROM retired_usernames, n WHERE skeleton = n.sk)
        OR EXISTS (SELECT 1 FROM unnest(%(brand)s::text[]) r, n WHERE strpos(n.sk, username_skeleton(r)) > 0)
        OR EXISTS (SELECT 1 FROM unnest(%(roles)s::text[]) r, n  -- skeletons are [a-z0-9] only: no LIKE wildcards
                   WHERE n.sk LIKE username_skeleton(r) || '%%' OR n.sk LIKE '%%' || username_skeleton(r))
        OR EXISTS (SELECT 1 FROM unnest(%(names)s::text[]) r, n WHERE n.sk = username_skeleton(r))
        AS unavailable
'''
# Hashed against when the account doesn't exist, so response time doesn't reveal which usernames are real
# Checked for unknown usernames too, so how long a wrong answer takes says nothing about whether the account exists
DUMMY_AUTH_HASH = hash_auth(secrets.token_hex(32))

GEOIP_DB = os.environ.get('GEOIP_DB')
geoip_reader = None
if GEOIP_DB and os.path.exists(GEOIP_DB):
    try:
        geoip_reader = geoip2.database.Reader(GEOIP_DB)
    except Exception as e:
        log.error(f"Failed to load GeoIP database: {e}")


def qr_data_uri(data):
    buffer = io.BytesIO()
    qrcode.make(data, image_factory=SvgPathFillImage).save(buffer)  # SVG: no image library needed
    return 'data:image/svg+xml;base64,' + base64.b64encode(buffer.getvalue()).decode()


def get_location_from_ip(ip_address):
    if ip_address in ['127.0.0.1', 'localhost', '::1', 'Unknown']:
        return 'Local Machine'
    if geoip_reader:
        try:
            response = geoip_reader.city(ip_address)
            return response.country.name or 'Unknown'  # the country only: a city narrows someone down too far
        except Exception as e:
            log.error(f'GeoIP lookup failed: {type(e).__name__}')  # never log the address
    try:
        address = ipaddress.ip_address(ip_address)
    except ValueError:
        return 'Unknown'
    if address.is_link_local:
        return 'Link-Local'
    if address.is_private:
        return 'Private Network'
    return 'Public network'  # no part of the address: that's what the network column is for


def log_login_attempt(user_id, success=True):
    """Enough to spot a sign-in that wasn't you, and no more: the network (an IPv4 /24 or IPv6 /48), never the
    address, and the country, never the city. The full address is only used for the lookup, then dropped."""
    try:
        address = client_ip()
        user_agent = request.headers.get('User-Agent', 'Unknown')[:MAX_USER_AGENT_LENGTH]
        location = get_location_from_ip(address) if success else None
        with db() as cur:
            cur.execute('''
                INSERT INTO login_history (user_id, timestamp, ip_address, user_agent, location, success)
                VALUES (%s, %s, %s, %s, %s, %s)
            ''', (user_id, utc_now(), network_bucket(address), user_agent, location, success))
    except Exception as e:
        log.error(f"Error logging login attempt: {e}")


@bp.route('/login', methods=['POST'])
def login():
    username = request.form.get('username', '').strip()
    # The password never comes here: `auth` is derived from it on the device (account_keys.py)
    auth = request.form.get('auth', '')
    totp_code = request.form.get('totp_code', '').strip()

    if not username or not valid_auth(auth) or not totp_code:
        if request.form.get('password'):
            return jsonify({'error': OLD_APP}), 400
        return jsonify({'error': 'Username, password, and authentication code are required.'}), 400

    if is_ip_rate_limited('login', 20, 900) or is_network_rate_limited('login', 200, 900):
        return too_many_requests()
    if not USERNAME_PATTERN.match(username):
        # Can't be a real account; also keeps oversized input out of the rate-limit key and the query
        return jsonify({'error': INVALID_LOGIN}), 401

    with db() as cur:
        cur.execute('''
            SELECT id, username, password, totp_secret, totp_verified, last_totp_step, kdf_version
            FROM users WHERE lower(username) = lower(%s) ORDER BY username = %s DESC LIMIT 1
        ''', (username, username))
        user = cur.fetchone()
    known = bool(user) and user['kdf_version'] == 2
    password_ok = auth_matches(user['password'] if known else DUMMY_AUTH_HASH, auth) and known
    # Only callers who already know the password count against the account: strangers can't lock it out by
    # guessing, and the second factor still can't be brute-forced. Wrong-password responses are identical for
    # existing and unknown accounts, so guessing gets no signal.
    if password_ok and is_rate_limited(f'login-user:{user["id"]}', 10, 900):
        return too_many_requests()

    authenticated = False
    with db() as cur:
        # Accounts that never finished 2FA setup get the generic answer: a distinct one would confirm the password
        if password_ok and user['totp_secret'] and user['totp_verified']:
            step = verify_totp(open_totp_secret(user['totp_secret']), totp_code, user['last_totp_step'])
            if step is not None:
                # Claim the step atomically so a code can never be used twice, even by concurrent requests
                cur.execute('''
                    UPDATE users SET last_totp_step = %s
                    WHERE id = %s AND (last_totp_step IS NULL OR last_totp_step < %s)
                ''', (step, user['id'], step))
                authenticated = cur.rowcount == 1
                if authenticated and not is_sealed(user['totp_secret']):
                    # Accounts created before secrets were encrypted at rest get sealed on next login
                    cur.execute('UPDATE users SET totp_secret = %s WHERE id = %s',
                                (seal_totp_secret(user['totp_secret']), user['id']))

    if user:
        log_login_attempt(user['id'], success=authenticated)
    if not authenticated:
        return jsonify({'error': 'Invalid username, password, or authentication code.'}), 401
    start_session(user)
    return jsonify({'success': True, 'username': user['username'], 'user_id': user['id']})


@bp.route('/signup', methods=['POST'])
def signup():
    username = request.form.get('username', '').strip()
    # The device sends `auth` and its salt, never the password (account_keys.py); it checks the password rules
    # itself, since the password never reaches us
    auth, salt = request.form.get('auth', ''), request.form.get('salt', '')

    if request.form.get('password'):
        return jsonify({'error': OLD_APP}), 400
    if not username or not auth:
        return jsonify({'error': 'Username and password are required.'}), 400
    if not (valid_auth(auth) and valid_salt(salt)):
        return jsonify({'error': 'Your app sent an invalid sign-in key. Reload and try again.'}), 400
    if not USERNAME_PATTERN.match(username):
        return jsonify({'error': 'Username must be 3-32 characters: letters, numbers, dot, dash or underscore.'}), 400
    if is_ip_rate_limited('signup', 10, 3600) or is_network_rate_limited('signup', 50, 3600):
        return too_many_requests()

    totp_secret = pyotp.random_base32()
    try:
        with db() as cur:
            # Someone else's pending signup is never discarded (that let anyone cancel a victim's registration);
            # only expired ones, or this browser's own earlier attempt, are replaced
            cur.execute('''DELETE FROM temporary_registrations WHERE username_skeleton = username_skeleton(%s)
                           AND (expires_at < CURRENT_TIMESTAMP OR id = %s)''',
                        (username, session.get('pending_registration_id') or 0))
            cur.execute(USERNAME_UNAVAILABLE_SQL, {'name': username, 'brand': RESERVED_BRAND, 'roles': RESERVED_ROLES,
                                                   'names': RESERVED_NAMES})
            if cur.fetchone()['unavailable']:
                return jsonify({'error': USERNAME_TAKEN}), 400
            # The pending registration lives only in the DB; the signed session cookie carries just its id,
            # so the hash and TOTP secret never reach the client cookie and nobody else can claim the row.
            cur.execute('''
                INSERT INTO temporary_registrations (username, password_hash, totp_secret, kdf_version, kdf_salt)
                VALUES (%s, %s, %s, %s, %s) RETURNING id
            ''', (username, hash_auth(auth), seal_totp_secret(totp_secret), 2, salt))
            pending_id = cur.fetchone()['id']
    except psycopg2.IntegrityError:  # a concurrent lookalike signup won the unique skeleton index
        return jsonify({'error': USERNAME_TAKEN}), 400
    except psycopg2.Error as e:
        log.error(f"Signup error: {e}")
        return jsonify({'error': 'An error occurred during registration. Please try again.'}), 400

    session['pending_registration_id'] = pending_id
    totp_uri = pyotp.totp.TOTP(totp_secret).provisioning_uri(name=username, issuer_name="Shield")
    return jsonify({
        'success': True,
        'username': username,
        'totp_secret': totp_secret,
        'totp_uri': totp_uri,
        'qr_code': qr_data_uri(totp_uri),
        'requires_verification': True
    })


@bp.route('/api/verify-2fa', methods=['POST'])
def verify_2fa():
    # Only the browser that signed up holds this id (signed cookie), so nobody else can claim the registration
    pending_id = session.get('pending_registration_id')
    if not pending_id:
        return jsonify({'error': 'No pending registration found. Please start signup again.'}), 401

    totp_code = request.form.get('totp_code', '').strip()
    if len(totp_code) != TOTP_CODE_LENGTH or not totp_code.isdigit():
        return jsonify({'error': 'Invalid 2FA code format'}), 400
    if is_rate_limited(f'verify-2fa:{pending_id}', 5, 3600):
        return too_many_requests()

    try:
        with db() as cur:
            cur.execute('''
                SELECT username, password_hash, totp_secret, kdf_version, kdf_salt FROM temporary_registrations
                WHERE id = %s AND expires_at > CURRENT_TIMESTAMP
            ''', (pending_id,))
            pending = cur.fetchone()
            if not pending:
                session.pop('pending_registration_id', None)
                return jsonify({'error': 'Registration expired. Please start signup again.'}), 401

            step = verify_totp(open_totp_secret(pending['totp_secret']), totp_code)
            if step is None:
                return jsonify({'error': 'Invalid 2FA code. Please check your authenticator app and try again.'}), 400

            cur.execute('''
                INSERT INTO users (username, password, totp_secret, totp_verified, last_totp_step, kdf_version, kdf_salt)
                VALUES (%s, %s, %s, TRUE, %s, %s, %s) RETURNING id, username
            ''', (pending['username'], pending['password_hash'], pending['totp_secret'], step, pending['kdf_version'],
                  pending['kdf_salt']))
            user = cur.fetchone()
            cur.execute('DELETE FROM temporary_registrations WHERE id = %s', (pending_id,))
    except psycopg2.IntegrityError:  # a lookalike account was created after this signup started
        session.pop('pending_registration_id', None)
        return jsonify({'error': USERNAME_TAKEN}), 400

    start_session(user)
    # The person just proved their code: their first passkey, if they choose one now, needs no second code
    session['passkey_enrol_until'] = int(time.time()) + PASSKEY_ENROL_SECONDS
    log_login_attempt(user['id'], success=True)
    return jsonify({
        'success': True,
        'message': '2FA setup completed successfully. Account created!',
        'username': user['username'],
        'user_id': user['id']
    })


@bp.route('/api/cancel-registration', methods=['POST'])
def cancel_registration():
    session.pop('pending_registration_id', None)
    return jsonify({'success': True, 'message': 'Registration cancelled'})


# POST only: a cross-site GET must not be able to log users out
@bp.route('/logout', methods=['POST'])
def logout():
    end_session()  # deletes the server-side record, so a copied cookie stops working too
    return jsonify({'success': True})


def _current_user(user_id):
    with db() as cur:
        cur.execute('SELECT id, username FROM users WHERE id = %s', (user_id,))
        return cur.fetchone()


@bp.route('/api/check-auth', methods=['GET'])
def check_auth():
    user = _current_user(session['user_id']) if 'user_id' in session else None
    if not user:
        return jsonify({'authenticated': False})
    return jsonify({'authenticated': True, 'username': user['username'], 'user_id': user['id'],
                    'locked': bool(g.get('locked'))})  # set by security.enforce_session


@bp.route('/api/user', methods=['GET'])
@require_login
def get_user(user_id):
    user = _current_user(user_id)
    if not user:
        return jsonify({'error': 'Not authenticated'}), 401
    return jsonify({'username': user['username'], 'user_id': user['id'], 'created_at': None})


@bp.route('/api/profile', methods=['GET'])
@require_login
def profile(user_id):
    with db() as cur:
        cur.execute('SELECT id, username FROM users WHERE id = %s', (user_id,))
        user = cur.fetchone()
        if not user:
            return jsonify({'error': 'User not found'}), 404
        cur.execute('''
            SELECT COUNT(*) AS n FROM chats c
            WHERE c.user1_id = %s OR c.user2_id = %s
               OR EXISTS (SELECT 1 FROM chat_members m WHERE m.chat_id = c.chat_id AND m.user_id = %s)
        ''', (user_id, user_id, user_id))
        chat_count = cur.fetchone()['n']
        cur.execute('SELECT COUNT(*) AS n FROM messages WHERE sender_id = %s AND NOT deleted', (user_id,))
        message_count = cur.fetchone()['n']
        cur.execute('''SELECT timestamp FROM login_history WHERE user_id = %s AND success
                       ORDER BY timestamp DESC LIMIT 1''', (user_id,))
        last = cur.fetchone()
    return jsonify({
        'username': user['username'],
        'user_id': user['id'],
        'chats_count': chat_count,
        # E2EE messages are not attributed to senders on the server, so only legacy messages are counted
        'messages_count': message_count,
        'last_login': last['timestamp'] if last else None,
        'created_at': None
    })


@bp.route('/api/change-password', methods=['POST'])
@require_login
def change_password(user_id):
    """Both passwords as `auth` values (account_keys.py), and the account key sealed with the new password's key; the
    account key itself stays the same, so friends see no change."""
    with db() as cur:
        cur.execute('SELECT password, kdf_version, account_key_sealed IS NOT NULL AS has_key FROM users WHERE id = %s', (user_id,))
        result = cur.fetchone()
    if not result:
        return jsonify({'error': 'User not found'}), 404
    current, new = request.form.get('current_auth', ''), request.form.get('new_auth', '')
    new_salt, sealed = request.form.get('new_salt', ''), request.form.get('sealed')
    if not (valid_auth(current) and valid_auth(new) and valid_salt(new_salt)) or result['kdf_version'] != 2:
        return jsonify({'error': 'All password fields are required'}), 400
    if result['has_key'] and sealed is None:  # the app didn't get to read it: change nothing
        return jsonify({'error': 'Couldn’t read your account key, so your password wasn’t changed. Try again.'}), 409
    if is_rate_limited(f'password-user:{user_id}', 5, 900):
        return too_many_requests()

    with db() as cur:
        if not auth_matches(result['password'], current):
            return jsonify({'error': 'Current password is incorrect'}), 400
        try:
            if not change_auth(cur, user_id, result['password'], new, new_salt, sealed):
                return jsonify({'error': 'Your password just changed somewhere else. Sign in again.'}), 409
        except ValueError:
            return jsonify({'error': 'Your app sent an invalid account key. Reload and try again.'}), 400
        revoke_other_sessions(cur, user_id)  # e.g. a stolen cookie; this session stays signed in
    return jsonify({'success': True, 'message': 'Password changed successfully'})

def _describe_user_agent(user_agent):
    # The desktop app sends "ShieldDesktop/<version> (macOS|Windows)" (desktop/main.js)
    browsers = [('ShieldDesktop', 'Shield app'), ('Edg', 'Edge'), ('Chrome', 'Chrome'), ('Firefox', 'Firefox'), ('Safari', 'Safari')]
    systems = [('iPhone', 'iOS'), ('Android', 'Android'), ('Windows', 'Windows'), ('Mac', 'macOS'), ('macOS', 'macOS'), ('Linux', 'Linux')]
    browser = next((name for token, name in browsers if token in user_agent), 'Unknown Browser')
    os_info = next((name for token, name in systems if token in user_agent), 'Unknown OS')
    return browser, os_info


@bp.route('/api/login-history', methods=['GET'])
@require_login
def login_history(user_id):
    with db() as cur:
        cur.execute('''
            SELECT timestamp, ip_address, user_agent, location, success FROM login_history
            WHERE user_id = %s ORDER BY timestamp DESC LIMIT %s
        ''', (user_id, LOGIN_HISTORY_LIMIT))
        history = cur.fetchall()
    entries = []
    for entry in history:
        browser, os_info = _describe_user_agent(entry['user_agent'] or '')
        entries.append({
            'timestamp': entry['timestamp'],
            'ip_address': entry['ip_address'],
            'location': entry['location'] or 'Unknown',
            'browser': browser,
            'os': os_info,
            'success': bool(entry['success'])
        })
    return jsonify({'login_history': entries})


@bp.route('/api/delete-account', methods=['POST'])
@require_login
def delete_account(user_id):
    auth = request.form.get('auth', '')  # derived from the password on the device (account_keys.py)
    totp_code = request.form.get('totp_code', '').strip()
    if not valid_auth(auth) or not totp_code:
        return jsonify({'error': 'Password and 2FA code are required for account deletion'}), 400
    if is_rate_limited(f'delete-account-user:{user_id}', 5, 900):
        return too_many_requests()

    with db() as cur:
        cur.execute('SELECT password, totp_secret, last_totp_step, kdf_version FROM users WHERE id = %s', (user_id,))
        user = cur.fetchone()
        if not user:
            return jsonify({'error': 'User not found'}), 404
        if user['kdf_version'] != 2 or not auth_matches(user['password'], auth):
            return jsonify({'error': 'Invalid password'}), 400
        if verify_totp(open_totp_secret(user['totp_secret']), totp_code, user['last_totp_step']) is None:
            return jsonify({'error': 'Invalid 2FA code'}), 400

        erase_account(cur, user_id)
    session.clear()
    return jsonify({'success': True, 'message': 'Account and all associated data have been permanently deleted'})
