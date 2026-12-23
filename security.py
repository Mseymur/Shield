"""Security invariants shared by every blueprint: sessions and the app lock, rate limits, CSRF, headers, chat access."""
import functools
import hmac
import ipaddress
import os
import secrets
from datetime import datetime
from urllib.parse import urlparse

import pyotp
from flask import g, jsonify, request, session

from db import db

STATE_CHANGING_METHODS = {'POST', 'PUT', 'PATCH', 'DELETE'}
SAME_SITE_FETCH = {'same-origin', 'none'}
# Extra origins allowed to make state-changing requests, e.g. a native app shell (comma-separated)
ALLOWED_ORIGINS = {o.strip() for o in os.environ.get('ALLOWED_ORIGINS', '').split(',') if o.strip()}
SESSION_MAX_AGE_DAYS = 30  # absolute lifetime; the cookie itself expires after 30 idle minutes
SESSION_ID_BYTES = 32
LOCKED = 'Shield is locked.'
# All a locked session may do: say it is locked, sign out, or unlock (safety.py, passkeys.py)
UNLOCK_ENDPOINTS = {'auth.check_auth', 'auth.logout', 'safety.unlock', 'client_policy.client_policy',  # an update check works while locked
                    'account_keys.sign_in_params'}  # a device that unlocks with its password derives auth first
MAX_FAILED_UNLOCKS = 5  # then the session ends: whoever holds the device has to sign in again
UNLOCK_ATTEMPTS_PER_15_MIN = 20
UNLOCK_FAILED = 'That didn’t unlock Shield. Try again.'
SIGNED_IN_ELSEWHERE = 'signed_in_elsewhere'  # sessions.ended_reason, and the 401's code for the client
SIGNED_IN_ELSEWHERE_ERROR = 'You signed in on another device, so Shield signed you out here.'
# Signing in (or up) from a device that was signed out elsewhere just starts afresh: no "signed out" error first
SIGN_IN_ENDPOINTS = {'auth.login', 'auth.signup', 'auth.verify_2fa', 'passkeys.login_options', 'passkeys.login_verify',
                     'account_keys.sign_in_params', 'client_policy.client_policy'}


def client_ip():
    # X-Real-IP is only trustworthy when a proxy we know overwrites it (Vercel does; set TRUST_X_REAL_IP behind
    # another such proxy). Otherwise any client could spoof it to dodge per-IP limits, so use the socket peer.
    trusted = os.environ.get('VERCEL') or os.environ.get('TRUST_X_REAL_IP')
    return (trusted and request.headers.get('X-Real-IP')) or request.remote_addr or 'Unknown'


IPV6_SUBNET_PREFIX = 64  # one IPv6 customer usually holds a whole /64: limit the block, not each address
# Wider limits per network (an IPv4 /24, an IPv6 /48 a customer may be given whole), so hopping between nearby
# addresses doesn't escape them. Never one global ceiling: anyone could trip that and stop everyone signing up.
IPV4_NETWORK_PREFIX = 24
IPV6_NETWORK_PREFIX = 48


def _address(ip):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return address.ipv4_mapped if address.version == 6 and address.ipv4_mapped else address


def ip_bucket(ip):
    """What per-IP limits count: the IPv4 address, or the IPv6 /64 it sits in."""
    address = _address(ip)
    if address is None:
        return ip
    if address.version == 6:
        return str(ipaddress.ip_network(f'{address}/{IPV6_SUBNET_PREFIX}', strict=False))
    return str(address)


def network_bucket(ip):
    """What per-network limits count: the IPv4 /24 or IPv6 /48 around the address."""
    address = _address(ip)
    if address is None:
        return ip
    prefix = IPV6_NETWORK_PREFIX if address.version == 6 else IPV4_NETWORK_PREFIX
    return str(ipaddress.ip_network(f'{address}/{prefix}', strict=False))


def is_ip_rate_limited(scope, limit, window_seconds):
    return is_rate_limited(f'{scope}-ip:{ip_bucket(client_ip())}', limit, window_seconds)


def is_network_rate_limited(scope, limit, window_seconds):
    return is_rate_limited(f'{scope}-net:{network_bucket(client_ip())}', limit, window_seconds)


def json_body():
    """The JSON request body if it is an object, else {} (a list or string must not crash a handler)."""
    body = request.get_json(silent=True)
    return body if isinstance(body, dict) else {}


def is_rate_limited(key, limit, window_seconds, cost=1):
    """Fixed-window counter in Postgres so it holds across serverless instances. cost: what this call uses up of the
    limit (bytes, for a storage allowance)."""
    with db() as cur:
        cur.execute('''
            INSERT INTO rate_limits (key, window_start, count) VALUES (%s, CURRENT_TIMESTAMP, %s)
            ON CONFLICT (key) DO UPDATE SET
                count = CASE WHEN rate_limits.window_start < CURRENT_TIMESTAMP - make_interval(secs => %s)
                             THEN EXCLUDED.count ELSE LEAST(rate_limits.count::bigint + EXCLUDED.count, 2000000000)::int END,
                window_start = CASE WHEN rate_limits.window_start < CURRENT_TIMESTAMP - make_interval(secs => %s)
                                    THEN CURRENT_TIMESTAMP ELSE rate_limits.window_start END
            RETURNING count
        ''', (key, min(cost, 2_000_000_000), window_seconds, window_seconds))  # the column is a 32-bit integer
        return cur.fetchone()['count'] > limit


def too_many_requests():
    return jsonify({'error': 'Too many attempts. Please wait a few minutes and try again.'}), 429


def secure_equals(a, b):
    # bytes, because compare_digest raises TypeError on non-ASCII str input
    return hmac.compare_digest(a.encode(), b.encode())


def verify_totp(secret, code, last_step=None):
    """Return the matched time step, or None. Steps at or before last_step are replays."""
    totp = pyotp.TOTP(secret)
    current = totp.timecode(datetime.now())
    for step in (current - 1, current, current + 1):
        if (last_step is None or step > last_step) and secure_equals(totp.generate_otp(step), code):
            return step
    return None


def claim_totp_step(cur, user_id, code):
    """Fresh 2FA proof (changing passkeys, unlocking). The code's time step is claimed atomically, exactly like at
    login, so it can't be replayed."""
    from keys import open_totp_secret  # deferred: keys needs MASTER_KEY, and `python migrate.py` imports this module
    cur.execute('SELECT totp_secret, last_totp_step FROM users WHERE id = %s', (user_id,))
    user = cur.fetchone()
    if not user or not isinstance(code, str) or not code.isdigit():
        return False
    step = verify_totp(open_totp_secret(user['totp_secret']), code, user['last_totp_step'])
    if step is None:
        return False
    cur.execute('''UPDATE users SET last_totp_step = %s
                   WHERE id = %s AND (last_totp_step IS NULL OR last_totp_step < %s)''', (step, user_id, step))
    return cur.rowcount == 1


def touch_last_active(cur, user_id):
    """Record that the person used Shield ("delete my account if I'm away"): at most one write per user per day."""
    cur.execute('''UPDATE users SET last_active_at = CURRENT_TIMESTAMP
                   WHERE id = %s AND last_active_at < CURRENT_TIMESTAMP - INTERVAL '1 day' ''', (user_id,))


def start_session(user):
    """Fresh session id (no fixation), recorded server-side so it can be revoked. One signed-in device at a time:
    every other session of the account ends (locked ones too), and is told why on its next request."""
    session.clear()  # drop anything set before authentication
    session_id = secrets.token_urlsafe(SESSION_ID_BYTES)
    with db() as cur:
        # Serializes concurrent sign-ins of one account, so they can't both survive
        cur.execute('SELECT 1 FROM users WHERE id = %s FOR UPDATE', (user['id'],))
        cur.execute('''UPDATE sessions SET ended_reason = %s, ended_at = CURRENT_TIMESTAMP
                       WHERE user_id = %s AND ended_reason IS NULL''', (SIGNED_IN_ELSEWHERE, user['id']))
        cur.execute('INSERT INTO sessions (id, user_id) VALUES (%s, %s)', (session_id, user['id']))
        touch_last_active(cur, user['id'])
    session.permanent = True
    session['user_id'] = user['id']
    session['username'] = user['username']
    session['sid'] = session_id


def end_session():
    session_id = session.get('sid')
    if session_id:
        with db() as cur:
            cur.execute('DELETE FROM sessions WHERE id = %s', (session_id,))
    session.clear()


def revoke_other_sessions(cur, user_id):
    """Sign out every session of this user except the current one (stolen cookies included)."""
    cur.execute('DELETE FROM sessions WHERE user_id = %s AND id <> %s', (user_id, session.get('sid') or ''))


def unlock_rate_limited(user_id):
    return is_rate_limited(f'unlock-user:{user_id}', UNLOCK_ATTEMPTS_PER_15_MIN, 900)


def unlock_session(cur):
    cur.execute('UPDATE sessions SET locked_at = NULL, failed_unlocks = 0 WHERE id = %s', (session.get('sid') or '',))


def failed_unlock():
    """400 keeps the lock screen up (a 401 would sign the client out); the fifth failure really signs out."""
    with db() as cur:
        cur.execute('''UPDATE sessions SET failed_unlocks = failed_unlocks + 1 WHERE id = %s
                       RETURNING failed_unlocks''', (session.get('sid') or '',))
        row = cur.fetchone()
    if row and row['failed_unlocks'] < MAX_FAILED_UNLOCKS:
        return jsonify({'error': UNLOCK_FAILED}), 400
    end_session()
    return jsonify({'error': 'Too many attempts. Shield signed you out on this device.'}), 401


def require_login(view):
    """401 unless logged in; passes the user id as the first argument."""
    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        user_id = session.get('user_id')
        if user_id is None:
            return jsonify({'error': 'Not authenticated'}), 401
        return view(user_id, *args, **kwargs)
    return wrapper


def is_chat_member(cur, chat_id, user_id):
    """Single source of truth for chat access: owner, direct participant, or group member."""
    cur.execute('''
        SELECT 1 FROM chats c
        WHERE c.chat_id = %s AND (c.user1_id = %s OR c.user2_id = %s OR
              EXISTS (SELECT 1 FROM chat_members m WHERE m.chat_id = c.chat_id AND m.user_id = %s))
    ''', (chat_id, user_id, user_id, user_id))
    return cur.fetchone() is not None


def reject_cross_site_writes():
    """CSRF defence beyond SameSite=Lax: refuse state-changing requests that a browser marks as cross-site."""
    if request.method not in STATE_CHANGING_METHODS:
        return None
    origin = request.headers.get('Origin')
    if origin and origin in ALLOWED_ORIGINS:
        return None
    fetch_site = request.headers.get('Sec-Fetch-Site')
    if fetch_site:  # set by every current browser and not forgeable by page script
        allowed = fetch_site in SAME_SITE_FETCH
    else:
        allowed = not origin or urlparse(origin).netloc == request.host
    return None if allowed else (jsonify({'error': 'Cross-site request refused'}), 403)


def enforce_session():
    """A cookie is only as good as its server-side record: revoked, expired or unknown sessions are dropped, one
    ended by a sign-in elsewhere is told so once, and a locked one gets nothing but 423 until it is unlocked."""
    # ponytail: one indexed lookup per authenticated request; cache if it ever shows up in profiles
    user_id = session.get('user_id')
    if user_id is None:
        return None
    with db() as cur:
        cur.execute('''SELECT locked_at, ended_reason FROM sessions WHERE id = %s AND user_id = %s
                       AND created_at > CURRENT_TIMESTAMP - make_interval(days => %s)''',
                    (session.get('sid') or '', user_id, SESSION_MAX_AGE_DAYS))
        row = cur.fetchone()
        if row and row['ended_reason']:
            cur.execute('DELETE FROM sessions WHERE id = %s', (session.get('sid'),))
        elif row and row['locked_at'] is None:
            touch_last_active(cur, user_id)
    if not row:
        session.clear()
        return None
    if row['ended_reason']:
        session.clear()
        if request.endpoint in SIGN_IN_ENDPOINTS:
            return None
        return jsonify({'error': SIGNED_IN_ELSEWHERE_ERROR, 'code': SIGNED_IN_ELSEWHERE}), 401
    g.locked = row['locked_at'] is not None
    if g.locked and request.endpoint not in UNLOCK_ENDPOINTS:
        return jsonify({'error': LOCKED}), 423
    return None


def set_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Strict-Transport-Security'] = 'max-age=63072000; includeSubDomains'
    if response.mimetype == 'application/json':
        # Chat payloads may be plaintext (legacy chats); keep them out of browser and proxy caches
        response.headers['Cache-Control'] = 'no-store'
        response.headers['Content-Security-Policy'] = "default-src 'none'; frame-ancestors 'none'"
    return response


def init_security(app):
    app.before_request(reject_cross_site_writes)
    app.before_request(enforce_session)
    app.after_request(set_security_headers)
