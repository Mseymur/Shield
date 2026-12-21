"""Passkeys (WebAuthn): phishing-resistant sign-in. A passkey is bound to this site's origin by the browser, so a
lookalike site can't relay it the way it can relay a password plus a 2FA code. It works with Touch ID / Face ID and
iCloud Keychain on Apple devices, Windows Hello, Android and security keys.

Configured only from the environment (WEBAUTHN_RP_ID, WEBAUTHN_ORIGIN), never from the request's Host header:
the server must know its real origin to tell it apart from a phishing site's.
"""
import json
import logging
import os
import secrets
import time

from flask import Blueprint, jsonify, session
from webauthn import (generate_authentication_options, generate_registration_options, options_to_json,
                      verify_authentication_response, verify_registration_response)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (AuthenticatorAttachment, AuthenticatorSelectionCriteria,
                                      PublicKeyCredentialDescriptor, PublicKeyCredentialHint, ResidentKeyRequirement,
                                      UserVerificationRequirement)

from db import db
from security import (claim_totp_step, is_ip_rate_limited, is_rate_limited, json_body, require_login, start_session,
                      too_many_requests)

bp = Blueprint('passkeys', __name__, url_prefix='/api/passkeys')
log = logging.getLogger(__name__)

RP_ID = os.environ.get('WEBAUTHN_RP_ID')          # e.g. shield-yourname.vercel.app
# e.g. https://shield-yourname.vercel.app. Browsers send an origin with no trailing slash and the check is exact, so a
# slash in the setting would refuse every passkey: it's dropped here
ORIGIN = (os.environ.get('WEBAUTHN_ORIGIN') or '').strip().rstrip('/') or None
RP_NAME = 'Shield'
CHALLENGE_SECONDS = 300
MAX_PASSKEYS_PER_USER = 10
MAX_NAME_LENGTH = 60
HANDLE_BYTES = 32
FAILED = 'Passkey sign-in failed.'
NEEDS_PASSWORD = 'Sign in with your password once to finish setting up your account. Your passkey works after that.'
# A passkey this server has no record of (its account was deleted, or saving it never finished): saying so tells a
# stranger nothing (credential ids are random) and lets the browser drop it (signalUnknownCredential)
UNKNOWN_PASSKEY = 'This passkey isn’t linked to a Shield account. Sign in with your password, then add a new passkey in Account.'
# Saving a passkey failed after the device made one: name the likely reason, and say to remove the stray one
NOT_SAVED = ' Remove the Shield passkey your password manager just saved, then try again.'
REGISTRATION_REASONS = (
    ('origin', 'This page’s address doesn’t match Shield’s passkey settings, so the passkey wasn’t saved.'),
    ('verif', 'Your device didn’t confirm it’s you (Touch ID, Face ID or a PIN), so the passkey wasn’t saved.'),
)
STEP_UP_FAILED = 'Enter a current code from your authenticator app.'
PASSKEY, SECURITY_KEY = 'passkey', 'security-key'  # what "Add a passkey" / "Add a security key" ask for
ROAMING_TRANSPORTS = {'usb', 'nfc', 'ble', 'smart-card'}
BUILT_IN_TRANSPORTS = {'internal', 'hybrid'}  # this computer, or a phone over QR (which also says cross-platform)


def _not_configured():
    return jsonify({'error': 'Passkeys are not set up on this server.'}), 503


def _store_challenge(cur, challenge, purpose, user_id=None):
    challenge_id = secrets.token_urlsafe(24)
    cur.execute('''INSERT INTO webauthn_challenges (id, challenge, purpose, user_id, expires_at)
                   VALUES (%s, %s, %s, %s, CURRENT_TIMESTAMP + make_interval(secs => %s))''',
                (challenge_id, bytes_to_base64url(challenge), purpose, user_id, CHALLENGE_SECONDS))
    session[f'webauthn_{purpose}'] = challenge_id


def _take_challenge(cur, purpose, user_id=None):
    """The pending challenge, deleted in the same step: usable exactly once, and only before it expires."""
    challenge_id = session.pop(f'webauthn_{purpose}', None)
    if not challenge_id:
        return None
    cur.execute('''DELETE FROM webauthn_challenges
                   WHERE id = %s AND purpose = %s AND expires_at > CURRENT_TIMESTAMP
                     AND user_id IS NOT DISTINCT FROM %s
                   RETURNING challenge''', (challenge_id, purpose, user_id))
    row = cur.fetchone()
    return base64url_to_bytes(row['challenge']) if row else None


def _handle_for(cur, user_id):
    cur.execute('SELECT webauthn_handle FROM users WHERE id = %s', (user_id,))
    handle = cur.fetchone()['webauthn_handle']
    if handle:
        return handle
    handle = bytes_to_base64url(secrets.token_bytes(HANDLE_BYTES))
    cur.execute('UPDATE users SET webauthn_handle = %s WHERE id = %s AND webauthn_handle IS NULL', (handle, user_id))
    return handle


# ---- managing passkeys (signed in) ----
# Changes need a fresh 2FA code (claim_totp_step), so a stolen session can't plant a permanent backdoor. One exception:
# in the ten minutes after sign-up (auth.verify_2fa just checked a code), the account's first passkey needs none.

@bp.route('', methods=['GET'])
@require_login
def list_passkeys(user_id):
    with db() as cur:
        cur.execute('''SELECT id, name, backed_up, is_security_key, created_at, last_used_at FROM passkeys
                       WHERE user_id = %s ORDER BY id''', (user_id,))
        rows = cur.fetchall()
    return jsonify({'passkeys': [{
        'id': r['id'], 'name': r['name'], 'synced': r['backed_up'], 'created_at': r['created_at'].isoformat(),
        'type': SECURITY_KEY if r['is_security_key'] else PASSKEY,
        'last_used_at': r['last_used_at'].isoformat() if r['last_used_at'] else None,
    } for r in rows]})


@bp.route('/register/options', methods=['POST'])
@require_login
def registration_options(user_id):
    if not RP_ID or not ORIGIN:
        return _not_configured()
    body = json_body()
    kind = body.get('type') or PASSKEY
    if kind not in (PASSKEY, SECURITY_KEY):
        return jsonify({'error': 'Choose a passkey or a security key.'}), 400
    if is_rate_limited(f'passkey-stepup-user:{user_id}', 10, 900):
        return too_many_requests()
    just_signed_up = not body.get('totp_code') and session.get('passkey_enrol_until', 0) > time.time()
    with db() as cur:
        if just_signed_up:
            cur.execute('SELECT EXISTS (SELECT 1 FROM passkeys WHERE user_id = %s) AS has_one', (user_id,))
            allowed = not cur.fetchone()['has_one']
        else:
            allowed = claim_totp_step(cur, user_id, body.get('totp_code'))
        if not allowed:
            return jsonify({'error': STEP_UP_FAILED}), 400
        cur.execute('SELECT username FROM users WHERE id = %s', (user_id,))
        username = cur.fetchone()['username']
        cur.execute('SELECT credential_id FROM passkeys WHERE user_id = %s', (user_id,))
        existing = [PublicKeyCredentialDescriptor(id=base64url_to_bytes(r['credential_id'])) for r in cur.fetchall()]
        if len(existing) >= MAX_PASSKEYS_PER_USER:
            return jsonify({'error': 'You already have the maximum number of passkeys.'}), 409
        # A security key is asked for as a roaming (USB / NFC) FIDO2 key; still discoverable and PIN-verified, so
        # sign-in stays usernameless. Old U2F-only keys can't store a discoverable credential and are refused.
        roaming = kind == SECURITY_KEY
        options = generate_registration_options(
            rp_id=RP_ID, rp_name=RP_NAME, user_name=username, user_display_name=username,
            user_id=base64url_to_bytes(_handle_for(cur, user_id)),
            exclude_credentials=existing,
            hints=[PublicKeyCredentialHint.SECURITY_KEY] if roaming else None,
            authenticator_selection=AuthenticatorSelectionCriteria(
                authenticator_attachment=AuthenticatorAttachment.CROSS_PLATFORM if roaming else None,
                resident_key=ResidentKeyRequirement.REQUIRED,  # discoverable: sign in without typing a username
                user_verification=UserVerificationRequirement.REQUIRED))
        _store_challenge(cur, options.challenge, 'register', user_id)
    session['webauthn_register_type'] = kind
    return jsonify({'options': json.loads(options_to_json(options))})


def _is_security_key(credential, backed_up, requested):
    """For the label only: the browser reports attachment and transports unsigned, so nothing may rely on this.
    Synced or built-in means a passkey; a USB / NFC / BLE transport a security key; otherwise what was asked for."""
    credential = credential if isinstance(credential, dict) else {}  # py_webauthn also accepts it as a JSON string
    response = credential.get('response') if isinstance(credential.get('response'), dict) else {}
    reported = response.get('transports')
    transports = {t for t in reported if isinstance(t, str)} if isinstance(reported, list) else set()
    if backed_up or transports & BUILT_IN_TRANSPORTS:
        return False
    if transports & ROAMING_TRANSPORTS:
        return True
    attachment = credential.get('authenticatorAttachment')
    if attachment in ('platform', 'cross-platform'):
        return attachment == 'cross-platform'
    return requested == SECURITY_KEY


@bp.route('/register/verify', methods=['POST'])
@require_login
def registration_verify(user_id):
    if not RP_ID or not ORIGIN:
        return _not_configured()
    body = json_body()
    requested = session.pop('webauthn_register_type', PASSKEY)
    with db() as cur:
        challenge = _take_challenge(cur, 'register', user_id)
        if not challenge:
            return jsonify({'error': 'That passkey request expired. Try again.'}), 400
        try:
            verified = verify_registration_response(
                credential=body.get('credential'), expected_challenge=challenge, expected_rp_id=RP_ID,
                expected_origin=ORIGIN, require_user_verification=True)
        except Exception as e:
            log.info(f'Passkey registration refused for user {user_id}: {e}')
            reason = next((text for key, text in REGISTRATION_REASONS if key in str(e).lower()), 'This passkey couldn’t be verified.')
            return jsonify({'error': reason + NOT_SAVED}), 400
        security_key = _is_security_key(body['credential'], verified.credential_backed_up, requested)
        default_name = 'Security key' if security_key else 'Passkey'
        name = str(body.get('name') or default_name).strip()[:MAX_NAME_LENGTH] or default_name
        cur.execute('''INSERT INTO passkeys (user_id, credential_id, public_key, sign_count, backed_up, is_security_key,
                                             name)
                       VALUES (%s, %s, %s, %s, %s, %s, %s) ON CONFLICT (credential_id) DO NOTHING RETURNING id''',
                    (user_id, bytes_to_base64url(verified.credential_id),
                     bytes_to_base64url(verified.credential_public_key), verified.sign_count,
                     verified.credential_backed_up, security_key, name))
        if not cur.fetchone():
            return jsonify({'error': 'That passkey is already registered.'}), 409
    session.pop('passkey_enrol_until', None)  # the sign-up window is for the first passkey only
    return jsonify({'success': True})


@bp.route('/<int:passkey_id>/delete', methods=['POST'])
@require_login
def delete_passkey(user_id, passkey_id):
    if is_rate_limited(f'passkey-stepup-user:{user_id}', 10, 900):
        return too_many_requests()
    with db() as cur:
        cur.execute('SELECT 1 FROM passkeys WHERE id = %s AND user_id = %s', (passkey_id, user_id))
        if not cur.fetchone():
            return jsonify({'error': 'Passkey not found'}), 404
        if not claim_totp_step(cur, user_id, json_body().get('totp_code')):
            return jsonify({'error': STEP_UP_FAILED}), 400
        cur.execute('DELETE FROM passkeys WHERE id = %s AND user_id = %s', (passkey_id, user_id))
    return jsonify({'success': True})


# ---- signing in (no session yet) ----

@bp.route('/login/options', methods=['POST'])
def login_options():
    if not RP_ID or not ORIGIN:
        return _not_configured()
    if is_ip_rate_limited('passkey-login', 30, 900):
        return too_many_requests()
    # No username and no allowCredentials: the browser offers this site's passkeys, and the server reveals nothing
    options = generate_authentication_options(rp_id=RP_ID, user_verification=UserVerificationRequirement.REQUIRED)
    with db() as cur:
        _store_challenge(cur, options.challenge, 'login')
    return jsonify({'options': json.loads(options_to_json(options))})


def _known_credential(credential):
    if not isinstance(credential, dict) or not isinstance(credential.get('id'), str):
        return False
    with db() as cur:
        cur.execute('SELECT 1 FROM passkeys WHERE credential_id = %s', (credential['id'],))
        return cur.fetchone() is not None


def _verify_assertion(cur, credential, challenge):
    """The signed-in user's row, or None. Every failure looks the same to the caller."""
    if not isinstance(credential, dict) or not isinstance(credential.get('id'), str):
        return None
    cur.execute('''SELECT p.id AS passkey_id, p.public_key, p.sign_count, u.id, u.username, u.webauthn_handle,
                          u.totp_verified, u.kdf_version, u.account_key IS NOT NULL AS has_account_key
                   FROM passkeys p JOIN users u ON u.id = p.user_id
                   WHERE p.credential_id = %s FOR UPDATE OF p''', (credential['id'],))
    row = cur.fetchone()
    if not row or not row['totp_verified']:
        return None
    # The authenticator's user handle must be this credential owner's (defence against a mismatched credential)
    response = credential.get('response') if isinstance(credential.get('response'), dict) else {}
    if response.get('userHandle') != row['webauthn_handle']:
        return None
    try:
        verified = verify_authentication_response(
            credential=credential, expected_challenge=challenge, expected_rp_id=RP_ID, expected_origin=ORIGIN,
            credential_public_key=base64url_to_bytes(row['public_key']),
            credential_current_sign_count=row['sign_count'], require_user_verification=True)
    except Exception as e:
        log.info(f"Passkey sign-in refused for user {row['id']}: {e}")
        return None
    cur.execute('UPDATE passkeys SET sign_count = %s, last_used_at = CURRENT_TIMESTAMP WHERE id = %s',
                (verified.new_sign_count, row['passkey_id']))
    return row


@bp.route('/login/verify', methods=['POST'])
def login_verify():
    if not RP_ID or not ORIGIN:
        return _not_configured()
    if is_ip_rate_limited('passkey-login', 30, 900):
        return too_many_requests()
    with db() as cur:
        challenge = _take_challenge(cur, 'login')
        user = _verify_assertion(cur, json_body().get('credential'), challenge) if challenge else None
    if not user:
        if not _known_credential(json_body().get('credential')):
            return jsonify({'error': UNKNOWN_PASSKEY, 'code': 'unknown_passkey'}), 401
        return jsonify({'error': FAILED}), 401
    if user['kdf_version'] != 2 or not user['has_account_key']:
        # No account key yet (sign-up was cut short before saving it): a device signed in with a passkey couldn't sign
        # itself. The password sign-in makes the key; until then the passkey can't sign it in
        return jsonify({'error': NEEDS_PASSWORD, 'code': 'needs_password'}), 403
    from auth import log_login_attempt  # deferred: auth imports from security too
    log_login_attempt(user['id'], success=True)
    start_session(user)
    return jsonify({'success': True, 'username': user['username'], 'user_id': user['id']})

