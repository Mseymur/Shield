"""MLS (RFC 9420) delivery + authentication service for end-to-end encrypted chats.

The server never holds group keys and never decrypts anything. It:
  * certifies device signature keys (server-signed device certificates = the MLS Authentication Service),
  * stores single-use KeyPackages,
  * totally orders handshake traffic: exactly one commit per epoch, enforced under a row lock,
  * checks only the public MLS header (wire format, group id, epoch, content type) of what it relays,
  * relays opaque ciphertext and Welcomes to chat members only, without recording which device sent what.
Who may add/remove is enforced again by every client when it processes a commit, because the
server cannot see inside one.
"""
import base64
import binascii
import secrets
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from flask import Blueprint, jsonify, request, session

import admission
from db import db
from keys import MASTER_KEY
from migrate import KEY_PACKAGE_SERVE_DAYS
from security import is_rate_limited, json_body, require_login, revoke_other_sessions, too_many_requests

bp = Blueprint('e2ee', __name__, url_prefix='/api/e2ee')

MAX_BODY_BYTES = 2 * 1024 * 1024  # commits carry the ratchet tree + a Welcome
MAX_DEVICES_PER_USER = 10
MAX_KEY_PACKAGES_PER_UPLOAD = 100
MAX_KEY_PACKAGES_STORED = 200
MAX_KEY_PACKAGE_BYTES = 16 * 1024
MAX_APPLICATION_MESSAGE_BYTES = 64 * 1024
MAX_FETCH = 500
# Messages and commits stay until the chat is deleted, so what one account may add in a day is bounded: a commit can
# be 2 MB and the whole database is about 0.5 GB. Per sender, never per chat: a full chat would lock its owner out
MAX_STORED_BYTES_PER_DAY = 20 * 1024 * 1024
DAY_SECONDS = 24 * 60 * 60
STORED_TOO_MUCH = 'You’ve sent as much as Shield can store for one person in a day. Try again tomorrow.'
OWNER_ONLY_MINUTES = 5  # after a repair, only the owner changes the group: time to remove whoever broke it
APPROVAL_SIGNATURE_BYTES = 64  # Ed25519
MIN_TTL_SECONDS = 30  # disappearing messages: the shortest and longest lifetimes a sender may ask for
MAX_TTL_SECONDS = 365 * 24 * 60 * 60
ED25519_PUBLIC_KEY_BYTES = 32
ACTIVE_DEVICE_DAYS = 60  # devices not seen for this long are not queued for new chats
# Senders and commits in one chat take turns: FOR NO KEY UPDATE conflicts with itself and with a commit's
# FOR UPDATE, so ids commit in order and a poller can never step past a message that is still being written
SEND_LOCK = 'FOR NO KEY UPDATE OF c'

# RFC 9420 wire values
MLS10 = 1
WIRE_PUBLIC_MESSAGE, WIRE_PRIVATE_MESSAGE, WIRE_WELCOME, WIRE_GROUP_INFO, WIRE_KEY_PACKAGE = 1, 2, 3, 4, 5
SENDER_MEMBER, SENDER_NEW_MEMBER_COMMIT = 1, 4
CONTENT_APPLICATION, CONTENT_COMMIT = 1, 3


def _server_signing_key():
    # Derived from MASTER_KEY so deployments need no new secret. Rotating MASTER_KEY re-keys device
    # certificates: every device must enrol again and existing E2EE groups stop validating.
    seed = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b'shield device certificate signing key v1').derive(MASTER_KEY.encode())
    return Ed25519PrivateKey.from_private_bytes(seed)


SIGNING_KEY = _server_signing_key()
SERVER_PUBLIC_KEY = base64.b64encode(SIGNING_KEY.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def device_certificate(user_id, username, device_id, signature_key_b64):
    message = f"shield-device-v1\n{user_id}\n{username}\n{device_id}\n{signature_key_b64}".encode()
    return base64.b64encode(SIGNING_KEY.sign(message)).decode()


def group_id_for(chat_id, owner_id, kind='group', peer_id=None):
    # The owner, and for a community or a direct chat its kind, are part of the MLS group id, so every member learns
    # them from signed group state, not from us. A direct chat also names its other person, so members' devices
    # refuse anyone else. Must match groupIdFor() in frontend/src/e2ee/mls.js.
    suffix = {'community': '-community', 'direct': f'-direct-{peer_id}'}.get(kind, '')
    return f'shield-chat-{chat_id}-owner-{owner_id}{suffix}'.encode()


def _group_id(chat):
    return group_id_for(chat['chat_id'], chat['owner_id'], chat['kind'], chat.get('peer_id'))


# ---- minimal parsing of the public MLS header ----

def _read_varint(raw, offset):
    """RFC 9420 \u00a72.1.2 variable-length integer: returns (value, new_offset) or raises ValueError."""
    if offset >= len(raw):
        raise ValueError('truncated')
    prefix = raw[offset] >> 6
    if prefix == 3:
        raise ValueError('invalid varint')
    size = 1 << prefix
    if offset + size > len(raw):
        raise ValueError('truncated')
    value = int.from_bytes(raw[offset:offset + size], 'big') & ((1 << (8 * size - 2)) - 1)
    return value, offset + size


def mls_wire_format(raw):
    if len(raw) < 4:
        return None
    version, wire_format = struct.unpack('>HH', raw[:4])
    return wire_format if version == MLS10 else None


def private_message_header(raw):
    """(group_id, epoch, content_type) of an MLS PrivateMessage, or None if it isn't one."""
    if mls_wire_format(raw) != WIRE_PRIVATE_MESSAGE:
        return None
    try:
        length, offset = _read_varint(raw, 4)
        group_id = raw[offset:offset + length]
        offset += length
        if len(group_id) != length or offset + 9 > len(raw):
            return None
        epoch = struct.unpack('>Q', raw[offset:offset + 8])[0]
        return group_id, epoch, raw[offset + 8]
    except ValueError:
        return None


def public_message_header(raw):
    """(group_id, epoch, sender_type, content_type) of an MLS PublicMessage, or None if it isn't one."""
    if mls_wire_format(raw) != WIRE_PUBLIC_MESSAGE:
        return None
    try:
        length, offset = _read_varint(raw, 4)
        group_id = raw[offset:offset + length]
        offset += length
        if len(group_id) != length or offset + 9 > len(raw):
            return None
        epoch, sender_type = struct.unpack('>QB', raw[offset:offset + 9])
        offset += 9 + (4 if sender_type == SENDER_MEMBER else 0)  # a member sender carries its leaf index
        authenticated_data, offset = _read_varint(raw, offset)
        offset += authenticated_data
        return (group_id, epoch, sender_type, raw[offset]) if offset < len(raw) else None
    except ValueError:
        return None


def _error(message, status, **extra):
    return jsonify({'error': message, **extra}), status


def _b64(value, max_bytes):
    """Decoded bytes if value is canonical base64 of 1..max_bytes bytes, else None."""
    if not isinstance(value, str):
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw if 0 < len(raw) <= max_bytes else None


def _over_daily_storage(user_id, *stored):
    size = sum(len(text) for text in stored if text)
    return is_rate_limited(f'e2ee-stored-user:{user_id}', MAX_STORED_BYTES_PER_DAY, DAY_SECONDS, cost=size)


def _member_chat(cur, chat_id, user_id, lock=''):
    cur.execute(f'''
        SELECT c.chat_id, c.user1_id AS owner_id, c.is_group, c.kind, c.mls_epoch,
               (SELECT m.user_id FROM chat_members m WHERE m.chat_id = c.chat_id AND c.kind = 'direct') AS peer_id
        FROM chats c
        WHERE c.chat_id = %s AND c.is_e2ee AND (c.user1_id = %s OR EXISTS (
            SELECT 1 FROM chat_members m WHERE m.chat_id = c.chat_id AND m.user_id = %s))
        {lock}''', (chat_id, user_id, user_id))
    return cur.fetchone()


def _own_device(cur, device_id, user_id):
    cur.execute('SELECT id FROM devices WHERE id = %s AND user_id = %s AND revoked_at IS NULL', (device_id, user_id))
    return cur.fetchone()


def create_join_requests(cur, chat_id, user_id):
    """Invite-code join for an E2EE chat: queue every device of the user for approval by a member.
    Returns the number of devices queued (0 means the user must register a device first)."""
    cur.execute('''
        INSERT INTO join_requests (chat_id, device_id)
        SELECT %s, id FROM devices
        WHERE user_id = %s AND revoked_at IS NULL
          AND last_seen_at > CURRENT_TIMESTAMP - make_interval(days => %s)
        ON CONFLICT (chat_id, device_id) DO NOTHING''', (chat_id, user_id, ACTIVE_DEVICE_DAYS))
    cur.execute('''SELECT COUNT(*) AS n FROM join_requests r JOIN devices d ON d.id = r.device_id
                   WHERE r.chat_id = %s AND d.user_id = %s''', (chat_id, user_id))
    return cur.fetchone()['n']


@bp.before_request
def allow_larger_bodies():
    request.max_content_length = MAX_BODY_BYTES


@bp.route('/server-key', methods=['GET'])
def server_key():
    return jsonify({'public_key': SERVER_PUBLIC_KEY})


# ---- devices ----

@bp.route('/devices', methods=['POST'])
@require_login
def register_device(user_id):
    raw = _b64(json_body().get('signature_key'), ED25519_PUBLIC_KEY_BYTES)
    if raw is None or len(raw) != ED25519_PUBLIC_KEY_BYTES:
        return _error('signature_key must be a base64 Ed25519 public key', 400)
    if is_rate_limited(f'e2ee-device-user:{user_id}', 10, 86400):
        return too_many_requests()
    signature_key = base64.b64encode(raw).decode()
    with db() as cur:
        cur.execute('SELECT COUNT(*) AS n FROM devices WHERE user_id = %s AND revoked_at IS NULL', (user_id,))
        if cur.fetchone()['n'] >= MAX_DEVICES_PER_USER:
            return _error('Too many devices. Remove an old one in your account settings first.', 409)
        cur.execute('''INSERT INTO devices (user_id, signature_key) VALUES (%s, %s)
                       ON CONFLICT DO NOTHING RETURNING id''', (user_id, signature_key))
        row = cur.fetchone()
    if not row:
        return _error('Signature key already registered', 409)
    username = session['username']
    return jsonify({'device_id': row['id'], 'user_id': user_id, 'username': username,
                    'certificate': device_certificate(user_id, username, row['id'], signature_key)})


@bp.route('/devices', methods=['GET'])
@require_login
def list_devices(user_id):
    with db() as cur:
        cur.execute('''SELECT id, created_at, last_seen_at FROM devices
                       WHERE user_id = %s AND revoked_at IS NULL ORDER BY id''', (user_id,))
        devices = [{'id': d['id'], 'created_at': d['created_at'].isoformat(), 'last_seen_at': d['last_seen_at'].isoformat()}
                   for d in cur.fetchall()]
    return jsonify({'devices': devices})


@bp.route('/devices/<int:device_id>', methods=['DELETE'])
@require_login
def revoke_device(user_id, device_id):
    """Lost or stolen browser: it can no longer fetch anything as this device, every other session of the user is
    signed out, and the owners' devices remove its keys from each chat on their next sync."""
    with db() as cur:
        cur.execute('''UPDATE devices SET revoked_at = CURRENT_TIMESTAMP
                       WHERE id = %s AND user_id = %s AND revoked_at IS NULL RETURNING id''', (device_id, user_id))
        if not cur.fetchone():
            return _error('Device not found', 404)
        for table in ('key_packages', 'join_requests', 'welcomes'):
            cur.execute(f'DELETE FROM {table} WHERE device_id = %s', (device_id,))
        revoke_other_sessions(cur, user_id)
    return jsonify({'success': True})


@bp.route('/devices/<int:device_id>/key-packages', methods=['POST'])
@require_login
def upload_key_packages(user_id, device_id):
    body = json_body()
    packages = body.get('key_packages')
    # replace: a device that just got its account signature drops the unsigned ones members would now refuse
    replace = body.get('replace', False)
    if not isinstance(replace, bool):
        return _error('replace must be true or false', 400)
    if not isinstance(packages, list) or not 0 < len(packages) <= MAX_KEY_PACKAGES_PER_UPLOAD:
        return _error(f'key_packages must be a list of 1-{MAX_KEY_PACKAGES_PER_UPLOAD} items', 400)
    decoded = [_b64(p, MAX_KEY_PACKAGE_BYTES) for p in packages]
    if any(raw is None or mls_wire_format(raw) != WIRE_KEY_PACKAGE for raw in decoded):
        return _error('Each key package must be a base64 MLS KeyPackage', 400)
    with db() as cur:
        if not _own_device(cur, device_id, user_id):
            return _error('Device not found', 404)
        if is_rate_limited(f'e2ee-kp-device:{device_id}', 20, 3600):
            return too_many_requests()
        if replace:
            cur.execute('DELETE FROM key_packages WHERE device_id = %s', (device_id,))
        cur.execute('SELECT COUNT(*) AS n FROM key_packages WHERE device_id = %s', (device_id,))
        if cur.fetchone()['n'] + len(packages) > MAX_KEY_PACKAGES_STORED:
            return _error('Too many unused key packages stored', 409)
        ids = []
        for package in packages:
            cur.execute('INSERT INTO key_packages (device_id, data) VALUES (%s, %s) RETURNING id', (device_id, package))
            ids.append(cur.fetchone()['id'])
    return jsonify({'ids': ids})


@bp.route('/devices/<int:device_id>/key-packages/count', methods=['GET'])
@require_login
def key_package_count(user_id, device_id):
    with db() as cur:
        if not _own_device(cur, device_id, user_id):
            return _error('Device not found', 404)
        # Every app start checks its KeyPackage stock, which doubles as the device's liveness signal
        cur.execute('UPDATE devices SET last_seen_at = CURRENT_TIMESTAMP WHERE id = %s', (device_id,))
        cur.execute('''SELECT COUNT(*) AS n FROM key_packages WHERE device_id = %s
                       AND created_at > CURRENT_TIMESTAMP - make_interval(days => %s)''', (device_id, KEY_PACKAGE_SERVE_DAYS))
        return jsonify({'count': cur.fetchone()['n']})


@bp.route('/devices/<int:device_id>/welcomes', methods=['GET'])
@require_login
def list_welcomes(user_id, device_id):
    with db() as cur:
        if not _own_device(cur, device_id, user_id):
            return _error('Device not found', 404)
        cur.execute('''SELECT id, chat_id, key_package_id, commit_id, data FROM welcomes
                       WHERE device_id = %s ORDER BY id''', (device_id,))
        return jsonify({'welcomes': cur.fetchall()})


@bp.route('/devices/<int:device_id>/pending-joins', methods=['GET'])
@require_login
def pending_joins(user_id, device_id):
    """Chats this device asked to join that no member has approved yet."""
    with db() as cur:
        if not _own_device(cur, device_id, user_id):
            return _error('Device not found', 404)
        cur.execute('''SELECT c.chat_id, c.chat_name, c.name_ct FROM join_requests r JOIN chats c ON c.chat_id = r.chat_id
                       WHERE r.device_id = %s ORDER BY r.id''', (device_id,))
        rows = cur.fetchall()
    return jsonify({'chats': [{'chat_id': r['chat_id'], **clean_pending_name(r)} for r in rows]})


def clean_pending_name(row):
    """{chat_name, name_ct}: the encrypted name (this device holds the key from the join code), or for older chats
    the stored name cleaned of hidden characters, like every other list."""
    from chats import name_fields  # chats imports this module at load time
    fields = name_fields(row)
    return {'chat_name': fields['name'], 'name_ct': fields['name_ct']}


@bp.route('/welcomes/<int:welcome_id>', methods=['DELETE'])
@require_login
def delete_welcome(user_id, welcome_id):
    with db() as cur:
        cur.execute('''DELETE FROM welcomes w USING devices d
                       WHERE w.id = %s AND d.id = w.device_id AND d.user_id = %s RETURNING w.id''', (welcome_id, user_id))
        if not cur.fetchone():
            return _error('Welcome not found', 404)
    return jsonify({'success': True})


# ---- membership ----

# A join request with its requester, and whether they're already in the chat (a member's new device)
REQUEST_COLUMNS = '''
    SELECT r.id, r.device_id, d.user_id, u.username, u.pattern_variant, r.created_at,
           (d.user_id = %s OR EXISTS (SELECT 1 FROM chat_members m
                                      WHERE m.chat_id = r.chat_id AND m.user_id = d.user_id)) AS is_member
    FROM join_requests r JOIN devices d ON d.id = r.device_id JOIN users u ON u.id = d.user_id'''

@bp.route('/chats/<int:chat_id>/join-requests', methods=['GET'])
@require_login
def list_join_requests(user_id, chat_id):
    with db() as cur:
        chat = _member_chat(cur, chat_id, user_id)
        if not chat:
            return _error('Chat not found', 404)
        cur.execute(f'''
            {REQUEST_COLUMNS}
            WHERE r.chat_id = %s  -- people this viewer blocked are hidden (safety.py)
              AND NOT EXISTS (SELECT 1 FROM blocks b WHERE b.blocker_id = %s AND b.blocked_id = d.user_id)
            ORDER BY r.id''', (chat['owner_id'], chat_id, user_id))
        rows = [r for r in cur.fetchall() if admission.may_handle(chat, r, user_id)]
        requests = [{**r, **admission.status(cur, chat, r), 'created_at': r['created_at'].isoformat()} for r in rows]
    return jsonify({'requests': requests})


def _join_request(cur, chat, request_id, lock=''):
    cur.execute(f'{REQUEST_COLUMNS} WHERE r.id = %s AND r.chat_id = %s {lock}', (chat['owner_id'], request_id, chat['chat_id']))
    return cur.fetchone()


@bp.route('/chats/<int:chat_id>/join-requests/<int:request_id>/approve', methods=['POST'])
@require_login
def approve_join_request(user_id, chat_id, request_id):
    """A member's yes to someone new joining a group. Once every member has said yes, any member's device adds them."""
    with db() as cur:
        chat = _member_chat(cur, chat_id, user_id)
        req = chat and _join_request(cur, chat, request_id)
        if not req or not admission.may_handle(chat, req, user_id):
            return _error('Join request not found', 404)
        if chat['kind'] == admission.COMMUNITY and user_id != chat['owner_id']:
            return _error(admission.NOT_ALLOWED, 403)
        body = json_body()
        device_id, signature = body.get('device_id'), _b64(body.get('signature'), APPROVAL_SIGNATURE_BYTES)
        epoch = body.get('epoch')
        needs_signature = chat['kind'] != admission.COMMUNITY and not req['is_member']
        if needs_signature and (signature is None or len(signature) != APPROVAL_SIGNATURE_BYTES):
            return _error('A signed approval from one of your devices is required', 400)
        if needs_signature and (type(epoch) is not int or not 0 <= chat['mls_epoch'] - epoch < admission.APPROVAL_EPOCHS):
            return _error('That approval is out of date; sync and approve again', 409)
        if needs_signature and not (isinstance(device_id, int) and _own_device(cur, device_id, user_id)):
            return _error('Device not found', 404)
        cur.execute('''INSERT INTO join_request_approvals (request_id, user_id, device_id, signature, epoch)
                       VALUES (%s, %s, %s, %s, %s)
                       ON CONFLICT (request_id, user_id) DO UPDATE SET device_id = EXCLUDED.device_id,
                           signature = EXCLUDED.signature, epoch = EXCLUDED.epoch''',
                    (request_id, user_id, device_id if needs_signature else None,
                     body.get('signature') if needs_signature else None, epoch if needs_signature else chat['mls_epoch']))
        return jsonify(admission.status(cur, chat, req))


@bp.route('/chats/<int:chat_id>/join-requests', methods=['POST'])
@require_login
def request_device_join(user_id, chat_id):
    """A member's new device asks to be added (no invite code needed: the user is already in the ACL)."""
    device_id = json_body().get('device_id')
    with db() as cur:
        if not _member_chat(cur, chat_id, user_id):
            return _error('Chat not found', 404)
        if not isinstance(device_id, int) or not _own_device(cur, device_id, user_id):
            return _error('Device not found', 404)
        cur.execute('''INSERT INTO join_requests (chat_id, device_id) VALUES (%s, %s)
                       ON CONFLICT (chat_id, device_id) DO NOTHING''', (chat_id, device_id))
    return jsonify({'success': True})


@bp.route('/chats/<int:chat_id>/join-requests/<int:request_id>', methods=['DELETE'])
@require_login
def decline_join_request(user_id, chat_id, request_id):
    with db() as cur:
        chat = _member_chat(cur, chat_id, user_id)
        if not chat:
            return _error('Chat not found', 404)
        req = _join_request(cur, chat, request_id)
        if not req:
            return _error('Join request not found', 404)
        if not admission.may_handle(chat, req, user_id):
            return _error(admission.NOT_ALLOWED, 403)
        cur.execute('DELETE FROM join_requests WHERE id = %s', (request_id,))
    return jsonify({'success': True})


@bp.route('/chats/<int:chat_id>/join-requests/<int:request_id>/claim', methods=['POST'])
@require_login
def claim_key_package(user_id, chat_id, request_id):
    if is_rate_limited(f'e2ee-claim-user:{user_id}', 60, 3600):
        return too_many_requests()
    with db() as cur:
        chat = _member_chat(cur, chat_id, user_id)
        if not chat:
            return _error('Chat not found', 404)
        error = _admission_error(cur, chat, request_id, user_id)
        return error or _reserved_key_package(cur, chat_id, request_id)


@bp.route('/chats/<int:chat_id>/join-requests/<int:request_id>/key-package', methods=['POST'])
@require_login
def key_package_to_approve(user_id, chat_id, request_id):
    """The exact key package that will be added for this request, so members can check it and sign their approval
    of it. Reserved now; the member who finally adds them gets the same one."""
    if is_rate_limited(f'e2ee-claim-user:{user_id}', 60, 3600):
        return too_many_requests()
    with db() as cur:
        chat = _member_chat(cur, chat_id, user_id)
        req = chat and _join_request(cur, chat, request_id)
        if not req or not admission.may_handle(chat, req, user_id):
            return _error('Join request not found', 404)
        return _reserved_key_package(cur, chat_id, request_id)


def _reserved_key_package(cur, chat_id, request_id):
    """Claim-shaped response with this request's key package, reserving one on first use."""
    cur.execute('''
        SELECT r.device_id, d.user_id, d.signature_key, u.username, r.claimed_key_package_id, r.claimed_key_package
        FROM join_requests r JOIN devices d ON d.id = r.device_id JOIN users u ON u.id = d.user_id
        WHERE r.id = %s AND r.chat_id = %s FOR UPDATE OF r''', (request_id, chat_id))
    req = cur.fetchone()
    if not req:
        return _error('Join request not found', 404)
    if req['claimed_key_package_id'] is not None:
        # One KeyPackage per request: repeated claims get the same one instead of draining the device
        package = {'id': req['claimed_key_package_id'], 'data': req['claimed_key_package']}
    else:
        # Single use is an MLS requirement: a KeyPackage's init key must never be used twice
        cur.execute('''
            DELETE FROM key_packages WHERE id = (
                SELECT id FROM key_packages
                WHERE device_id = %s AND created_at > CURRENT_TIMESTAMP - make_interval(days => %s)
                ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED)
            RETURNING id, data''', (req['device_id'], KEY_PACKAGE_SERVE_DAYS))
        package = cur.fetchone()
        if package:
            cur.execute('''UPDATE join_requests SET claimed_key_package_id = %s, claimed_key_package = %s
                           WHERE id = %s''', (package['id'], package['data'], request_id))
    if not package:
        return _error('That device has no key packages left; it must come online first', 409)
    return jsonify({'join_request_id': request_id, 'device_id': req['device_id'], 'user_id': req['user_id'],
                    'username': req['username'], 'signature_key': req['signature_key'],
                    'key_package_id': package['id'], 'key_package': package['data']})


@bp.route('/chats/<int:chat_id>/leave', methods=['POST'])
@require_login
def leave_chat(user_id, chat_id):
    """Server access ends now; the owner's device removes this user's keys from the group on its next sync."""
    with db() as cur:
        chat = _member_chat(cur, chat_id, user_id)
        if not chat:
            return _error('Chat not found', 404)
        if chat['owner_id'] == user_id:
            return _error('The owner cannot leave; delete the chat instead', 409)
        cur.execute('DELETE FROM chat_members WHERE chat_id = %s AND user_id = %s', (chat_id, user_id))
        cur.execute('''DELETE FROM join_requests r USING devices d
                       WHERE r.chat_id = %s AND d.id = r.device_id AND d.user_id = %s''', (chat_id, user_id))
        cur.execute('''INSERT INTO e2ee_departures (chat_id, user_id) VALUES (%s, %s)
                       ON CONFLICT DO NOTHING''', (chat_id, user_id))
    return jsonify({'success': True})


@bp.route('/chats/<int:chat_id>/departures', methods=['GET'])
@require_login
def list_departures(user_id, chat_id):
    with db() as cur:
        if not _member_chat(cur, chat_id, user_id):
            return _error('Chat not found', 404)
        cur.execute('SELECT user_id FROM e2ee_departures WHERE chat_id = %s', (chat_id,))
        departures = cur.fetchall()
        # Revoked devices of people still in this chat: the owner's device removes their leaves from the group
        cur.execute('''
            SELECT d.id FROM devices d JOIN chats c ON c.chat_id = %s
            WHERE d.revoked_at IS NOT NULL AND (d.user_id = c.user1_id OR EXISTS (
                SELECT 1 FROM chat_members m WHERE m.chat_id = c.chat_id AND m.user_id = d.user_id))
            ORDER BY d.id''', (chat_id,))
        revoked = [row['id'] for row in cur.fetchall()]
        # The roster: owner devices remove the keys of anyone in the group who is no longer on it (e.g. a deleted
        # account, whose departure rows went with it)
        cur.execute('''SELECT user1_id AS user_id FROM chats WHERE chat_id = %s
                       UNION SELECT user_id FROM chat_members WHERE chat_id = %s''', (chat_id, chat_id))
        roster = sorted(row['user_id'] for row in cur.fetchall())
    return jsonify({'departures': departures, 'revoked_devices': revoked, 'member_ids': roster})


# ---- handshake and application traffic ----

def _parse_commit_body(body, chat):
    """Validate the commit request; returns (fields, error_response)."""
    epoch = chat['mls_epoch']
    adds = body.get('adds') or []
    removes = body.get('remove_user_ids') or []
    commit = _b64(body.get('commit'), MAX_BODY_BYTES)
    if not isinstance(body.get('epoch'), int) or commit is None:
        return None, _error('epoch and base64 commit are required', 400)
    if body['epoch'] != epoch:
        return None, _error('Stale epoch; sync and retry', 409, epoch=epoch)
    if body.get('external') is True:
        # A member's new device joining by itself: members' devices accept it only if it replaces that person's own
        # previous device (mls.js externalCommitAllowed); here only the header, and nothing else in the request
        if public_message_header(commit) != (_group_id(chat), epoch, SENDER_NEW_MEMBER_COMMIT, CONTENT_COMMIT):
            return None, _error('commit must be an MLS external commit for this group and epoch', 400)
        if adds or removes or not isinstance(body.get('device_id'), int):
            return None, _error('An external commit takes device_id and nothing else', 400)
        return {'commit': body['commit'], 'adds': [], 'removes': [], 'welcome': None,
                'external_device': body['device_id']}, None
    if private_message_header(commit) != (_group_id(chat), epoch, CONTENT_COMMIT):
        return None, _error('commit must be an MLS commit for this group and epoch', 400)
    if not isinstance(adds, list) or not all(
            isinstance(a, dict) and isinstance(a.get('join_request_id'), int)
            and isinstance(a.get('key_package_id'), int) for a in adds):
        return None, _error('adds must be [{join_request_id, key_package_id}]', 400)
    if not isinstance(removes, list) or not all(isinstance(u, int) for u in removes):
        return None, _error('remove_user_ids must be a list of user ids', 400)
    welcome = _b64(body.get('welcome'), MAX_BODY_BYTES) if adds else None
    if adds and (welcome is None or mls_wire_format(welcome) != WIRE_WELCOME):
        return None, _error('A base64 MLS Welcome is required when adding members', 400)
    return {'commit': body['commit'], 'adds': adds, 'removes': removes, 'welcome': body.get('welcome'),
            'removal_vote_id': body.get('removal_vote_id')}, None


def _admission_error(cur, chat, request_id, user_id):
    """An error response unless user_id may add this request's device now (admission.py)."""
    req = _join_request(cur, chat, request_id)
    if not req:
        return _error('Join request not found', 404)
    problem = admission.admit_error(cur, chat, req, user_id)
    return _error(*problem) if problem else None


def _load_adds(cur, chat_id, adds):
    cur.execute('''
        SELECT r.id, r.device_id, d.user_id FROM join_requests r JOIN devices d ON d.id = r.device_id
        WHERE r.chat_id = %s AND r.id = ANY(%s) FOR UPDATE OF r''', (chat_id, [a['join_request_id'] for a in adds]))
    rows = {r['id']: r for r in cur.fetchall()}
    return rows if len(rows) == len(adds) else None


def _member_ids(cur, chat):
    cur.execute('SELECT user_id FROM chat_members WHERE chat_id = %s', (chat['chat_id'],))
    return {chat['owner_id']} | {r['user_id'] for r in cur.fetchall()}


def _vote_carried(cur, chat, fields):
    import removal_votes  # it builds on this module's helpers
    return removal_votes.carried(cur, chat, fields.get('removal_vote_id'), fields['removes'])


def _check_membership_change(cur, chat, user_id, fields):
    """(join requests by id, error_response) after checking removal rights and the direct-chat cap."""
    for removed in fields['removes']:
        if removed == chat['owner_id']:
            return None, _error('The owner cannot be removed; delete the chat instead', 409)
        if removed != user_id and user_id != chat['owner_id'] and not _vote_carried(cur, chat, fields):
            return None, _error('Only the chat owner can remove other members, or a vote everyone signed', 403)
    requests = _load_adds(cur, chat['chat_id'], fields['adds']) if fields['adds'] else {}
    if requests is None:
        return None, _error('Join request not found', 404)
    for request_id in requests:
        error = _admission_error(cur, chat, request_id, user_id)
        if error:
            return None, error
    after = (_member_ids(cur, chat) | {r['user_id'] for r in requests.values()}) - set(fields['removes'])
    if not chat['is_group'] and len(after) > 2:
        return None, _error('A direct chat holds two people; make it a group first', 409)
    return requests, None


@bp.route('/chats/<int:chat_id>/commits', methods=['POST'])
@require_login
def post_commit(user_id, chat_id):
    body = json_body()
    if is_rate_limited(f'e2ee-commit-user:{user_id}', 30, 60):
        return too_many_requests()
    with db() as cur:
        chat = _member_chat(cur, chat_id, user_id, lock='FOR UPDATE OF c')  # serializes all commits for this chat
        if not chat:
            return _error('Chat not found', 404)
        fields, error = _parse_commit_body(body, chat)
        if error:
            return error
        requests, error = _check_membership_change(cur, chat, user_id, fields)
        if error:
            return error
        external_device = fields.get('external_device')
        if external_device is not None and not _own_device(cur, external_device, user_id):
            return _error('Device not found', 404)
        if user_id != chat['owner_id'] and _owner_is_repairing(cur, chat_id):
            return _error('The chat’s owner is repairing it. Try again in a few minutes.', 409, epoch=chat['mls_epoch'])
        if _over_daily_storage(user_id, fields['commit'], *[fields['welcome']] * len(fields['adds'])):
            return _error(STORED_TOO_MUCH, 429)

        cur.execute('UPDATE chats SET mls_epoch = mls_epoch + 1 WHERE chat_id = %s', (chat_id,))
        if user_id == chat['owner_id'] and external_device is None:
            # Their device is in the next epoch. Joining from outside doesn't count: its answer may never have arrived
            _owner_reached(cur, chat_id, chat['mls_epoch'] + 1)
        cur.execute('''INSERT INTO mls_messages (chat_id, epoch, kind, data, sender_user_id)
                       VALUES (%s, %s, 'commit', %s, %s) RETURNING id''',
                    (chat_id, chat['mls_epoch'], fields['commit'], user_id))
        commit_id = cur.fetchone()['id']
        if external_device is not None:  # it's in: nobody should add it a second time
            cur.execute('DELETE FROM join_requests WHERE chat_id = %s AND device_id = %s', (chat_id, external_device))
        let_in = []
        for add in fields['adds']:
            req = requests[add['join_request_id']]
            cur.execute('''INSERT INTO welcomes (chat_id, device_id, key_package_id, commit_id, data)
                           VALUES (%s, %s, %s, %s, %s)''',
                        (chat_id, req['device_id'], add['key_package_id'], commit_id, fields['welcome']))
            cur.execute('DELETE FROM join_requests WHERE id = %s', (req['id'],))
            # Re-added after leaving: the old departure must not get them removed again
            cur.execute('DELETE FROM e2ee_departures WHERE chat_id = %s AND user_id = %s', (chat_id, req['user_id']))
            if req['user_id'] != chat['owner_id']:
                cur.execute('''INSERT INTO chat_members (chat_id, user_id, joined_at)
                               VALUES (%s, %s, CURRENT_TIMESTAMP::text)
                               ON CONFLICT (chat_id, user_id) DO NOTHING''', (chat_id, req['user_id']))
                if cur.rowcount:
                    let_in.append(req['user_id'])
        if let_in:
            cur.execute('UPDATE mls_messages SET added_user_ids = %s WHERE id = %s', (let_in, commit_id))
        for removed in fields['removes']:
            cur.execute('DELETE FROM chat_members WHERE chat_id = %s AND user_id = %s', (chat_id, removed))
            cur.execute('''DELETE FROM join_requests r USING devices d
                           WHERE r.chat_id = %s AND d.id = r.device_id AND d.user_id = %s''', (chat_id, removed))
            cur.execute('DELETE FROM e2ee_departures WHERE chat_id = %s AND user_id = %s', (chat_id, removed))
        if fields.get('removal_vote_id'):  # carried out: the vote is done
            cur.execute('DELETE FROM removal_votes WHERE id = %s AND chat_id = %s', (fields['removal_vote_id'], chat_id))
        if any(removed != user_id for removed in fields['removes']):
            # The owner removed someone: their copy of the invite code must stop working
            cur.execute('UPDATE chats SET join_token = %s WHERE chat_id = %s', (secrets.token_urlsafe(16), chat_id))
    return jsonify({'id': commit_id, 'epoch': chat['mls_epoch'] + 1})


def _owner_reached(cur, chat_id, epoch):
    """The owner's device was in this epoch, so whatever led there worked for them (undo_commit)."""
    cur.execute('UPDATE chats SET owner_epoch = GREATEST(owner_epoch, %s) WHERE chat_id = %s', (epoch, chat_id))


def _owner_is_repairing(cur, chat_id):
    cur.execute('SELECT owner_commits_until > CURRENT_TIMESTAMP AS yes FROM chats WHERE chat_id = %s', (chat_id,))
    return bool(cur.fetchone()['yes'])


@bp.route('/chats/<int:chat_id>/undo', methods=['POST'])
@require_login
def undo_commit(user_id, chat_id):
    """Repair a chat: its owner takes back the commit that ended `epoch`, and everything after it.

    We can't read a commit, so a member can post one that is junk; every device then stops at the epoch before it while
    the chat moves on without them. This only puts the epoch back. Devices don't take our word for anything: they come
    back when the owner's next commit passes all their usual checks. Refused once the owner's device
    got past it: this would then only be a way to remove others' messages unseen (an owner who hasn't written since
    still can: we can't tell their device from a stopped one). Answers
    who posted the commit (as this server recorded it), so the owner can decide about them. Asking twice is fine: a
    lost answer must not strand the owner."""
    epoch = json_body().get('epoch')
    if type(epoch) is not int or not 0 <= epoch < 2 ** 63:
        return _error('epoch is required', 400)
    if is_rate_limited(f'e2ee-undo-user:{user_id}', 30, 3600):
        return too_many_requests()
    with db() as cur:
        chat = _member_chat(cur, chat_id, user_id, lock='FOR UPDATE OF c')
        if not chat:
            return _error('Chat not found', 404)
        if chat['owner_id'] != user_id:
            return _error('Only the chat owner can repair it', 403)
        cur.execute("""SELECT id, sender_user_id FROM mls_messages
                       WHERE chat_id = %s AND epoch = %s AND kind = 'commit'""", (chat_id, epoch))
        commit = cur.fetchone()
        if not commit:
            if chat['mls_epoch'] == epoch:
                return jsonify({'epoch': epoch, 'sender_user_id': None})  # already undone
            return _error('That change is not in this chat', 404)
        cur.execute('SELECT owner_epoch FROM chats WHERE chat_id = %s', (chat_id,))
        if cur.fetchone()['owner_epoch'] > epoch:
            return _error('Your device got past that change, so it can’t be undone', 409)
        cur.execute('DELETE FROM welcomes WHERE chat_id = %s AND commit_id >= %s', (chat_id, commit['id']))
        cur.execute('DELETE FROM mls_messages WHERE chat_id = %s AND id >= %s RETURNING added_user_ids',
                    (chat_id, commit['id']))
        let_in = [added for row in cur.fetchall() for added in row['added_user_ids'] or []]
        cur.execute('DELETE FROM chat_members WHERE chat_id = %s AND user_id = ANY(%s)', (chat_id, let_in))
        # Approvals name the epoch they were given in: ones from an undone epoch would block a fresh one
        cur.execute("""DELETE FROM join_request_approvals a USING join_requests r
                       WHERE r.id = a.request_id AND r.chat_id = %s AND a.epoch > %s""", (chat_id, epoch))
        # Whatever group info was published for an undone epoch must not be served when the chat reaches it again
        cur.execute("""UPDATE chats SET mls_epoch = %s,
                           owner_commits_until = CURRENT_TIMESTAMP + make_interval(mins => %s),
                           group_info = CASE WHEN group_info_epoch <= %s THEN group_info END,
                           group_info_epoch = CASE WHEN group_info_epoch <= %s THEN group_info_epoch END
                       WHERE chat_id = %s""", (epoch, OWNER_ONLY_MINUTES, epoch, epoch, chat_id))
    return jsonify({'epoch': epoch, 'sender_user_id': commit['sender_user_id']})


@bp.route('/chats/<int:chat_id>/group-info', methods=['PUT'])
@require_login
def put_group_info(user_id, chat_id):
    """A member's device publishes the GroupInfo of the epoch it just reached, for a member's new device to join."""
    body = json_body()
    if is_rate_limited(f'e2ee-group-info-user:{user_id}', 30, 60):
        return too_many_requests()
    info = _b64(body.get('group_info'), MAX_BODY_BYTES)
    if info is None or mls_wire_format(info) != WIRE_GROUP_INFO or not isinstance(body.get('epoch'), int):
        return _error('epoch and a base64 MLS GroupInfo are required', 400)
    with db() as cur:
        chat = _member_chat(cur, chat_id, user_id, lock='FOR UPDATE OF c')
        if not chat:
            return _error('Chat not found', 404)
        if body['epoch'] != chat['mls_epoch']:
            return _error('Stale epoch', 409, epoch=chat['mls_epoch'])
        cur.execute('UPDATE chats SET group_info = %s, group_info_epoch = %s WHERE chat_id = %s',
                    (body['group_info'], body['epoch'], chat_id))
    return jsonify({'success': True})


@bp.route('/chats/<int:chat_id>/group-info', methods=['GET'])
@require_login
def get_group_info(user_id, chat_id):
    with db() as cur:
        chat = _member_chat(cur, chat_id, user_id)
        if not chat:
            return _error('Chat not found', 404)
        cur.execute('SELECT group_info, group_info_epoch FROM chats WHERE chat_id = %s', (chat_id,))
        row = cur.fetchone()
    if not row['group_info'] or row['group_info_epoch'] != chat['mls_epoch']:
        return _error('No group info for the current epoch', 404)
    return jsonify({'epoch': row['group_info_epoch'], 'group_info': row['group_info']})


def _direct_block(cur, chat, sender_id):
    """'by_sender' / 'by_peer' if a block stands between the two people of a direct chat, else None.
    Only application messages are held back: commits still pass, so neither side's group state forks."""
    if chat['kind'] != 'direct':
        return None
    other = chat['peer_id'] if sender_id == chat['owner_id'] else chat['owner_id']
    cur.execute('''SELECT blocker_id FROM blocks WHERE (blocker_id, blocked_id) IN ((%s, %s), (%s, %s))''',
                (sender_id, other, other, sender_id))
    blockers = {row['blocker_id'] for row in cur.fetchall()}
    return 'by_sender' if sender_id in blockers else 'by_peer' if blockers else None


@bp.route('/chats/<int:chat_id>/messages', methods=['POST'])
@require_login
def post_application_message(user_id, chat_id):
    body = json_body()
    raw = _b64(body.get('data'), MAX_APPLICATION_MESSAGE_BYTES)
    if not isinstance(body.get('epoch'), int) or raw is None:
        return _error('epoch and base64 data are required', 400)
    ttl = body.get('ttl')
    # A disappearing message: the server drops its copy then too. Members' devices enforce the lifetime themselves
    # from the encrypted payload; this only stops the server keeping ciphertext longer than the sender wanted.
    if ttl is not None and (type(ttl) is not int or not MIN_TTL_SECONDS <= ttl <= MAX_TTL_SECONDS):
        return _error(f'ttl must be whole seconds between {MIN_TTL_SECONDS} and {MAX_TTL_SECONDS}', 400)
    if is_rate_limited(f'e2ee-send-user:{user_id}', 120, 60):
        return too_many_requests()
    with db() as cur:
        # No message lands after the commit that ended its epoch, and none is skipped by a poller (see SEND_LOCK)
        chat = _member_chat(cur, chat_id, user_id, lock=SEND_LOCK)
        if not chat:
            return _error('Chat not found', 404)
        if body['epoch'] != chat['mls_epoch']:
            return _error('Stale epoch; sync and retry', 409, epoch=chat['mls_epoch'])
        if private_message_header(raw) != (_group_id(chat), chat['mls_epoch'], CONTENT_APPLICATION):
            return _error('data must be an MLS application message for this group and epoch', 400)
        blocked = _direct_block(cur, chat, user_id)
        if blocked == 'by_sender':
            return _error('You blocked this person. Unblock them to send messages.', 403)
        if _over_daily_storage(user_id, body['data']):  # before the block, so reaching it can't reveal one
            return _error(STORED_TOO_MUCH, 429)
        if blocked == 'by_peer':
            # Looks sent, so the block stays private (safety.py): a real id, or this person's messages would all share
            # one and jump about in their own chat, and their chat list moves. Nothing they wrote is stored.
            # ponytail: hidden in the app, not from someone calling this API by hand, who can see their message isn't
            # listed; that would take storing it for them alone
            cur.execute('UPDATE chats SET held_at = CURRENT_TIMESTAMP, held_sender_id = %s WHERE chat_id = %s', (user_id, chat_id))
            cur.execute("SELECT nextval(pg_get_serial_sequence('mls_messages', 'id')) AS id")
            return jsonify({'id': cur.fetchone()['id']})
        if user_id == chat['owner_id']:
            _owner_reached(cur, chat_id, body['epoch'])
        cur.execute('''INSERT INTO mls_messages (chat_id, epoch, kind, data, sender_user_id, expires_at)
                       VALUES (%s, %s, 'application', %s, %s, CURRENT_TIMESTAMP + make_interval(secs => %s))
                       RETURNING id''', (chat_id, body['epoch'], body['data'], user_id, ttl))
        return jsonify({'id': cur.fetchone()['id']})


@bp.route('/chats/<int:chat_id>/messages/<int:message_id>/delete', methods=['POST'])
@require_login
def delete_application_message(user_id, chat_id, message_id):
    """Delete for everyone, server side: the author removes their stored ciphertext. Members' devices delete their
    decrypted copies when they read the encrypted delete instruction sent alongside. The chat owner moderates only
    through that visible instruction: letting them remove others' ciphertext silently would also let them remove
    timer or delete instructions before members read them."""
    with db() as cur:
        chat = _member_chat(cur, chat_id, user_id)
        if not chat:
            return _error('Chat not found', 404)
        cur.execute('SELECT kind, sender_user_id FROM mls_messages WHERE id = %s AND chat_id = %s', (message_id, chat_id))
        row = cur.fetchone()
        if not row:  # already gone, or held back by a block: the same answer, so asking can't reveal one
            return jsonify({'success': True})
        if row['kind'] != 'application':
            return _error('Message not found', 404)
        if row['sender_user_id'] != user_id:
            return _error('Only the author can delete the stored copy of this message', 403)
        cur.execute('DELETE FROM mls_messages WHERE id = %s', (message_id,))
    return jsonify({'success': True})


@bp.route('/chats/<int:chat_id>/messages', methods=['GET'])
@require_login
def list_messages(user_id, chat_id):
    after = request.args.get('after', 0, type=int)
    limit = min(max(request.args.get('limit', MAX_FETCH, type=int), 1), MAX_FETCH)
    with db() as cur:
        if not _member_chat(cur, chat_id, user_id):
            return _error('Chat not found', 404)
        cur.execute('''SELECT id, epoch, kind, data, created_at FROM mls_messages
                       WHERE chat_id = %s AND id > %s ORDER BY id LIMIT %s''', (chat_id, after, limit))
        rows = cur.fetchall()
        cur.execute('SELECT user_id FROM e2ee_erasures WHERE chat_id = %s ORDER BY user_id', (chat_id,))
        erased = [row['user_id'] for row in cur.fetchall()]
    # The sender id stays on the server: members learn who wrote a message only from its MLS signature
    return jsonify({'messages': [{**m, 'created_at': m['created_at'].isoformat()} for m in rows],
                    'erased_user_ids': erased})
