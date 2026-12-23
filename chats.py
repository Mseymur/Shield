"""Chats: list, create, invite/join, membership and settings. Every new chat is end-to-end encrypted and moves its
content through e2ee.py. Older server-encrypted ("legacy") chats are read-only: members can read and delete their
history here, but no new plaintext or new member ever enters one."""
import base64
import logging
import secrets
import re
import unicodedata

from cryptography.fernet import Fernet
from flask import Blueprint, jsonify, request

import e2ee
from contacts import direct_peer
from db import db, utc_now
from keys import decrypt_text
from security import is_chat_member, is_rate_limited, json_body, require_login, secure_equals, too_many_requests

bp = Blueprint('chats', __name__, url_prefix='/api/chats')
log = logging.getLogger(__name__)

DEFAULT_PAGE = 200
MAX_PAGE = 500
READ_ONLY = 'This is an older chat and is read-only now. Start a new encrypted chat to keep talking.'
WRITE_LOCK = 'FOR NO KEY UPDATE'  # serializes message writes per chat; readers are never blocked


# Chat names are end-to-end encrypted (chatName.js); every device checks them (nameRules.js). Only names stored
# before that are shown from here, cleaned of anything hidden or direction-changing.
ALLOWED_FORMAT = {chr(0x200C), chr(0x200D)}  # ZWNJ (Persian, Hindi) and ZWJ (emoji); every other Cf is refused
TAG_CHARACTERS = range(0xE0020, 0xE0080)  # invisible, and each maps to an ASCII character ("ASCII smuggling")
BLACK_FLAG = chr(0x1F3F4)
# The only tag runs anything renders: England, Scotland and Wales flags (black flag + region tags + CANCEL TAG).
# Every other run would be invisible text riding along, so it is refused, and dropped from older stored names.
RGI_FLAG_TAGS = tuple(''.join(chr(0xE0000 + ord(c)) for c in region) + chr(0xE007F)
                      for region in ('gbeng', 'gbsct', 'gbwls'))
def _flag_tags_at(name, i):
    """Length of the RGI flag tag run right after a black flag at name[i], else 0."""
    if name[i] != BLACK_FLAG:
        return 0
    return next((len(tags) for tags in RGI_FLAG_TAGS if name.startswith(tags, i + 1)), 0)


def _without_stray_tags(name):
    """(name with every tag run that isn't a real flag removed, whether any were removed)."""
    kept, i = [], 0
    while i < len(name):
        run = _flag_tags_at(name, i)
        if run:
            kept.append(name[i:i + 1 + run])  # a real flag, tags included
        elif ord(name[i]) not in TAG_CHARACTERS:
            kept.append(name[i])
        i += 1 + run
    cleaned = ''.join(kept)
    return cleaned, cleaned != name


ENCRYPTED_NAME = re.compile(r'^[A-Za-z0-9_-]{40,2048}$')  # base64url(iv || AES-GCM ciphertext), see chatName.js


def encrypted_name(value):
    """The client's encrypted chat name if it is shaped like one, else None. The server can't read it."""
    return value if isinstance(value, str) and ENCRYPTED_NAME.match(value) else None


def name_fields(row):
    """{name, name_ct}: newer chats have only ciphertext (members' devices decrypt it); older ones a cleaned name."""
    if row.get('name_ct'):
        return {'name': None, 'name_ct': row['name_ct']}
    return {'name': display_name(row), 'name_ct': None}


def display_name(row):
    """Names stored before these rules existed are shown without hidden or direction-changing characters."""
    name, _ = _without_stray_tags(row['chat_name'] or f"Chat {row['chat_id']}")
    return ''.join(ch for ch in name
                   if unicodedata.category(ch) != 'Cf' or ch in ALLOWED_FORMAT or ord(ch) in TAG_CHARACTERS)


def make_join_code(chat_id, join_token):
    return f"{chat_id}-{join_token}" if join_token else None  # direct chats have no invite at all


def chat_summary(row, user_id, member_count, message_count=0, peer=None, last_message_id=None):
    return {
        # Newest encrypted message or commit: members' devices fetch only chats that have something newer for them
        'last_message_id': last_message_id,
        'peer': peer,  # direct chats: the other person, shown by name (contacts.py)
        'id': row['chat_id'],
        **name_fields(row),
        'join_code': make_join_code(row['chat_id'], row['join_token']),
        'member_count': member_count,
        'message_count': message_count,
        'created_at': row['created_at'].isoformat() if row['created_at'] else None,
        'is_owner': row['user1_id'] == user_id,
        'is_group': bool(row['is_group']),
        'is_e2ee': bool(row['is_e2ee']),
        'kind': row['kind'],
    }


def count_members(cur, row):
    # E2EE and group chats keep every non-owner in chat_members; legacy direct chats use user2_id
    if row['is_group'] or row['is_e2ee']:
        cur.execute('SELECT COUNT(*) AS n FROM chat_members WHERE chat_id = %s', (row['chat_id'],))
        return cur.fetchone()['n'] + 1
    return 2 if row['user2_id'] else 1


CHAT_KINDS = ('group', 'community')  # group: every member approves newcomers; community: the owner decides
CHAT_COLUMNS = ('c.chat_id, c.chat_name, c.name_ct, c.join_token, c.user1_id, c.user2_id, c.is_group, c.is_e2ee, '
                'c.kind, c.created_at')


@bp.route('', methods=['GET'])
@require_login
def list_chats(user_id):
    with db() as cur:
        cur.execute(f'''
            SELECT {CHAT_COLUMNS},
                   (SELECT COUNT(*) FROM messages m WHERE m.chat_id = c.chat_id AND NOT m.deleted)
                 + (SELECT COUNT(*) FROM mls_messages x WHERE x.chat_id = c.chat_id AND x.kind = 'application' AND {e2ee.VISIBLE})
                       AS message_count,
                   (SELECT MAX(x.id) FROM mls_messages x WHERE x.chat_id = c.chat_id AND {e2ee.VISIBLE}) AS last_message_id,
                   GREATEST((SELECT MAX(m.timestamp::timestamp) FROM messages m WHERE m.chat_id = c.chat_id),
                            (SELECT MAX(x.created_at) FROM mls_messages x WHERE x.chat_id = c.chat_id AND {e2ee.VISIBLE}
                             -- someone the viewer blocked still refreshes their keys: that isn't activity
                             AND (x.kind = 'application' OR NOT EXISTS (SELECT 1 FROM blocks b
                                  WHERE b.blocker_id = %s AND b.blocked_id = x.sender_user_id)))) AS last_activity
            FROM chats c
            WHERE c.user1_id = %s OR c.user2_id = %s
               OR EXISTS (SELECT 1 FROM chat_members cm WHERE cm.chat_id = c.chat_id AND cm.user_id = %s)
            ORDER BY last_activity DESC NULLS LAST, c.created_at DESC
        ''', (user_id,) * 7)
        rows = cur.fetchall()
        chats = [chat_summary(row, user_id, count_members(cur, row), row['message_count'],
                              direct_peer(cur, row, user_id), row['last_message_id']) for row in rows]
    return jsonify({'chats': chats})


@bp.route('/create', methods=['POST'])
@require_login
def create_chat(user_id):
    if is_rate_limited(f'create-chat-user:{user_id}', 30, 3600):
        return too_many_requests()
    # The name arrives encrypted on the creator's device; the server never sees it (or checks it: devices do)
    name_ct = encrypted_name(request.form.get('name_ct'))
    if not name_ct:
        return jsonify({'error': 'Chat names are encrypted on your device. Update Shield and try again.'}), 400
    is_group = request.form.get('is_group', '0') == '1'
    kind = request.form.get('kind', 'group')
    if kind not in CHAT_KINDS:
        return jsonify({'error': 'Choose a group or a community'}), 400

    # Always E2EE, so no server-side key exists at all: group keys live only on members' devices
    with db() as cur:
        cur.execute(f'''
            INSERT INTO chats (encryption_key, join_token, name_ct, user1_id, is_group, is_e2ee, kind)
            VALUES (NULL, %s, %s, %s, %s, TRUE, %s) RETURNING {CHAT_COLUMNS.replace('c.', '')}
        ''', (secrets.token_urlsafe(16), name_ct, user_id, is_group, kind))
        row = cur.fetchone()
    return jsonify({'success': True, 'chat': chat_summary(row, user_id, member_count=1)})


def _parse_code(chat_code):
    """Code format "<chat_id>-<join_token>": (chat_id, token), or None. The id alone grants nothing."""
    chat_id_part, _, token = (chat_code or '').strip().partition('-')
    try:
        return int(chat_id_part), token
    except ValueError:
        return None


def _chat_by_code(cur, chat_id, token, user_id):
    """The chat this code opens for this user, or None. If its owner blocked them, it's None like any wrong code,
    so the block is never revealed (safety.py)."""
    cur.execute(f'''SELECT {CHAT_COLUMNS}, EXISTS (
                        SELECT 1 FROM blocks b WHERE b.blocker_id = c.user1_id AND b.blocked_id = %s) AS is_blocked
                    FROM chats c WHERE c.chat_id = %s''', (user_id, chat_id))
    row = cur.fetchone()
    # A member knows the current code (they're shown it), so refusing it would tell them
    if row and row['is_blocked'] and not is_chat_member(cur, chat_id, user_id):
        return None
    return row if row and token and secure_equals(row['join_token'] or '', token) else None


@bp.route('/preview', methods=['POST'])
@require_login
def preview_chat(user_id):
    """What a join code leads to, before joining: so a phishing invite shows who is really behind it.
    POST keeps codes out of URLs and logs. It reveals nothing the code's holder couldn't learn by joining."""
    if is_rate_limited(f'preview-user:{user_id}', 60, 3600):
        return too_many_requests()
    parsed = _parse_code(request.form.get('chat_code'))
    if not parsed:
        return jsonify({'error': 'Invalid chat code format'}), 400
    with db() as cur:
        row = _chat_by_code(cur, *parsed, user_id)
        if not row:
            return jsonify({'error': 'Invalid or expired chat code'}), 404
        cur.execute('SELECT username FROM users WHERE id = %s', (row['user1_id'],))
        owner = cur.fetchone()['username']
        chat = {'id': row['chat_id'], **name_fields(row), 'owner': owner,
                'member_count': count_members(cur, row), 'is_e2ee': bool(row['is_e2ee']),
                'read_only': not row['is_e2ee'], 'already_member': is_chat_member(cur, row['chat_id'], user_id)}
    return jsonify({'chat': chat})


@bp.route('/join', methods=['POST'])
@require_login
def join_chat(user_id):
    if not request.form.get('chat_code', '').strip():
        return jsonify({'error': 'Chat code is required'}), 400
    if is_rate_limited(f'join-user:{user_id}', 30, 3600):
        return too_many_requests()
    parsed = _parse_code(request.form.get('chat_code'))
    if not parsed:
        return jsonify({'error': 'Invalid chat code format'}), 400
    chat_id = parsed[0]

    with db() as cur:
        row = _chat_by_code(cur, *parsed, user_id)
        if not row:
            return jsonify({'error': 'Invalid or expired chat code'}), 404

        if not is_chat_member(cur, chat_id, user_id):
            if row['is_e2ee']:
                # The invite only queues this user's devices; a member's device must approve (MLS Add)
                if not e2ee.create_join_requests(cur, chat_id, user_id):
                    return jsonify({'error': 'Set up encryption on this device before joining'}), 409
                return jsonify({'success': True, 'pending': True, 'chat': {
                    'id': chat_id, **name_fields(row), 'is_e2ee': True}})
            return jsonify({'error': READ_ONLY}), 409
        chat = chat_summary(row, user_id, count_members(cur, row))
    return jsonify({'success': True, 'chat': chat})


def _members(cur, row):
    cur.execute('''
        SELECT u.id, u.username, u.pattern_variant, NULL AS joined_at, TRUE AS is_owner FROM users u WHERE u.id = %s
        UNION ALL
        SELECT u.id, u.username, u.pattern_variant, NULL, FALSE FROM users u WHERE u.id = %s AND NOT %s
        UNION ALL
        SELECT u.id, u.username, u.pattern_variant, cm.joined_at, FALSE
        FROM chat_members cm JOIN users u ON u.id = cm.user_id
        WHERE cm.chat_id = %s AND %s
    ''', (row['user1_id'], row['user2_id'], bool(row['is_group'] or row['is_e2ee']), row['chat_id'],
          bool(row['is_group'] or row['is_e2ee'])))
    return [dict(m) for m in cur.fetchall()]


@bp.route('/<int:chat_id>', methods=['GET'])
@require_login
def get_chat(user_id, chat_id):
    with db() as cur:
        if not is_chat_member(cur, chat_id, user_id):
            return jsonify({'error': 'Chat not found or access denied'}), 404
        cur.execute(f'SELECT {CHAT_COLUMNS}, c.mls_epoch FROM chats c WHERE c.chat_id = %s', (chat_id,))
        row = cur.fetchone()
        members = _members(cur, row)
        peer = direct_peer(cur, row, user_id)
    chat = {
        **chat_summary(row, user_id, len(members), peer=peer),
        'owner_id': row['user1_id'],
        'mls_epoch': row['mls_epoch'],
        'members': members,
    }
    return jsonify({'chat': chat})


def _legacy_chat(cur, chat_id, user_id, lock=''):
    """(row, error) for a legacy chat the user belongs to; E2EE chats never expose a server key."""
    if not is_chat_member(cur, chat_id, user_id):
        return None, (jsonify({'error': 'Chat not found or access denied'}), 404)
    cur.execute(f'SELECT encryption_key, is_e2ee FROM chats WHERE chat_id = %s {lock}', (chat_id,))
    row = cur.fetchone()
    if row['is_e2ee']:
        return None, (jsonify({'error': 'This chat is end-to-end encrypted; use the E2EE client'}), 409)
    return row, None


@bp.route('/<int:chat_id>/messages', methods=['GET'])
@require_login
def list_messages(user_id, chat_id):
    """Changes since `after` (a version cursor): new messages and deletions, oldest first."""
    after = max(request.args.get('after', 0, type=int), 0)
    limit = min(max(request.args.get('limit', DEFAULT_PAGE, type=int), 1), MAX_PAGE)
    with db() as cur:
        row, error = _legacy_chat(cur, chat_id, user_id)
        if error:
            return error
        cur.execute('''
            SELECT m.message_id, m.message, m.timestamp, m.sender_id, m.deleted, m.version, u.username AS sender
            FROM messages m JOIN users u ON u.id = m.sender_id
            WHERE m.chat_id = %s AND m.version > %s AND (%s > 0 OR NOT m.deleted)
            ORDER BY m.version LIMIT %s
        ''', (chat_id, after, after, limit))
        rows = cur.fetchall()
    cipher = Fernet(decrypt_text(row['encryption_key']).encode())
    messages = []
    for m in rows:
        text = ''
        if not m['deleted']:
            try:
                text = cipher.decrypt(base64.b64decode(m['message'])).decode()
            except Exception as e:
                log.error(f"Error decrypting message {m['message_id']}: {e}")
                text = '[Encrypted message - unable to decrypt]'
        messages.append({'id': m['message_id'], 'text': text, 'timestamp': m['timestamp'],
                         'sender_id': m['sender_id'], 'sender': m['sender'], 'deleted': m['deleted']})
    return jsonify({'messages': messages, 'cursor': rows[-1]['version'] if rows else after})


@bp.route('/<int:chat_id>/messages', methods=['POST'])
@require_login
def send_message(user_id, chat_id):
    # Kept so members get a clear answer (and outsiders the same 404 as any other route); nothing is ever stored
    with db() as cur:
        _, error = _legacy_chat(cur, chat_id, user_id)
        if error:
            return error
    return jsonify({'error': READ_ONLY}), 409


@bp.route('/<int:chat_id>/messages/<int:message_id>/delete', methods=['POST'])
@require_login
def delete_message(user_id, chat_id, message_id):
    with db() as cur:
        # Any member can delete any message in the chat (product decision); 404 hides existence from outsiders
        if not is_chat_member(cur, chat_id, user_id):
            return jsonify({'error': 'Message or chat not found'}), 404
        cur.execute(f'SELECT 1 FROM chats WHERE chat_id = %s {WRITE_LOCK}', (chat_id,))
        # Tombstone with a fresh version so polling clients learn about the deletion; the ciphertext is wiped
        cur.execute('''UPDATE messages SET deleted = TRUE, message = '', version = nextval('messages_version_seq')
                       WHERE message_id = %s AND chat_id = %s AND NOT deleted''', (message_id, chat_id))
        if cur.rowcount == 0:
            return jsonify({'error': 'Message not found or already deleted'}), 404
    return jsonify({'success': True, 'message': 'Message deleted successfully'})


def _owned_chat(cur, chat_id, user_id, action):
    cur.execute('SELECT user1_id, is_group, is_e2ee, kind FROM chats WHERE chat_id = %s', (chat_id,))
    row = cur.fetchone()
    if not row:
        return None, (jsonify({'error': 'Chat not found'}), 404)
    if row['user1_id'] != user_id:
        return None, (jsonify({'error': f'Only the chat owner can {action}'}), 403)
    return row, None


def _is_own_direct_chat(cur, chat_id, user_id):
    cur.execute('''SELECT 1 FROM chats c JOIN chat_members m ON m.chat_id = c.chat_id
                   WHERE c.chat_id = %s AND c.kind = 'direct' AND m.user_id = %s''', (chat_id, user_id))
    return cur.fetchone() is not None


def _check_group_toggle(cur, chat_id, make_group):
    """Error response if flipping is_group would hide members who keep access, or freeze an E2EE group."""
    cur.execute('''SELECT c.is_e2ee, c.user2_id, (SELECT COUNT(*) FROM chat_members m WHERE m.chat_id = c.chat_id) AS n
                   FROM chats c WHERE c.chat_id = %s''', (chat_id,))
    row = cur.fetchone()
    if make_group:
        if row['user2_id'] is not None and not row['is_e2ee']:
            # Move the direct-chat partner into the group membership list so they stay visible and removable
            cur.execute('''INSERT INTO chat_members (chat_id, user_id, joined_at) VALUES (%s, %s, %s)
                           ON CONFLICT (chat_id, user_id) DO NOTHING''', (chat_id, row['user2_id'], utc_now()))
            cur.execute('UPDATE chats SET user2_id = NULL WHERE chat_id = %s', (chat_id,))
        return None
    if row['is_e2ee'] and row['n'] > 1:
        return jsonify({'error': 'A direct chat holds two people; remove members first'}), 409
    if not row['is_e2ee'] and row['n'] > 0:
        return jsonify({'error': 'Remove group members before turning group chat off'}), 409
    return None


@bp.route('/<int:chat_id>/settings', methods=['POST'])
@require_login
def update_settings(user_id, chat_id):
    data = json_body()
    updates, params = [], []
    if 'is_group' in data:
        updates.append('is_group = %s')
        params.append(bool(data['is_group']))
    if 'name_ct' in data:  # renaming: the new name is encrypted on the owner's device too
        name_ct = encrypted_name(data['name_ct'])
        if not name_ct:
            return jsonify({'error': 'Chat names are encrypted on your device. Update Shield and try again.'}), 400
        updates.append('name_ct = %s')
        params.append(name_ct)
    if not updates:
        return jsonify({'error': 'No settings to update'}), 400

    with db() as cur:
        row, error = _owned_chat(cur, chat_id, user_id, 'change settings')
        if error:
            return error
        if row['kind'] == 'direct':
            return jsonify({'error': 'A chat with a friend stays between the two of you'}), 409
        if 'is_group' in data:
            error = _check_group_toggle(cur, chat_id, bool(data['is_group']))
            if error:
                return error
        cur.execute(f'''UPDATE chats SET {', '.join(updates)} WHERE chat_id = %s
                        RETURNING chat_id, chat_name, name_ct, is_group, user1_id''', (*params, chat_id))
        row = cur.fetchone()
    return jsonify({'success': True, 'chat': {'id': row['chat_id'], **name_fields(row),
                                              'is_group': bool(row['is_group']), 'is_owner': row['user1_id'] == user_id}})


@bp.route('/<int:chat_id>/delete', methods=['POST'])
@require_login
def delete_chat(user_id, chat_id):
    with db() as cur:
        _, error = _owned_chat(cur, chat_id, user_id, 'delete this chat')
        # A direct chat belongs to both friends equally: either may delete it
        if error and _is_own_direct_chat(cur, chat_id, user_id):
            error = None
        if error:
            return error
        cur.execute('DELETE FROM messages WHERE chat_id = %s', (chat_id,))  # no cascade on this legacy FK
        cur.execute('DELETE FROM chats WHERE chat_id = %s', (chat_id,))  # cascades members and all E2EE rows
    return jsonify({'success': True, 'message': 'Chat deleted successfully'})


@bp.route('/<int:chat_id>/members/<int:member_id>/remove', methods=['POST'])
@require_login
def remove_member(user_id, chat_id, member_id):
    with db() as cur:
        row, error = _owned_chat(cur, chat_id, user_id, 'remove members')
        if error:
            return error
        if row['is_e2ee']:
            return jsonify({'error': 'Remove E2EE members with an MLS commit'}), 409
        cur.execute('SELECT username FROM users WHERE id = %s', (member_id,))
        member = cur.fetchone()
        if not member:
            return jsonify({'error': 'Member not found'}), 404
        if row['is_group']:
            cur.execute('DELETE FROM chat_members WHERE chat_id = %s AND user_id = %s', (chat_id, member_id))
        else:
            cur.execute('UPDATE chats SET user2_id = NULL WHERE chat_id = %s AND user2_id = %s', (chat_id, member_id))
        # Rotate the invite code so the removed member can't rejoin with the old one
        cur.execute('UPDATE chats SET join_token = %s WHERE chat_id = %s', (secrets.token_urlsafe(16), chat_id))
    return jsonify({'success': True, 'message': f"{member['username']} has been removed from the chat"})
