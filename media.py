"""Photos. A member's device uploads ciphertext (the key, type and size of the picture travel inside the encrypted
message); every other member device fetches it once, and the server deletes it as soon as the last one has, or after
7 days (migrate.housekeeping). The server stores no type or dimensions and never keeps files around: up to 2 MB per
blob, a per-person cap on what waits to be fetched, and a rate limit. Tested in tests/test_media.py."""
from collections import Counter

from flask import Blueprint, Response, jsonify, request

from db import db
from e2ee import _error, _member_chat, _own_device
from security import is_rate_limited, require_login, too_many_requests

bp = Blueprint('media', __name__, url_prefix='/api/e2ee')

MAX_BYTES = 2 * 1024 * 1024
MAX_BYTES_PER_USER = 50 * 1024 * 1024  # waiting to be fetched, across all chats
# Everyone's photos together: the database holds everything else too (about 0.5 GB on Neon's free plan), and chats
# must never be what fails
MAX_BYTES_TOTAL = 300 * 1024 * 1024
STORAGE_FULL = 'Shield’s photo storage is full right now. Try again in a little while.'
UPLOADS_PER_HOUR = 60
HOUR_SECONDS = 3600
KEEP_DAYS = 7
UPLOAD_LOCK_ID = 7274502  # any constant shared by every instance of this app


@bp.before_request
def allow_blob_bodies():
    request.max_content_length = MAX_BYTES


def _device_param(cur, user_id):
    """The caller's own device from ?device_id=, or None."""
    device_id = request.args.get('device_id', type=int)
    return device_id if device_id is not None and _own_device(cur, device_id, user_id) else None


def _make_room(cur, user_id, would_hold, excess):
    """When photos fill their share of the database, the oldest ones of whoever holds the most go first, so a few
    accounts can't keep everyone else from sending. False (and nothing deleted) if the uploader would hold more than
    anyone that could make way: then their upload is refused.
    ponytail: many accounts together can still push out others' photos early, down to an equal share each."""
    if excess <= 0:
        return True
    cur.execute('SELECT id, uploader_user_id, size FROM media_blobs ORDER BY id')
    photos = cur.fetchall()
    held, going = Counter(), []
    for photo in photos:
        held[photo['uploader_user_id']] += photo['size']
    while excess > 0:
        most, size = held.most_common(1)[0] if held else (user_id, 0)
        if most == user_id or size <= would_hold:
            return False
        oldest = next(p for p in photos if p['uploader_user_id'] == most and p['id'] not in going)
        going.append(oldest['id'])
        held[most] -= oldest['size']
        excess -= oldest['size']
    if going:
        cur.execute('DELETE FROM media_blobs WHERE id = ANY(%s)', (going,))
    return True


@bp.route('/chats/<int:chat_id>/media', methods=['POST'])
@require_login
def upload(user_id, chat_id):
    if request.mimetype != 'application/octet-stream':
        return _error('Upload the encrypted bytes as application/octet-stream', 415)
    data = request.get_data(cache=False)  # over MAX_BYTES, Flask answers 413 before this returns
    if not data:
        return _error('Nothing to upload', 400)
    with db() as cur:
        chat = _member_chat(cur, chat_id, user_id)
        device_id = chat and _device_param(cur, user_id)
        if not device_id:
            return _error('Chat not found', 404, code='no_chat')
        if is_rate_limited(f'media-upload-user:{user_id}', UPLOADS_PER_HOUR, HOUR_SECONDS):
            return too_many_requests()
        cur.execute('SELECT pg_advisory_xact_lock(%s)', (UPLOAD_LOCK_ID,))  # one at a time, or two could both see room
        cur.execute('''SELECT COALESCE(SUM(size), 0) AS total,
                              COALESCE(SUM(size) FILTER (WHERE uploader_user_id = %s), 0) AS yours
                       FROM media_blobs''', (user_id,))
        stored = cur.fetchone()
        if stored['yours'] + len(data) > MAX_BYTES_PER_USER:
            return _error('Too many of your photos are still waiting to be fetched. Try again later.', 507)
        if not _make_room(cur, user_id, stored['yours'] + len(data), stored['total'] + len(data) - MAX_BYTES_TOTAL):
            return _error(STORAGE_FULL, 507)
        cur.execute('''INSERT INTO media_blobs (chat_id, uploader_user_id, uploader_device_id, data, size)
                       VALUES (%s, %s, %s, %s, %s) RETURNING id''', (chat_id, user_id, device_id, data, len(data)))
        media_id = cur.fetchone()['id']
        # Every device of everyone in the chat right now, except the one that sent it, still has to fetch it
        cur.execute('''INSERT INTO media_pending (media_id, device_id)
                       SELECT %s, d.id FROM devices d
                       WHERE d.revoked_at IS NULL AND d.id <> %s AND (d.user_id = %s OR d.user_id IN (
                           SELECT user_id FROM chat_members WHERE chat_id = %s))''',
                    (media_id, device_id, chat['owner_id'], chat_id))
    return jsonify({'id': media_id})


@bp.route('/chats/<int:chat_id>/media/<int:media_id>', methods=['GET'])
@require_login
def fetch(user_id, chat_id, media_id):
    """?keep=1: the device confirms once it has saved the file (received), so a download that broke off can be tried
    again. Apps from before that don't confirm: for them, fetching still counts as having it."""
    keep = request.args.get('keep') == '1'
    with db() as cur:
        chat = _member_chat(cur, chat_id, user_id)
        device_id = chat and _device_param(cur, user_id)
        if not device_id:
            return _error('Not found', 404)
        cur.execute('SELECT data FROM media_blobs WHERE id = %s AND chat_id = %s FOR UPDATE', (media_id, chat_id))
        blob = cur.fetchone()
        if not blob:
            return _error('Not found', 404)
        if not keep:
            _mark_received(cur, media_id, device_id)
    return Response(bytes(blob['data']), mimetype='application/octet-stream', headers={'Cache-Control': 'no-store'})


def _mark_received(cur, media_id, device_id):
    """This device has it; the server's copy goes once every device does."""
    cur.execute('DELETE FROM media_pending WHERE media_id = %s AND device_id = %s', (media_id, device_id))
    cur.execute('''DELETE FROM media_blobs WHERE id = %s
                   AND NOT EXISTS (SELECT 1 FROM media_pending WHERE media_id = %s)''', (media_id, media_id))


@bp.route('/chats/<int:chat_id>/media/<int:media_id>/received', methods=['POST'])
@require_login
def received(user_id, chat_id, media_id):
    with db() as cur:
        chat = _member_chat(cur, chat_id, user_id)
        device_id = chat and _device_param(cur, user_id)
        if not device_id:
            return _error('Not found', 404)
        # Locked, so two devices confirming at once can't each think the other is still missing
        cur.execute('SELECT 1 FROM media_blobs WHERE id = %s AND chat_id = %s FOR UPDATE', (media_id, chat_id))
        if cur.fetchone():
            _mark_received(cur, media_id, device_id)
    return jsonify({'success': True})


@bp.route('/chats/<int:chat_id>/media/<int:media_id>/delete', methods=['POST'])
@require_login
def delete(user_id, chat_id, media_id):
    """The sender deletes it (deleting the message for everyone): gone for every device at once."""
    with db() as cur:
        chat = _member_chat(cur, chat_id, user_id)
        if not chat:
            return _error('Not found', 404)
        cur.execute('DELETE FROM media_blobs WHERE id = %s AND chat_id = %s AND uploader_user_id = %s RETURNING id',
                    (media_id, chat_id, user_id))
        if not cur.fetchone():
            return _error('Not found', 404)
    return jsonify({'success': True})
