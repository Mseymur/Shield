"""The little of MLS (RFC 9420) the server reads: the public header of a message, to check it is for the chat and epoch
it was posted to. Everything else in it is opaque here; members' devices do the real checks."""
import struct

MLS10 = 1
WIRE_PUBLIC_MESSAGE, WIRE_PRIVATE_MESSAGE, WIRE_WELCOME, WIRE_GROUP_INFO, WIRE_KEY_PACKAGE = 1, 2, 3, 4, 5
SENDER_MEMBER, SENDER_NEW_MEMBER_COMMIT = 1, 4
CONTENT_APPLICATION, CONTENT_COMMIT = 1, 3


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


def group_id_for(chat_id, owner_id, kind='group', peer_id=None):
    # The owner, and for a community or a direct chat its kind, are part of the MLS group id, so every member learns
    # them from signed group state, not from us. A direct chat also names its other person, so members' devices
    # refuse anyone else. Must match groupIdFor() in frontend/src/e2ee/mls.js.
    suffix = {'community': '-community', 'direct': f'-direct-{peer_id}'}.get(kind, '')
    return f'shield-chat-{chat_id}-owner-{owner_id}{suffix}'.encode()


def group_id_of(chat):
    return group_id_for(chat['chat_id'], chat['owner_id'], chat['kind'], chat.get('peer_id'))
