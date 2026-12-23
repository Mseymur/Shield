"""A member's new device joins a chat by itself: members publish the chat's GroupInfo for the current epoch, and the
new device posts an MLS external commit. The server checks only the public header; members' devices check the rest."""
import base64
import struct

from test_e2ee import device, owner_of, request_and_approve, setup_pair, upload_key_packages

MEMBER, NEW_MEMBER_COMMIT = 1, 4


def public_commit(chat_id, epoch, sender_type=NEW_MEMBER_COMMIT, content_type=3):
    group_id = f'shield-chat-{chat_id}-owner-{owner_of(chat_id)}'.encode()
    sender = struct.pack('>B', sender_type) + (struct.pack('>I', 0) if sender_type == MEMBER else b'')
    body = bytes([len(group_id)]) + group_id + struct.pack('>Q', epoch) + sender + b'\x00' + bytes([content_type])
    return base64.b64encode(struct.pack('>HH', 1, 1) + body + b'path-and-signature').decode()


def group_info(label=b'tree'):
    return base64.b64encode(struct.pack('>HH', 1, 4) + label).decode()


def joined_pair():
    alice, bob, alice_dev, bob_dev, chat = setup_pair()
    request_and_approve(alice, bob, chat, bob_dev['device_id'], epoch=0)
    return alice, bob, alice_dev, bob_dev, chat  # epoch is now 1


def url(chat, rest=''):
    return f"/api/e2ee/chats/{chat['id']}{rest}"


def test_members_publish_the_current_epochs_group_info_and_only_members_read_it():
    alice, bob, _, _, chat = joined_pair()
    assert bob.get(url(chat, '/group-info')).status_code == 404  # nothing published yet
    assert alice.put(url(chat, '/group-info'), json={'epoch': 0, 'group_info': group_info()}).status_code == 409
    r = alice.put(url(chat, '/group-info'), json={'epoch': 1, 'group_info': group_info()})
    assert r.status_code == 200, r.get_json()
    assert bob.get(url(chat, '/group-info')).get_json() == {'epoch': 1, 'group_info': group_info()}

    from test_security import register
    outsider, _ = register('mallory')
    assert outsider.get(url(chat, '/group-info')).status_code == 404
    assert outsider.put(url(chat, '/group-info'), json={'epoch': 1, 'group_info': group_info()}).status_code == 404


def test_group_info_must_be_an_mls_group_info():
    alice, _, _, _, chat = joined_pair()
    bad = base64.b64encode(struct.pack('>HH', 1, 2) + b'x').decode()
    assert alice.put(url(chat, '/group-info'), json={'epoch': 1, 'group_info': bad}).status_code == 400


def test_a_stale_group_info_is_not_served():
    alice, bob, _, _, chat = joined_pair()
    alice.put(url(chat, '/group-info'), json={'epoch': 1, 'group_info': group_info()})
    from test_e2ee import commit_blob
    assert alice.post(url(chat, '/commits'), json={'epoch': 1, 'commit': commit_blob(chat['id'], 1)}).status_code == 200
    assert bob.get(url(chat, '/group-info')).status_code == 404


def test_a_members_new_device_joins_with_an_external_commit():
    alice, bob, _, _, chat = joined_pair()
    laptop = device(bob, 'bob-laptop')
    upload_key_packages(bob, laptop['device_id'], ['laptop-kp'])
    assert bob.post(url(chat, '/join-requests'), json={'device_id': laptop['device_id']}).status_code == 200

    r = bob.post(url(chat, '/commits'), json={'epoch': 1, 'commit': public_commit(chat['id'], 1),
                                             'external': True, 'device_id': laptop['device_id']})
    assert r.status_code == 200, r.get_json()
    assert r.get_json()['epoch'] == 2
    # Its queued join request is done with, so no member tries to add it a second time
    assert alice.get(url(chat, '/join-requests')).get_json()['requests'] == []
    messages = alice.get(url(chat, '/messages?after=0')).get_json()['messages']
    assert messages[-1]['data'] == public_commit(chat['id'], 1)


def test_only_a_member_can_self_join_and_only_with_a_new_member_commit():
    alice, bob, _, bob_dev, chat = joined_pair()
    from test_security import register
    mallory, _ = register('mallory')
    mallory_dev = device(mallory, 'mallory')
    body = {'epoch': 1, 'commit': public_commit(chat['id'], 1), 'external': True, 'device_id': mallory_dev['device_id']}
    assert mallory.post(url(chat, '/commits'), json=body).status_code == 404

    for commit in (public_commit(chat['id'], 1, sender_type=MEMBER), public_commit(chat['id'], 1, content_type=1),
                   public_commit(chat['id'], 0)):
        r = bob.post(url(chat, '/commits'), json={'epoch': 1, 'commit': commit, 'external': True,
                                                 'device_id': bob_dev['device_id']})
        assert r.status_code == 400, r.get_json()
    # Another person's device can't be named
    r = bob.post(url(chat, '/commits'), json={'epoch': 1, 'commit': public_commit(chat['id'], 1), 'external': True,
                                             'device_id': mallory_dev['device_id']})
    assert r.status_code == 404
    # A public message only ever comes in as a self-join
    assert bob.post(url(chat, '/commits'), json={'epoch': 1, 'commit': public_commit(chat['id'], 1)}).status_code == 400


def test_group_info_counts_against_the_daily_storage_by_what_it_adds(monkeypatch):
    import e2ee
    alice, _, _, _, chat = joined_pair()
    monkeypatch.setattr(e2ee, 'MAX_STORED_BYTES_PER_DAY', 3000)
    big = {'epoch': 1, 'group_info': group_info(b'x' * 1500)}
    for _ in range(4):  # the same size again adds nothing
        assert alice.put(url(chat, '/group-info'), json=big).status_code == 200
    full = alice.put(url(chat, '/group-info'), json={'epoch': 1, 'group_info': group_info(b'x' * 4000)})
    assert full.status_code == 429 and 'day' in full.get_json()['error']
    monkeypatch.setattr(e2ee, 'MAX_GROUP_INFO_BYTES', 1000)
    assert alice.put(url(chat, '/group-info'), json=big).status_code == 400


def test_a_404_says_in_a_code_that_it_is_shield_speaking():
    """Devices act on these codes alone: any proxy or missing route answers 404 too (frontend/src/e2ee/codes.js)."""
    from test_security import register
    alice, _, _, _, chat = joined_pair()
    outsider, _ = register('mallory')
    gone = '/api/e2ee/devices/999999/key-packages'
    assert outsider.get(f'{gone}/count').get_json()['code'] == 'unknown_device'
    assert outsider.post(gone, json={'key_packages': []}).status_code == 400
    assert outsider.get(url(chat, '/messages')).get_json()['code'] == 'no_chat'
    assert outsider.get(f"/api/chats/{chat['id']}").get_json()['code'] == 'no_chat'
    assert outsider.get('/api/account/backup').get_json()['code'] == 'no_backup'
    assert 'code' not in outsider.get('/api/nothing-here').get_json()


def test_a_server_put_back_from_a_backup_never_tells_devices_a_chat_is_gone(monkeypatch):
    from test_security import register
    _, _, _, _, chat = joined_pair()
    outsider, _ = register('mallory')
    monkeypatch.setenv('KEEP_DEVICE_CHATS', '1')
    answer = outsider.get(url(chat, '/messages'))
    assert answer.status_code == 404 and 'code' not in answer.get_json()
