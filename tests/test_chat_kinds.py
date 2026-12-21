"""Two kinds of chat. A group lets someone new in only when every member has approved them; a community lets only
its owner add and remove people. Members' devices also enforce the community rule (the kind is part of the MLS
group id); the server enforces both."""
import base64
import struct

import psycopg2

from conftest import TEST_DB

from test_e2ee import WELCOME, device, private_message, sig_key, upload_key_packages
from test_security import NAME_CT, register


def create(client, kind):
    r = client.post('/api/chats/create', data={'name_ct': NAME_CT, 'is_group': '1', 'e2ee': '1', 'kind': kind})
    assert r.status_code == 200, r.get_json()
    return r.get_json()['chat']


DEVICES = {}  # username -> device id, for approvals signed by that person's device


def person(name):
    client, _ = register(name)
    dev = device(client, name)
    DEVICES[name] = dev['device_id']
    upload_key_packages(client, dev['device_id'], [f'{name}-kp0', f'{name}-kp1'])
    return client


def username(client):
    return client.get('/api/check-auth').get_json()['username']


FAKE_SIGNATURE = base64.b64encode(bytes(64)).decode()  # the server stores approvals; members' devices verify them


def user_id(client):
    return client.get('/api/check-auth').get_json()['user_id']


def commit_for(chat, epoch, owner, kind):
    """An MLS commit header naming this chat's group: "shield-chat-N-owner-M", plus "-community" for communities."""
    suffix = '-community' if kind == 'community' else ''
    group_id = f"shield-chat-{chat['id']}-owner-{owner}{suffix}".encode()
    body = struct.pack('>HH', 1, 2) + bytes([len(group_id)]) + group_id + struct.pack('>QB', epoch, 3) + b'commit'
    return base64.b64encode(body).decode()


def requests_seen_by(client, chat):
    return client.get(f"/api/e2ee/chats/{chat['id']}/join-requests").get_json()['requests']


def request_from(client, chat, username):
    return next(r for r in requests_seen_by(client, chat) if r['username'] == username)


def ask_to_join(client, chat):
    r = client.post('/api/chats/join', data={'chat_code': chat['join_code']})
    assert r.status_code == 200 and r.get_json()['pending'], r.get_json()


def current_epoch(chat):
    conn = psycopg2.connect(TEST_DB)
    cur = conn.cursor()
    cur.execute('SELECT mls_epoch FROM chats WHERE chat_id = %s', (chat['id'],))
    epoch = cur.fetchone()[0]
    conn.close()
    return epoch


def approve(client, chat, request_id, signature=FAKE_SIGNATURE, epoch=None):
    epoch = current_epoch(chat) if epoch is None else epoch
    return client.post(f"/api/e2ee/chats/{chat['id']}/join-requests/{request_id}/approve",
                       json={'device_id': DEVICES[username(client)], 'signature': signature, 'epoch': epoch})


def add(committer, chat, request_id, epoch, owner, kind):
    claim = committer.post(f"/api/e2ee/chats/{chat['id']}/join-requests/{request_id}/claim")
    if claim.status_code != 200:
        return claim
    return committer.post(f"/api/e2ee/chats/{chat['id']}/commits", json={
        'epoch': epoch, 'commit': commit_for(chat, epoch, owner, kind), 'welcome': WELCOME,
        'adds': [{'join_request_id': request_id, 'key_package_id': claim.get_json()['key_package_id']}]})


def test_kind_is_validated_and_reported():
    alice, _ = register('alice')
    assert create(alice, 'community')['kind'] == 'community'
    default = alice.post('/api/chats/create', data={'name_ct': NAME_CT, 'is_group': '1', 'e2ee': '1'})
    assert default.get_json()['chat']['kind'] == 'group'
    assert alice.post('/api/chats/create', data={'name_ct': NAME_CT, 'e2ee': '1', 'kind': 'channel'}).status_code == 400


def test_a_community_group_id_names_its_kind():
    alice = person('alice')
    community = create(alice, 'community')
    url = f"/api/e2ee/chats/{community['id']}/commits"
    assert alice.post(url, json={'epoch': 0, 'commit': private_message(community['id'], 0, 3)}).status_code == 400
    good = commit_for(community, 0, user_id(alice), 'community')
    assert alice.post(url, json={'epoch': 0, 'commit': good}).status_code == 200


def test_in_a_community_only_the_owner_adds_people():
    alice, bob, carol = person('alice'), person('bob'), person('carol')
    owner = user_id(alice)
    community = create(alice, 'community')
    ask_to_join(bob, community)
    assert add(alice, community, request_from(alice, community, 'bob')['id'], 0, owner, 'community').status_code == 200
    ask_to_join(carol, community)
    carols = request_from(alice, community, 'carol')
    assert carols['ready'] is True  # the owner alone decides
    assert bob.post(f"/api/e2ee/chats/{community['id']}/join-requests/{carols['id']}/claim").status_code == 403
    assert bob.delete(f"/api/e2ee/chats/{community['id']}/join-requests/{carols['id']}").status_code == 403
    assert requests_seen_by(bob, community) == []  # members don't handle requests in a community
    assert add(alice, community, carols['id'], 1, owner, 'community').status_code == 200


def test_in_a_group_someone_new_needs_every_members_approval():
    alice, bob, carol = person('alice'), person('bob'), person('carol')
    owner = user_id(alice)
    group = create(alice, 'group')
    ask_to_join(bob, group)
    bobs = request_from(alice, group, 'bob')
    assert bobs['required'] == [owner] and bobs['ready'] is False
    assert approve(alice, group, bobs['id']).get_json()['ready'] is True
    assert add(alice, group, bobs['id'], 0, owner, 'group').status_code == 200

    ask_to_join(carol, group)
    carols = request_from(alice, group, 'carol')
    assert carols['ready'] is False and carols['approved_by'] == []
    assert sorted(carols['required']) == sorted([owner, user_id(bob)])
    assert add(alice, group, carols['id'], 1, owner, 'group').status_code == 409  # nobody has approved yet
    assert approve(alice, group, carols['id']).get_json()['ready'] is False
    assert add(alice, group, carols['id'], 1, owner, 'group').status_code == 409  # bob hasn't approved
    assert approve(bob, group, carols['id']).get_json()['ready'] is True
    assert sorted(request_from(bob, group, 'carol')['approved_by']) == sorted([owner, user_id(bob)])
    assert add(bob, group, carols['id'], 1, owner, 'group').status_code == 200  # any member, once everyone agreed


def test_in_a_group_any_member_can_say_no():
    alice, bob, carol = person('alice'), person('bob'), person('carol')
    owner = user_id(alice)
    group = create(alice, 'group')
    ask_to_join(bob, group)
    bobs = request_from(alice, group, 'bob')
    approve(alice, group, bobs['id'])
    add(alice, group, bobs['id'], 0, owner, 'group')
    ask_to_join(carol, group)
    carols = request_from(alice, group, 'carol')
    assert bob.delete(f"/api/e2ee/chats/{group['id']}/join-requests/{carols['id']}").status_code == 200
    assert requests_seen_by(alice, group) == []


def test_approving_needs_membership_and_a_real_request():
    alice, bob = person('alice'), person('bob')
    group = create(alice, 'group')
    ask_to_join(bob, group)
    bobs = request_from(alice, group, 'bob')
    assert approve(bob, group, bobs['id']).status_code == 404  # not a member yet: can't vote on themselves
    assert approve(alice, group, 999999).status_code == 404


def test_a_members_new_device_needs_no_vote():
    alice, bob = person('alice'), person('bob')
    owner = user_id(alice)
    group = create(alice, 'group')
    ask_to_join(bob, group)
    bobs = request_from(alice, group, 'bob')
    approve(alice, group, bobs['id'])
    add(alice, group, bobs['id'], 0, owner, 'group')
    laptop = bob.post('/api/e2ee/devices', json={'signature_key': sig_key('bob-laptop')}).get_json()
    upload_key_packages(bob, laptop['device_id'], ['bob-laptop-kp'])
    assert bob.post(f"/api/e2ee/chats/{group['id']}/join-requests", json={'device_id': laptop['device_id']}).status_code == 200
    req = next(r for r in requests_seen_by(alice, group) if r['device_id'] == laptop['device_id'])
    assert req['is_member'] and req['ready']
    assert add(alice, group, req['id'], 1, owner, 'group').status_code == 200


def test_members_fetch_the_exact_key_package_to_sign_and_approvals_carry_signatures():
    alice, bob, carol = person('alice'), person('bob'), person('carol')
    owner = user_id(alice)
    group = create(alice, 'group')
    ask_to_join(bob, group)
    bobs = request_from(alice, group, 'bob')
    approve(alice, group, bobs['id'])
    add(alice, group, bobs['id'], 0, owner, 'group')
    ask_to_join(carol, group)
    carols = request_from(alice, group, 'carol')
    url = f"/api/e2ee/chats/{group['id']}/join-requests/{carols['id']}"
    first = alice.post(f'{url}/key-package').get_json()
    assert first['key_package'] and bob.post(f'{url}/key-package').get_json()['key_package_id'] == first['key_package_id']
    assert carol.post(f'{url}/key-package').status_code == 404  # not a member
    assert approve(bob, group, carols['id'], signature='not base64').status_code == 400
    assert bob.post(f'{url}/approve', json={'device_id': DEVICES['alice'], 'signature': FAKE_SIGNATURE,
                                            'epoch': current_epoch(group)}).status_code == 404  # not bob's device
    assert approve(bob, group, carols['id']).status_code == 200
    approvals = request_from(alice, group, 'carol')['approvals']
    assert approvals == [{'user_id': user_id(bob), 'device_id': DEVICES['bob'], 'signature': FAKE_SIGNATURE,
                          'epoch': current_epoch(group)}]


def test_approvals_go_stale_after_two_epochs_and_old_ones_are_refused():
    alice, bob, carol = person('alice'), person('bob'), person('carol')
    owner = user_id(alice)
    group = create(alice, 'group')
    ask_to_join(bob, group)
    approve(alice, group, request_from(alice, group, 'bob')['id'])
    add(alice, group, request_from(alice, group, 'bob')['id'], 0, owner, 'group')  # epoch 0 -> 1
    ask_to_join(carol, group)
    carols = request_from(alice, group, 'carol')
    assert approve(bob, group, carols['id'], epoch=0).status_code == 200  # the previous epoch still counts
    assert approve(bob, group, carols['id'], epoch=5).status_code == 409  # from the future
    for epoch in (1, 2):  # two commits land (e.g. weekly key refreshes): bob's yes from epoch 0 goes stale
        r = bob.post(f"/api/e2ee/chats/{group['id']}/commits", json={'epoch': epoch, 'commit': commit_for(group, epoch, owner, 'group')})
        assert r.status_code == 200, r.get_json()
    assert user_id(bob) not in request_from(alice, group, 'carol')['approved_by']
    assert approve(bob, group, carols['id'], epoch=0).status_code == 409


def test_in_a_community_any_member_adds_a_members_new_device():
    alice, bob = person('alice'), person('bob')
    owner = user_id(alice)
    community = create(alice, 'community')
    ask_to_join(bob, community)
    add(alice, community, request_from(alice, community, 'bob')['id'], 0, owner, 'community')
    carol = person('carol')
    ask_to_join(carol, community)
    add(alice, community, request_from(alice, community, 'carol')['id'], 1, owner, 'community')
    laptop = bob.post('/api/e2ee/devices', json={'signature_key': sig_key('bob-laptop')}).get_json()
    upload_key_packages(bob, laptop['device_id'], ['bob-laptop-kp'])
    bob.post(f"/api/e2ee/chats/{community['id']}/join-requests", json={'device_id': laptop['device_id']})
    req = next(r for r in requests_seen_by(carol, community) if r['device_id'] == laptop['device_id'])
    assert add(carol, community, req['id'], 2, owner, 'community').status_code == 200
