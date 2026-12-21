"""E2EE delivery-service tests. The server only relays opaque MLS bytes, so fake blobs are fine here;
real MLS runs in frontend/e2ee-tests. Same TEST_DATABASE_URL setup as test_security.py."""
import base64
import struct

import psycopg2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import Chat
from conftest import TEST_DB
from test_security import NAME_CT, older_session, register, seed_legacy_chat


def reset_rate_limits():
    conn = psycopg2.connect(TEST_DB)
    conn.cursor().execute('TRUNCATE rate_limits')
    conn.commit()
    conn.close()


def mls(wire_format, body=b'opaque'):
    return struct.pack('>HH', 1, wire_format) + body


def owner_of(chat_id):
    conn = psycopg2.connect(TEST_DB)
    cur = conn.cursor()
    cur.execute('SELECT user1_id FROM chats WHERE chat_id = %s', (chat_id,))
    row = cur.fetchone()
    conn.close()
    return row[0] if row else None


def private_message(chat_id, epoch, content_type, filler=b'ciphertext'):
    """Valid public header of an MLS PrivateMessage; the server never looks past it."""
    group_id = f'shield-chat-{chat_id}-owner-{owner_of(chat_id)}'.encode()
    return base64.b64encode(mls(2, bytes([len(group_id)]) + group_id + struct.pack('>QB', epoch, content_type) + filler)).decode()


def commit_blob(chat_id, epoch, filler=b'commit'):
    return private_message(chat_id, epoch, 3, filler)


def app_blob(chat_id, epoch, filler=b'hello'):
    return private_message(chat_id, epoch, 1, filler)


WELCOME = base64.b64encode(mls(3)).decode()
FAKE_SIGNATURE = base64.b64encode(bytes(64)).decode()  # stored by the server; verified by members' devices


def key_package(label):
    return base64.b64encode(mls(5, label.encode())).decode()


def sig_key(label):
    return base64.b64encode(f'sig-{label}'.encode().ljust(32, b'.')[:32]).decode()


def device(client, label):
    r = client.post('/api/e2ee/devices', json={'signature_key': sig_key(label)})
    assert r.status_code == 200, r.get_json()
    return r.get_json()


def upload_key_packages(client, device_id, labels):
    r = client.post(f'/api/e2ee/devices/{device_id}/key-packages', json={'key_packages': [key_package(x) for x in labels]})
    assert r.status_code == 200, r.get_json()
    return r.get_json()['ids']


def e2ee_chat(client, is_group=True):
    r = client.post('/api/chats/create', data={'name_ct': NAME_CT, 'is_group': '1' if is_group else '0', 'e2ee': '1'})
    assert r.status_code == 200, r.get_json()
    chat = r.get_json()['chat']
    assert chat['is_e2ee'] is True
    return chat


def request_and_approve(owner, joiner, chat, joiner_device_id, epoch, voters=()):
    """voters: (client, device_id) of the other members, who must approve someone new joining a group"""
    r = joiner.post('/api/chats/join', data={'chat_code': chat['join_code']})
    assert r.status_code == 200 and r.get_json()['pending'] is True, r.get_json()
    reqs = owner.get(f"/api/e2ee/chats/{chat['id']}/join-requests").get_json()['requests']
    req = next(x for x in reqs if x['device_id'] == joiner_device_id)
    for voter, voter_device in voters:
        r = voter.post(f"/api/e2ee/chats/{chat['id']}/join-requests/{req['id']}/approve",
                       json={'device_id': voter_device, 'signature': FAKE_SIGNATURE, 'epoch': epoch})
        assert r.status_code == 200, r.get_json()
    claim = owner.post(f"/api/e2ee/chats/{chat['id']}/join-requests/{req['id']}/claim").get_json()
    r = owner.post(f"/api/e2ee/chats/{chat['id']}/commits", json={
        'epoch': epoch, 'commit': commit_blob(chat['id'], epoch), 'welcome': WELCOME,
        'adds': [{'join_request_id': req['id'], 'key_package_id': claim['key_package_id']}]})
    assert r.status_code == 200, r.get_json()
    return claim


def setup_pair():
    alice, _ = register('alice')
    bob, _ = register('bob')
    alice_dev = device(alice, 'alice')
    bob_dev = device(bob, 'bob')
    upload_key_packages(bob, bob_dev['device_id'], ['bob-kp1', 'bob-kp2'])
    chat = e2ee_chat(alice)
    return alice, bob, alice_dev, bob_dev, chat


def test_device_certificate_is_signed_by_published_server_key():
    alice, _ = register('alice')
    dev = device(alice, 'alice')
    server_key = base64.b64decode(Chat.app.test_client().get('/api/e2ee/server-key').get_json()['public_key'])
    signed = f"shield-device-v1\n{dev['user_id']}\nalice\n{dev['device_id']}\n{sig_key('alice')}".encode()
    Ed25519PublicKey.from_public_bytes(server_key).verify(base64.b64decode(dev['certificate']), signed)


def test_join_creates_pending_request_not_membership():
    alice, bob, _, bob_dev, chat = setup_pair()
    r = bob.post('/api/chats/join', data={'chat_code': chat['join_code']})
    assert r.get_json()['pending'] is True
    assert bob.get(f"/api/e2ee/chats/{chat['id']}/messages").status_code == 404
    assert bob.get(f"/api/chats/{chat['id']}").status_code == 404


def test_full_join_flow_delivers_welcome_only_to_target_device():
    alice, bob, alice_dev, bob_dev, chat = setup_pair()
    claim = request_and_approve(alice, bob, chat, bob_dev['device_id'], epoch=0)
    assert base64.b64decode(claim['key_package']) == mls(5, b'bob-kp1')
    assert claim['user_id'] == bob_dev['user_id']

    assert alice.get(f"/api/e2ee/devices/{bob_dev['device_id']}/welcomes").status_code == 404
    welcomes = bob.get(f"/api/e2ee/devices/{bob_dev['device_id']}/welcomes").get_json()['welcomes']
    assert [w['key_package_id'] for w in welcomes] == [claim['key_package_id']]
    assert welcomes[0]['chat_id'] == chat['id']

    msgs = bob.get(f"/api/e2ee/chats/{chat['id']}/messages").get_json()['messages']
    assert [(m['kind'], m['epoch']) for m in msgs] == [('commit', 0)]
    assert welcomes[0]['commit_id'] == msgs[0]['id']
    assert bob.delete(f"/api/e2ee/welcomes/{welcomes[0]['id']}").status_code == 200
    assert bob.get(f"/api/e2ee/devices/{bob_dev['device_id']}/welcomes").get_json()['welcomes'] == []


def test_key_packages_are_single_use():
    alice, bob, _, bob_dev, chat = setup_pair()
    carol, _ = register('carol')
    carol_chat = e2ee_chat(carol)
    for owner, room in ((alice, chat), (carol, carol_chat)):
        bob.post('/api/chats/join', data={'chat_code': room['join_code']})
    claims = []
    for owner, room in ((alice, chat), (carol, carol_chat)):
        req = owner.get(f"/api/e2ee/chats/{room['id']}/join-requests").get_json()['requests'][0]
        claims.append(owner.post(f"/api/e2ee/chats/{room['id']}/join-requests/{req['id']}/claim").get_json())
    # Each claim consumes a different KeyPackage, and the stock is gone afterwards
    assert claims[0]['key_package_id'] != claims[1]['key_package_id']
    assert bob.get(f"/api/e2ee/devices/{bob_dev['device_id']}/key-packages/count").get_json()['count'] == 0


def test_a_device_can_replace_its_key_packages_once_it_is_account_signed():
    alice, _ = register('alice')
    dev = device(alice, 'alice-1')
    upload_key_packages(alice, dev['device_id'], ['old-1', 'old-2'])
    r = alice.post(f"/api/e2ee/devices/{dev['device_id']}/key-packages",
                   json={'key_packages': [key_package('new-1')], 'replace': True})
    assert r.status_code == 200, r.get_json()
    assert alice.get(f"/api/e2ee/devices/{dev['device_id']}/key-packages/count").get_json()['count'] == 1
    r = alice.post(f"/api/e2ee/devices/{dev['device_id']}/key-packages",
                   json={'key_packages': [key_package('x')], 'replace': 'yes'})
    assert r.status_code == 400


def test_only_members_can_see_requests_claim_or_commit():
    alice, bob, _, bob_dev, chat = setup_pair()
    mallory, _ = register('mallory')
    bob.post('/api/chats/join', data={'chat_code': chat['join_code']})
    req = alice.get(f"/api/e2ee/chats/{chat['id']}/join-requests").get_json()['requests'][0]
    for client in (bob, mallory):
        assert client.get(f"/api/e2ee/chats/{chat['id']}/join-requests").status_code == 404
        assert client.post(f"/api/e2ee/chats/{chat['id']}/join-requests/{req['id']}/claim").status_code == 404
        assert client.post(f"/api/e2ee/chats/{chat['id']}/commits",
                           json={'epoch': 0, 'commit': commit_blob(chat['id'], 0)}).status_code == 404


def test_one_commit_per_epoch():
    alice, bob, _, bob_dev, chat = setup_pair()
    request_and_approve(alice, bob, chat, bob_dev['device_id'], epoch=0)
    stale = alice.post(f"/api/e2ee/chats/{chat['id']}/commits", json={'epoch': 0, 'commit': commit_blob(chat['id'], 0)})
    assert stale.status_code == 409 and stale.get_json()['epoch'] == 1
    assert bob.post(f"/api/e2ee/chats/{chat['id']}/commits",
                    json={'epoch': 1, 'commit': commit_blob(chat['id'], 1)}).status_code == 200


def test_application_messages_must_match_current_epoch():
    alice, bob, _, bob_dev, chat = setup_pair()
    request_and_approve(alice, bob, chat, bob_dev['device_id'], epoch=0)
    url = f"/api/e2ee/chats/{chat['id']}/messages"
    assert alice.post(url, json={'epoch': 0, 'data': app_blob(chat['id'], 0)}).status_code == 409
    r = bob.post(url, json={'epoch': 1, 'data': app_blob(chat['id'], 1, b'hi')})
    assert r.status_code == 200
    msgs = alice.get(f"{url}?after={r.get_json()['id'] - 1}").get_json()['messages']
    assert [(m['kind'], m['data']) for m in msgs] == [('application', app_blob(chat['id'], 1, b'hi'))]


def test_only_owner_can_remove_others_but_anyone_can_leave():
    alice, bob, alice_dev, bob_dev, chat = setup_pair()
    carol, _ = register('carol')
    carol_dev = device(carol, 'carol')
    upload_key_packages(carol, carol_dev['device_id'], ['carol-kp'])
    request_and_approve(alice, bob, chat, bob_dev['device_id'], epoch=0)
    request_and_approve(alice, carol, chat, carol_dev['device_id'], epoch=1, voters=[(bob, bob_dev['device_id'])])
    carol_id = carol_dev['user_id']
    url = f"/api/e2ee/chats/{chat['id']}/commits"

    cid = chat['id']
    assert bob.post(url, json={'epoch': 2, 'commit': commit_blob(cid, 2), 'remove_user_ids': [carol_id]}).status_code == 403
    assert carol.post(url, json={'epoch': 2, 'commit': commit_blob(cid, 2), 'remove_user_ids': [carol_id]}).status_code == 200
    assert carol.get(f"/api/e2ee/chats/{cid}/messages").status_code == 404
    assert alice.post(url, json={'epoch': 3, 'commit': commit_blob(cid, 3),
                                 'remove_user_ids': [bob_dev['user_id']]}).status_code == 200
    assert bob.get(f"/api/e2ee/chats/{chat['id']}/messages").status_code == 404


def test_direct_e2ee_chat_admits_only_one_other_user():
    alice, bob, _, bob_dev, _ = setup_pair()
    carol, _ = register('carol')
    carol_dev = device(carol, 'carol')
    upload_key_packages(carol, carol_dev['device_id'], ['carol-kp'])
    chat = e2ee_chat(alice, is_group=False)
    request_and_approve(alice, bob, chat, bob_dev['device_id'], epoch=0)
    carol.post('/api/chats/join', data={'chat_code': chat['join_code']})
    req = alice.get(f"/api/e2ee/chats/{chat['id']}/join-requests").get_json()['requests'][0]
    bob.post(f"/api/e2ee/chats/{chat['id']}/join-requests/{req['id']}/approve",  # everyone agrees; the cap still holds
             json={'device_id': bob_dev['device_id'], 'signature': FAKE_SIGNATURE, 'epoch': 1})
    claim = alice.post(f"/api/e2ee/chats/{chat['id']}/join-requests/{req['id']}/claim").get_json()
    r = alice.post(f"/api/e2ee/chats/{chat['id']}/commits", json={
        'epoch': 1, 'commit': commit_blob(chat['id'], 1), 'welcome': WELCOME,
        'adds': [{'join_request_id': req['id'], 'key_package_id': claim['key_package_id']}]})
    assert r.status_code == 409


def test_members_new_device_can_request_without_invite_code():
    alice, bob, alice_dev, bob_dev, chat = setup_pair()
    request_and_approve(alice, bob, chat, bob_dev['device_id'], epoch=0)
    bob_laptop = device(bob, 'bob-laptop')
    upload_key_packages(bob, bob_laptop['device_id'], ['laptop-kp'])
    r = bob.post(f"/api/e2ee/chats/{chat['id']}/join-requests", json={'device_id': bob_laptop['device_id']})
    assert r.status_code == 200
    reqs = alice.get(f"/api/e2ee/chats/{chat['id']}/join-requests").get_json()['requests']
    assert [(x['device_id'], x['username']) for x in reqs] == [(bob_laptop['device_id'], 'bob')]


def test_plaintext_endpoints_refuse_e2ee_chats():
    alice, _ = register('alice')
    chat = e2ee_chat(alice)
    assert alice.post(f"/api/chats/{chat['id']}/messages", data={'message': 'leak'}).status_code == 409
    r = alice.get(f"/api/chats/{chat['id']}").get_json()
    assert r['chat']['is_e2ee'] is True
    assert alice.get(f"/api/chats/{chat['id']}/messages").status_code == 409
    assert r['chat']['owner_id'] == alice.get('/api/check-auth').get_json()['user_id']


def test_e2ee_endpoints_refuse_legacy_chats():
    alice, _ = register('alice')
    chat_id = seed_legacy_chat(alice, is_group=True)['id']
    assert alice.post(f'/api/e2ee/chats/{chat_id}/messages', json={'epoch': 0, 'data': app_blob(chat_id, 0)}).status_code == 404


def test_large_commit_is_accepted_but_unbounded_is_not():
    alice, _ = register('alice')
    chat = e2ee_chat(alice)
    url = f"/api/e2ee/chats/{chat['id']}/commits"
    assert alice.post(url, json={'epoch': 0, 'commit': commit_blob(chat['id'], 0, b'x' * 300_000)}).status_code == 200
    assert alice.post(url, json={'epoch': 1, 'commit': commit_blob(chat['id'], 1, b'x' * 3_000_000)}).status_code == 413


def test_device_and_key_package_limits():
    alice, _ = register('alice')
    dev = device(alice, 'a')
    r = alice.post(f"/api/e2ee/devices/{dev['device_id']}/key-packages",
                   json={'key_packages': [key_package(str(i)) for i in range(101)]})
    assert r.status_code == 400
    bob, _ = register('bob')
    assert bob.post(f"/api/e2ee/devices/{dev['device_id']}/key-packages",
                    json={'key_packages': [key_package('x')]}).status_code == 404


def test_deleting_chat_and_account_cascades_e2ee_rows():
    alice, bob, _, bob_dev, chat = setup_pair()
    request_and_approve(alice, bob, chat, bob_dev['device_id'], epoch=0)
    assert alice.post(f"/api/chats/{chat['id']}/delete").status_code == 200
    conn = psycopg2.connect(TEST_DB)
    cur = conn.cursor()
    for table in ('mls_messages', 'welcomes', 'join_requests'):
        cur.execute(f'SELECT COUNT(*) FROM {table}')
        assert cur.fetchone()[0] == 0, table
    conn.close()



def test_server_rejects_junk_and_mismatched_mls_headers():
    alice, _ = register('alice')
    chat = e2ee_chat(alice)
    cid = chat['id']
    junk = base64.b64encode(b'not mls at all').decode()
    url = f"/api/e2ee/chats/{cid}"
    assert alice.post(f"{url}/commits", json={'epoch': 0, 'commit': junk}).status_code == 400
    assert alice.post(f"{url}/commits", json={'epoch': 0, 'commit': commit_blob(cid + 1, 0)}).status_code == 400
    assert alice.post(f"{url}/commits", json={'epoch': 0, 'commit': app_blob(cid, 0)}).status_code == 400
    assert alice.post(f"{url}/messages", json={'epoch': 0, 'data': commit_blob(cid, 0)}).status_code == 400
    assert alice.post(f"{url}/messages", json={'epoch': 0, 'data': app_blob(cid, 5)}).status_code == 400
    dev = device(alice, 'a')
    r = alice.post(f"/api/e2ee/devices/{dev['device_id']}/key-packages", json={'key_packages': [junk]})
    assert r.status_code == 400


def test_decline_and_pending_joins():
    alice, bob, _, bob_dev, chat = setup_pair()
    bob.post('/api/chats/join', data={'chat_code': chat['join_code']})
    pending = bob.get(f"/api/e2ee/devices/{bob_dev['device_id']}/pending-joins").get_json()['chats']
    assert [p['chat_id'] for p in pending] == [chat['id']]
    req = alice.get(f"/api/e2ee/chats/{chat['id']}/join-requests").get_json()['requests'][0]
    assert req['is_member'] is False
    assert alice.delete(f"/api/e2ee/chats/{chat['id']}/join-requests/{req['id']}").status_code == 200
    assert bob.get(f"/api/e2ee/devices/{bob_dev['device_id']}/pending-joins").get_json()['chats'] == []


def test_leave_cuts_access_and_queues_key_removal_for_owner():
    alice, bob, _, bob_dev, chat = setup_pair()
    request_and_approve(alice, bob, chat, bob_dev['device_id'], epoch=0)
    assert alice.post(f"/api/e2ee/chats/{chat['id']}/leave").status_code == 409  # owner deletes instead
    assert bob.post(f"/api/e2ee/chats/{chat['id']}/leave").status_code == 200
    assert bob.get(f"/api/e2ee/chats/{chat['id']}/messages").status_code == 404
    departures = alice.get(f"/api/e2ee/chats/{chat['id']}/departures").get_json()['departures']
    assert departures == [{'user_id': bob_dev['user_id']}]
    r = alice.post(f"/api/e2ee/chats/{chat['id']}/commits", json={
        'epoch': 1, 'commit': commit_blob(chat['id'], 1), 'remove_user_ids': [bob_dev['user_id']]})
    assert r.status_code == 200
    assert alice.get(f"/api/e2ee/chats/{chat['id']}/departures").get_json()['departures'] == []


def test_group_id_must_name_the_real_owner():
    alice, bob, _, bob_dev, chat = setup_pair()
    group_id = f"shield-chat-{chat['id']}-owner-999".encode()
    forged = base64.b64encode(mls(2, bytes([len(group_id)]) + group_id + struct.pack('>QB', 0, 3) + b'x')).decode()
    assert alice.post(f"/api/e2ee/chats/{chat['id']}/commits", json={'epoch': 0, 'commit': forged}).status_code == 400


def test_expired_key_packages_are_not_handed_out():
    alice, bob, _, bob_dev, chat = setup_pair()
    conn = psycopg2.connect(TEST_DB)
    conn.cursor().execute("UPDATE key_packages SET created_at = now() - interval '51 days'")
    conn.commit()
    conn.close()
    assert bob.get(f"/api/e2ee/devices/{bob_dev['device_id']}/key-packages/count").get_json()['count'] == 0
    bob.post('/api/chats/join', data={'chat_code': chat['join_code']})
    req = alice.get(f"/api/e2ee/chats/{chat['id']}/join-requests").get_json()['requests'][0]
    assert alice.post(f"/api/e2ee/chats/{chat['id']}/join-requests/{req['id']}/claim").status_code == 409


# ---- findings from the final backend review ----

def test_rejoining_after_leaving_is_not_undone_by_the_old_departure():
    alice, bob, _, bob_dev, chat = setup_pair()
    request_and_approve(alice, bob, chat, bob_dev['device_id'], epoch=0)
    bob.post(f"/api/e2ee/chats/{chat['id']}/leave")
    upload_key_packages(bob, bob_dev['device_id'], ['bob-kp3'])
    request_and_approve(alice, bob, chat, bob_dev['device_id'], epoch=1)
    assert alice.get(f"/api/e2ee/chats/{chat['id']}/departures").get_json()['departures'] == []


def test_owner_removal_rotates_the_invite_code():
    alice, bob, _, bob_dev, chat = setup_pair()
    request_and_approve(alice, bob, chat, bob_dev['device_id'], epoch=0)
    alice.post(f"/api/e2ee/chats/{chat['id']}/commits", json={
        'epoch': 1, 'commit': commit_blob(chat['id'], 1), 'remove_user_ids': [bob_dev['user_id']]})
    assert bob.post('/api/chats/join', data={'chat_code': chat['join_code']}).status_code == 404


def test_repeated_claims_cannot_drain_a_devices_key_packages():
    alice, bob, _, bob_dev, chat = setup_pair()
    bob.post('/api/chats/join', data={'chat_code': chat['join_code']})
    req = alice.get(f"/api/e2ee/chats/{chat['id']}/join-requests").get_json()['requests'][0]
    url = f"/api/e2ee/chats/{chat['id']}/join-requests/{req['id']}/claim"
    first, second = alice.post(url).get_json(), alice.post(url).get_json()
    assert first['key_package_id'] == second['key_package_id']
    assert bob.get(f"/api/e2ee/devices/{bob_dev['device_id']}/key-packages/count").get_json()['count'] == 1


def test_e2ee_chat_cannot_be_made_direct_with_three_members():
    alice, bob, _, bob_dev, chat = setup_pair()
    carol, _ = register('carol')
    carol_dev = device(carol, 'carol')
    upload_key_packages(carol, carol_dev['device_id'], ['carol-kp'])
    request_and_approve(alice, bob, chat, bob_dev['device_id'], epoch=0)
    request_and_approve(alice, carol, chat, carol_dev['device_id'], epoch=1, voters=[(bob, bob_dev['device_id'])])
    assert alice.post(f"/api/chats/{chat['id']}/settings", json={'is_group': False}).status_code == 409


def test_devices_can_be_listed_and_revoked():
    alice, _ = register('alice')
    bob, _ = register('bob')
    bob_dev = device(bob, 'bob')
    upload_key_packages(bob, bob_dev['device_id'], ['bob-kp1'])
    chat = e2ee_chat(alice)
    request_and_approve(alice, bob, chat, bob_dev['device_id'], epoch=0)
    other_session = older_session('bob')  # e.g. a stolen laptop that is still signed in
    assert other_session.get('/api/check-auth').get_json()['authenticated'] is True
    laptop = device(bob, 'bob-laptop')

    listed = bob.get('/api/e2ee/devices').get_json()['devices']
    assert {d['id'] for d in listed} == {bob_dev['device_id'], laptop['device_id']}
    assert alice.delete(f"/api/e2ee/devices/{laptop['device_id']}").status_code == 404  # not hers
    assert bob.delete(f"/api/e2ee/devices/{laptop['device_id']}").status_code == 200

    assert [d['id'] for d in bob.get('/api/e2ee/devices').get_json()['devices']] == [bob_dev['device_id']]
    assert bob.get(f"/api/e2ee/devices/{laptop['device_id']}/welcomes").status_code == 404
    # The owner's devices learn which revoked devices to cut out of the group
    assert alice.get(f"/api/e2ee/chats/{chat['id']}/departures").get_json()['revoked_devices'] == [laptop['device_id']]
    # Revoking a device signs out every other session (a stolen browser loses access too)
    assert other_session.get('/api/check-auth').get_json()['authenticated'] is False
    assert bob.get('/api/check-auth').get_json()['authenticated'] is True


def test_revoked_devices_free_a_slot_and_are_not_queued_for_joins():
    alice, _ = register('alice')
    devices = [device(alice, f'd{i}') for i in range(10)]
    reset_rate_limits()  # the 10-registrations-per-day limit is a separate protection
    assert alice.post('/api/e2ee/devices', json={'signature_key': sig_key('d10')}).status_code == 409
    alice.delete(f"/api/e2ee/devices/{devices[0]['device_id']}")
    assert alice.post('/api/e2ee/devices', json={'signature_key': sig_key('d10')}).status_code == 200


def test_e2ee_message_inserts_are_serialized_per_chat():
    """While one sender is mid-insert in a chat, the next must wait: ids then commit in order, so a poller
    reading `id > last` can never step past a message that is still being written."""
    import threading
    alice, _ = register('alice')
    chat = e2ee_chat(alice)
    import e2ee
    holder = psycopg2.connect(TEST_DB)  # an in-flight sender holding exactly the lock the code takes
    holder.cursor().execute(f'SELECT 1 FROM chats c WHERE c.chat_id = %s {e2ee.SEND_LOCK}', (chat['id'],))
    done = threading.Event()
    url = f"/api/e2ee/chats/{chat['id']}/messages"
    threading.Thread(target=lambda: (alice.post(url, json={'epoch': 0, 'data': app_blob(chat['id'], 0)}), done.set()),
                     daemon=True).start()
    assert not done.wait(0.7), 'send did not wait for the in-flight writer'
    holder.rollback()
    holder.close()
    assert done.wait(5)


def test_a_two_person_group_holds_a_third_request_until_the_owner_allows_more_people():
    alice, bob, _, bob_dev, _ = setup_pair()
    r = alice.post('/api/chats/create', data={'name_ct': NAME_CT, 'is_group': '0', 'e2ee': '1'})
    chat = r.get_json()['chat']
    request_and_approve(alice, bob, chat, bob_dev['device_id'], 0)
    carol, _ = register('carol')
    carol_dev = device(carol, 'carol')
    upload_key_packages(carol, carol_dev['device_id'], ['carol-kp'])
    carol.post('/api/chats/join', data={'chat_code': chat['join_code']})

    def carols_request():
        requests = alice.get(f"/api/e2ee/chats/{chat['id']}/join-requests").get_json()['requests']
        return next(r for r in requests if r['device_id'] == carol_dev['device_id'])
    # Not ready while the chat holds two people, so no device tries an add the server would refuse
    assert (carols_request()['ready'], carols_request()['needs_group']) == (False, True)
    r = alice.post(f"/api/chats/{chat['id']}/settings", json={'is_group': True})
    assert r.status_code == 200, r.get_json()
    assert carols_request()['needs_group'] is False
