"""Friends by single-use friend code (contacts.py): the server only ever sees SHA-256 of a code, a redeemed code
makes both people contacts with a 'direct' chat of exactly two, and nothing reveals who exists or who blocked whom."""
import base64
import hashlib
import struct
from datetime import datetime, timedelta

import psycopg2

import Chat
from conftest import sql
from test_e2ee import WELCOME, device, mls, reset_rate_limits, upload_key_packages
from test_security import AUTH, NAME_CT, code_for, register

NOT_WORKING = "That code didn't work"


def code_hash(code):
    return hashlib.sha256(f'shield-friend-code-v1|{code}'.encode()).hexdigest()


def issue(client, code='ABCD1234EFGH5678'):
    r = client.post('/api/contacts/code', json={'code_hash': code_hash(code)})
    assert r.status_code == 200, r.get_json()
    return code


def redeem(client, code):
    return client.post('/api/contacts/redeem', json={'code_hash': code_hash(code)})


def contacts_of(client):
    return client.get('/api/contacts').get_json()['contacts']


def user_id(client):
    return client.get('/api/check-auth').get_json()['user_id']


def befriend(issuer, redeemer, code='ABCD1234EFGH5678'):
    issue(issuer, code)
    r = redeem(redeemer, code)
    assert r.status_code == 200, r.get_json()
    return r.get_json()


def direct_message(chat_id, owner_id, peer_id, epoch, content_type, filler=b'x'):
    group_id = f'shield-chat-{chat_id}-owner-{owner_id}-direct-{peer_id}'.encode()
    return base64.b64encode(mls(2, bytes([len(group_id)]) + group_id + struct.pack('>QB', epoch, content_type)
                                + filler)).decode()


# ---- issuing ----

def test_a_friend_code_is_stored_only_as_its_hash_and_expires_in_a_day():
    alice, _ = register('alice')
    code = issue(alice)
    stored = sql('SELECT code_hash, expires_at - created_at FROM friend_codes')
    assert stored == [(code_hash(code), timedelta(hours=24))]
    assert code not in str(sql('SELECT * FROM friend_codes'))
    shown = alice.get('/api/contacts/code').get_json()['code']
    assert set(shown) == {'created_at', 'expires_at'}  # never the hash back, never a code


def test_malformed_code_hashes_are_refused():
    alice, _ = register('alice')
    for bad in ('', 'ABCD', 'g' * 64, 'A' * 64, 123, None, '0' * 63, '0' * 65):
        assert alice.post('/api/contacts/code', json={'code_hash': bad}).status_code == 400, bad
        assert alice.post('/api/contacts/redeem', json={'code_hash': bad}).status_code == 400, bad


def test_a_new_code_replaces_the_old_one_and_revoking_ends_it():
    alice, _ = register('alice')
    bob, _ = register('bob')
    issue(alice, 'OLDOLDOLDOLDOLD1')
    issue(alice, 'NEWNEWNEWNEWNEW1')
    assert redeem(bob, 'OLDOLDOLDOLDOLD1').get_json() == {'error': NOT_WORKING}
    assert alice.post('/api/contacts/code/revoke').status_code == 200
    assert redeem(bob, 'NEWNEWNEWNEWNEW1').get_json() == {'error': NOT_WORKING}
    assert alice.get('/api/contacts/code').get_json()['code'] is None


# ---- redeeming ----

def test_redeeming_makes_both_people_contacts_with_a_two_person_direct_chat():
    alice, _ = register('alice')
    bob, _ = register('bob')
    alice_dev = device(alice, 'alice')
    result = befriend(alice, bob)
    chat = result['chat']
    assert chat['kind'] == 'direct' and chat['is_owner'] is True and chat['join_code'] is None
    assert chat['peer']['username'] == 'alice'
    assert result['peer']['user_id'] == user_id(alice)

    [bobs] = contacts_of(bob)
    [alices] = contacts_of(alice)
    assert (bobs['username'], alices['username']) == ('alice', 'bob')
    assert bobs['chat_id'] == alices['chat_id'] == chat['id']
    [listed] = alice.get('/api/chats').get_json()['chats']
    assert listed['peer']['username'] == 'bob'
    assert listed['last_message_id'] is None  # nothing sent yet: devices have nothing to fetch
    # The issuer's device is queued for the redeemer's device to add (no vote: the code was the consent)
    requests = bob.get(f"/api/e2ee/chats/{chat['id']}/join-requests").get_json()['requests']
    assert [r['device_id'] for r in requests] == [alice_dev['device_id']]
    assert requests[0]['ready'] is True


def test_a_code_works_once():
    alice, _ = register('alice')
    bob, _ = register('bob')
    carol, _ = register('carol')
    befriend(alice, bob)
    assert redeem(carol, 'ABCD1234EFGH5678').get_json() == {'error': NOT_WORKING}


def test_every_failure_looks_the_same():
    alice, _ = register('alice')
    bob, _ = register('bob')
    issue(alice, 'EXPIREDEXPIRED11')
    sql("UPDATE friend_codes SET expires_at = %s", (datetime.utcnow() - timedelta(seconds=1),))
    expired = redeem(bob, 'EXPIREDEXPIRED11')
    wrong = redeem(bob, 'NOSUCHCODENOSUCH')
    issue(bob, 'BOBSOWNCODEBOBS1')
    own = redeem(bob, 'BOBSOWNCODEBOBS1')
    issue(alice, 'BLOCKEDBLOCKED11')
    alice.post('/api/safety/blocks', json={'user_id': user_id(bob)})
    blocked = redeem(bob, 'BLOCKEDBLOCKED11')
    answers = {(r.status_code, r.get_data()) for r in (expired, wrong, own, blocked)}
    assert answers == {(400, b'{"error":"That code didn\'t work"}\n')}, answers
    assert sql('SELECT COUNT(*) FROM contacts') == [(0,)]


def test_the_blocked_one_cannot_redeem_and_neither_can_the_blocker():
    alice, _ = register('alice')
    bob, _ = register('bob')
    bob.post('/api/safety/blocks', json={'user_id': user_id(alice)})
    issue(alice)
    assert redeem(bob, 'ABCD1234EFGH5678').get_json() == {'error': NOT_WORKING}


def test_redeeming_is_rate_limited_hard():
    register('alice')
    bob, _ = register('bob')
    statuses = [redeem(bob, f'GUESS{i:011d}').status_code for i in range(11)]
    assert statuses[:10] == [400] * 10 and statuses[10] == 429


def test_redeeming_a_friends_new_code_keeps_the_existing_chat():
    alice, _ = register('alice')
    bob, _ = register('bob')
    first = befriend(alice, bob)['chat']['id']
    second = befriend(alice, bob, 'SECONDCODESECOND')['chat']['id']
    assert first == second and len(contacts_of(bob)) == 1


# ---- the proof the issuer's device checks ----

def test_only_the_redeemer_sets_the_proof_and_only_once():
    alice, _ = register('alice')
    bob, _ = register('bob')
    befriend(alice, bob)
    proof = base64.b64encode(bytes(range(32))).decode()
    alice_id, bob_id = user_id(alice), user_id(bob)
    assert alice.post(f'/api/contacts/{bob_id}/proof', json={'proof': proof}).status_code == 404  # issuer can't
    for bad in ('short', 'A' * 200, None, 7):
        assert bob.post(f'/api/contacts/{alice_id}/proof', json={'proof': bad}).status_code == 400
    assert bob.post(f'/api/contacts/{alice_id}/proof', json={'proof': proof}).status_code == 200
    other = base64.b64encode(bytes(32)).decode()
    assert bob.post(f'/api/contacts/{alice_id}/proof', json={'proof': other}).status_code == 409
    assert contacts_of(alice)[0]['proof'] == proof


# ---- direct chats stay two people ----

def test_a_direct_chat_has_no_invite_and_takes_no_one_else():
    alice, _ = register('alice')
    bob, _ = register('bob')
    carol, _ = register('carol')
    device(carol, 'carol')
    chat = befriend(alice, bob)['chat']
    for code in (f"{chat['id']}-", f"{chat['id']}-None", f"{chat['id']}"):
        assert carol.post('/api/chats/join', data={'chat_code': code}).status_code in (400, 404)
        assert carol.post('/api/chats/preview', data={'chat_code': code}).status_code in (400, 404)
    assert carol.post(f"/api/e2ee/chats/{chat['id']}/join-requests", json={}).status_code == 404
    assert bob.post(f"/api/chats/{chat['id']}/settings", json={'name_ct': NAME_CT}).status_code == 409
    # And the database itself refuses an invite code on a direct chat
    try:
        sql('UPDATE chats SET join_token = %s WHERE chat_id = %s', ('x', chat['id']))
        raise AssertionError('direct chat accepted a join token')
    except psycopg2.errors.CheckViolation:
        pass


def test_a_third_person_never_fits_into_a_direct_chat_even_with_a_request_in_it():
    alice, _ = register('alice')
    bob, _ = register('bob')
    carol, _ = register('carol')
    carol_dev = device(carol, 'carol')
    chat = befriend(alice, bob)['chat']
    sql('INSERT INTO chat_members (chat_id, user_id, joined_at) VALUES (%s, %s, now()::text) ON CONFLICT DO NOTHING',
        (chat['id'], user_id(alice)))
    request = sql('INSERT INTO join_requests (chat_id, device_id) VALUES (%s, %s) RETURNING id', (chat['id'], carol_dev['device_id']))[0][0]
    sql('INSERT INTO join_request_approvals (request_id, user_id, epoch) VALUES (%s, %s, 0)', (request, user_id(alice)))
    r = bob.post(f"/api/e2ee/chats/{chat['id']}/commits", json={
        'epoch': 0, 'commit': direct_message(chat['id'], user_id(bob), user_id(alice), 0, 3), 'welcome': WELCOME,
        'adds': [{'join_request_id': request, 'key_package_id': 1}]})
    assert (r.status_code, r.get_json()['error']) == (409, 'A chat with a friend stays between the two of you')


def test_direct_chats_cannot_be_created_through_the_chat_api():
    alice, _ = register('alice')
    r = alice.post('/api/chats/create', data={'name_ct': 'x' * 40, 'kind': 'direct'})
    assert r.status_code == 400


def test_commits_and_messages_must_name_the_direct_group_with_both_people():
    alice, _ = register('alice')
    bob, _ = register('bob')
    chat = befriend(alice, bob)['chat']
    bob_id, alice_id = user_id(bob), user_id(alice)
    good = direct_message(chat['id'], bob_id, alice_id, 0, 1)
    swapped = direct_message(chat['id'], bob_id, user_id(register('carol')[0]), 0, 1)
    url = f"/api/e2ee/chats/{chat['id']}/messages"
    assert bob.post(url, json={'epoch': 0, 'data': swapped}).status_code == 400
    assert bob.post(url, json={'epoch': 0, 'data': good}).status_code == 200


# ---- blocking and removing ----

def test_blocks_stay_private_in_a_direct_chat():
    alice, _ = register('alice')
    bob, _ = register('bob')
    chat = befriend(alice, bob)['chat']
    alice_id, bob_id = user_id(alice), user_id(bob)
    sql('UPDATE chats SET mls_epoch = 1 WHERE chat_id = %s', (chat['id'],))
    sql('INSERT INTO chat_members (chat_id, user_id, joined_at) VALUES (%s, %s, now()::text) ON CONFLICT DO NOTHING',
        (chat['id'], alice_id))
    url = f"/api/e2ee/chats/{chat['id']}/messages"
    send = lambda: bob.post(url, json={'epoch': 1, 'data': direct_message(chat['id'], bob_id, alice_id, 1, 1)})
    seen_by = lambda who: ([m['id'] for m in who.get(f'{url}?after=0').get_json()['messages']],
                           next((c['message_count'], c['last_message_id']) for c in who.get('/api/chats').get_json()['chats']
                                if c['id'] == chat['id']))
    before = send().get_json()['id']
    alice.post('/api/safety/blocks', json={'user_id': bob_id})
    held = send()
    assert (held.status_code, list(held.get_json())) == (200, ['id'])
    held = held.get_json()['id']
    # Everything the server tells bob is what it would say without a block; alice's side doesn't move at all
    assert seen_by(bob) == ([before, held], (2, held))
    assert seen_by(alice) == ([before], (1, before))
    alice.post(f'/api/safety/blocks/{bob_id}/delete')
    assert seen_by(bob) == ([before, held], (2, held)) and seen_by(alice) == ([before], (1, before))  # never delivered late
    after = send().get_json()['id']
    assert seen_by(bob)[0] == [before, held, after] and seen_by(alice)[0] == [before, after]
    alice.post('/api/safety/blocks', json={'user_id': bob_id})

    other = bob.post('/api/chats/create', data={'name_ct': NAME_CT, 'is_group': '1', 'e2ee': '1'}).get_json()['chat']
    sql("UPDATE mls_messages SET created_at = now() - interval '1 hour' WHERE NOT only_for_sender")
    sql("INSERT INTO mls_messages (chat_id, epoch, kind, data, created_at) VALUES (%s, 0, 'application', 'x', now() - interval '1 minute')", (other['id'],))
    assert bob.get('/api/chats').get_json()['chats'][0]['id'] == chat['id']  # his list moved when he wrote
    sql("UPDATE chats SET user1_id = %s WHERE chat_id = %s", (alice_id, other['id']))
    assert alice.get('/api/chats').get_json()['chats'][0]['id'] == other['id']  # hers didn't
    sql("UPDATE chats SET user1_id = %s WHERE chat_id = %s", (bob_id, other['id']))
    assert alice.post(f'{url}/{held}/delete').get_json() == {'success': True}  # like an id that doesn't exist...
    assert held in seen_by(bob)[0]  # ...and it stays
    for _ in range(2):
        gone = bob.post(f'{url}/{held}/delete')
        assert (gone.status_code, gone.get_json()) == (200, {'success': True})
    assert seen_by(bob)[0] == [before, after]
    from_alice = alice.post(url, json={'epoch': 1, 'data': direct_message(chat['id'], bob_id, alice_id, 1, 1)})
    assert from_alice.status_code == 403  # the blocker knows they blocked
    # Commits still go through, so the blocked person's group state never forks (which would reveal the block)
    commit = bob.post(f"/api/e2ee/chats/{chat['id']}/commits",
                      json={'epoch': 1, 'commit': direct_message(chat['id'], bob_id, alice_id, 1, 3)})
    assert commit.status_code == 200, commit.get_json()


def test_a_blocked_friends_key_refresh_does_not_move_the_blockers_list_nor_the_block_withdraw_their_device():
    alice, _ = register('alice')
    bob, _ = register('bob')
    chat = befriend(bob, alice)['chat']  # alice owns it
    bob_dev = device(bob, 'bob')['device_id']
    assert bob.post(f"/api/e2ee/chats/{chat['id']}/join-requests", json={'device_id': bob_dev}).status_code == 200
    other = alice.post('/api/chats/create', data={'name_ct': NAME_CT, 'is_group': '1', 'e2ee': '1'}).get_json()['chat']
    sql("INSERT INTO mls_messages (chat_id, epoch, kind, data) VALUES (%s, 0, 'application', 'x')", (other['id'],))
    alice.post('/api/safety/blocks', json={'user_id': user_id(bob)})
    assert sql('SELECT count(*) FROM join_requests') == [(1,)]
    commit = direct_message(chat['id'], user_id(alice), user_id(bob), 0, 3)
    assert bob.post(f"/api/e2ee/chats/{chat['id']}/commits", json={'epoch': 0, 'commit': commit}).status_code == 200
    assert alice.get('/api/chats').get_json()['chats'][0]['id'] == other['id']
    assert bob.get('/api/chats').get_json()['chats'][0]['id'] == chat['id']


def test_removing_a_contact_removes_it_for_both_and_keeps_the_chat():
    alice, _ = register('alice')
    bob, _ = register('bob')
    chat = befriend(alice, bob)['chat']
    assert alice.post(f'/api/contacts/{user_id(bob)}/remove').status_code == 200
    assert contacts_of(alice) == [] and contacts_of(bob) == []
    assert bob.get(f"/api/chats/{chat['id']}").status_code == 200


# ---- erasure and transparency ----

def test_deleting_an_account_erases_its_codes_contacts_and_direct_chats():
    alice, alice_secret = register('alice')
    bob, _ = register('bob')
    befriend(alice, bob)
    issue(alice, 'LEFTOVERLEFTOVR1')
    r = alice.post('/api/delete-account', data={'auth': AUTH, 'totp_code': code_for(alice_secret, 1)})
    assert r.status_code == 200, r.get_json()
    assert sql('SELECT COUNT(*) FROM contacts') == [(0,)]
    assert sql('SELECT COUNT(*) FROM friend_codes') == [(0,)]
    assert contacts_of(bob) == []


def test_contacts_and_the_friend_code_appear_in_what_shield_stores():
    alice, _ = register('alice')
    bob, _ = register('bob')
    befriend(alice, bob)
    issue(alice, 'STOREDSTOREDSTO1')
    stored = alice.get('/api/account/stored').get_json()
    assert [c['username'] for c in stored['contacts']] == ['bob']
    assert stored['friend_code']['code_hash'] == code_hash('STOREDSTOREDSTO1')


def test_contacts_need_a_session():
    client = Chat.app.test_client()
    for method, path in (('GET', '/api/contacts'), ('GET', '/api/contacts/code'), ('POST', '/api/contacts/code'),
                         ('POST', '/api/contacts/redeem'), ('POST', '/api/contacts/1/remove')):
        assert client.open(path, method=method, json={}).status_code == 401, path


def test_issuing_codes_is_rate_limited():
    reset_rate_limits()
    alice, _ = register('alice')
    statuses = [alice.post('/api/contacts/code', json={'code_hash': code_hash(f'C{i:015d}')}).status_code
                for i in range(21)]
    assert statuses[-1] == 429


def test_a_contacts_chat_is_found_from_their_contact_row():
    alice, _ = register('alice')
    bob, _ = register('bob')
    upload_key_packages(alice, device(alice, 'alice')['device_id'], ['kp'])
    chat_id = befriend(alice, bob)['chat']['id']
    assert contacts_of(alice)[0]['chat_id'] == chat_id


# ---- looking before adding ----

def preview(client, code):
    return client.post('/api/contacts/preview', json={'code_hash': code_hash(code)})


def test_previewing_shows_whose_code_it_is_without_using_it():
    alice, _ = register('alice')
    bob, _ = register('bob')
    issue(alice)
    r = preview(bob, 'ABCD1234EFGH5678')
    assert r.status_code == 200
    assert r.get_json()['peer'] == {'user_id': user_id(alice), 'username': 'alice', 'pattern_variant': 0}
    assert sql('SELECT COUNT(*) FROM friend_codes') == [(1,)] and contacts_of(bob) == []
    assert redeem(bob, 'ABCD1234EFGH5678').status_code == 200  # still redeemable afterwards


def test_previews_fail_exactly_like_redemptions():
    alice, _ = register('alice')
    bob, _ = register('bob')
    issue(bob, 'BOBSOWNCODEBOBS1')
    issue(alice)
    alice.post('/api/safety/blocks', json={'user_id': user_id(bob)})
    for code in ('NOSUCHCODENOSUCH', 'BOBSOWNCODEBOBS1', 'ABCD1234EFGH5678'):
        r = preview(bob, code)
        assert (r.status_code, r.get_json()) == (400, {'error': NOT_WORKING}), code


def test_previews_count_toward_the_same_guessing_limit():
    register('alice')
    bob, _ = register('bob')
    statuses = [preview(bob, f'GUESS{i:011d}').status_code for i in range(6)]
    statuses += [redeem(bob, f'GUESS{i:011d}').status_code for i in range(6, 11)]
    assert statuses[:10] == [400] * 10 and statuses[10] == 429


def test_a_friend_never_maps_to_a_chat_that_isnt_your_direct_chat_and_a_new_code_repairs_it():
    alice, _ = register('alice')
    bob, _ = register('bob')
    befriend(alice, bob)
    r = alice.post('/api/chats/create', data={'name_ct': 'c3RhbmRz' + 'A' * 40, 'is_group': '1', 'e2ee': '1'})
    group_id = r.get_json()['chat']['id']
    sql('UPDATE contacts SET chat_id = %s', (group_id,))  # a stray row, however it came about
    assert [c['chat_id'] for c in contacts_of(alice)] == [None]  # listed, but no chat to open
    assert [c['chat_id'] for c in contacts_of(bob)] == [None]
    fresh = befriend(alice, bob, 'SECONDCODESECOND')['chat']
    assert fresh['id'] != group_id and fresh['kind'] == 'direct'
    assert [c['chat_id'] for c in contacts_of(alice)] == [fresh['id']]
    assert [c['chat_id'] for c in contacts_of(bob)] == [fresh['id']]


def test_either_friend_may_delete_their_direct_chat_but_only_the_owner_a_group():
    alice, _ = register('alice')
    bob, _ = register('bob')
    carol, _ = register('carol')
    chat_id = befriend(alice, bob)['chat']['id']
    assert carol.post(f'/api/chats/{chat_id}/delete').status_code in (403, 404)  # not theirs
    assert alice.post(f'/api/chats/{chat_id}/delete').status_code == 200  # the issuer, not the owner
    assert sql('SELECT COUNT(*) FROM chats WHERE chat_id = %s', (chat_id,)) == [(0,)]
    r = alice.post('/api/chats/create', data={'name_ct': 'c3RhbmRz' + 'A' * 40, 'is_group': '1', 'e2ee': '1'})
    group_id = r.get_json()['chat']['id']
    bob.post('/api/chats/join', data={'chat_code': r.get_json()['chat']['join_code']})
    assert bob.post(f'/api/chats/{group_id}/delete').status_code == 403
