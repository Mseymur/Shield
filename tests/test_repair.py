"""Repairing a chat after a commit nobody can apply (e2ee.py undo_commit), and what one account may store in a day.
The devices' side is in frontend/e2ee-tests/repairflow.test.mjs."""
from pathlib import Path

import e2ee
from test_e2ee import (FAKE_SIGNATURE, app_blob, commit_blob, device, register, request_and_approve, reset_rate_limits, setup_pair,
                       upload_key_packages)
from test_media import sql
from test_selfjoin import public_commit


def group_of_three():
    alice, bob, _, bob_dev, chat = setup_pair()
    request_and_approve(alice, bob, chat, bob_dev['device_id'], epoch=0)
    mallory, _ = register('mallory')
    mallory_dev = device(mallory, 'mallory')
    upload_key_packages(mallory, mallory_dev['device_id'], ['m1'])
    request_and_approve(alice, mallory, chat, mallory_dev['device_id'], epoch=1, voters=[(bob, bob_dev['device_id'])])
    return alice, bob, mallory, mallory_dev['user_id'], chat


def post_commit(client, chat, epoch, **extra):
    return client.post(f"/api/e2ee/chats/{chat['id']}/commits",
                       json={'epoch': epoch, 'commit': commit_blob(chat['id'], epoch), **extra})


def undo(client, chat, epoch):
    return client.post(f"/api/e2ee/chats/{chat['id']}/undo", json={'epoch': epoch})


def test_the_owner_undoes_a_broken_commit_and_everything_after_it():
    alice, bob, mallory, mallory_id, chat = group_of_three()
    junk = post_commit(mallory, chat, 2).get_json()['id']
    post_commit(bob, chat, 3)  # not whoever broke it: must not be named
    mallory.post(f"/api/e2ee/chats/{chat['id']}/messages", json={'epoch': 4, 'data': app_blob(chat['id'], 4)})
    before = sql('SELECT count(*) FROM mls_messages WHERE id < %s', (junk,))

    r = undo(alice, chat, 2)
    assert r.status_code == 200 and r.get_json() == {'epoch': 2, 'sender_user_id': mallory_id}
    assert sql('SELECT count(*) FROM mls_messages') == before  # nothing older is touched
    assert sql('SELECT mls_epoch FROM chats') == [(2,)]
    # The answer may get lost: asking again is harmless
    assert undo(alice, chat, 2).get_json() == {'epoch': 2, 'sender_user_id': None}

    # Whoever did it can't do it again before the owner acts, and the owner can remove them
    assert post_commit(mallory, chat, 2).status_code == 409
    assert post_commit(alice, chat, 2, remove_user_ids=[mallory_id]).status_code == 200
    assert post_commit(mallory, chat, 3).status_code == 404
    assert post_commit(bob, chat, 3).status_code == 409  # everyone else waits a few minutes too...
    sql("UPDATE chats SET owner_commits_until = now() - interval '1 second'")
    assert post_commit(bob, chat, 3).status_code == 200  # ...and no longer


def test_only_the_owner_undoes_and_only_commits_of_that_chat():
    alice, bob, mallory, _, chat = group_of_three()
    post_commit(mallory, chat, 2)
    for client in (bob, mallory):
        assert undo(client, chat, 2).status_code == 403
    stranger, _ = register('stranger')
    assert undo(stranger, chat, 2).status_code == 404
    assert undo(alice, chat, 1).status_code == 409  # she got past that one: nothing to repair
    assert undo(alice, chat, 7).status_code == 404
    assert undo(alice, chat, None).status_code == 400
    assert sql('SELECT mls_epoch FROM chats') == [(3,)]


def test_undoing_takes_back_who_the_commit_let_in():
    alice, bob, mallory, _, chat = group_of_three()
    dave, _ = register('dave')
    dave_dev = device(dave, 'dave')
    upload_key_packages(dave, dave_dev['device_id'], ['d1'])
    devices = {name: sql('SELECT d.id FROM devices d JOIN users u ON u.id = d.user_id WHERE u.username = %s', (name,))[0][0]
               for name in ('alice', 'bob')}
    request_and_approve(mallory, dave, chat, dave_dev['device_id'], epoch=2,
                        voters=[(alice, devices['alice']), (bob, devices['bob'])])
    commit = sql("SELECT max(id) FROM mls_messages WHERE kind = 'commit'")[0][0]
    assert dave.get(f"/api/e2ee/chats/{chat['id']}/messages").status_code == 200
    assert undo(alice, chat, 2).status_code == 200
    assert dave.get(f"/api/e2ee/chats/{chat['id']}/messages").status_code == 404
    assert sql('SELECT count(*) FROM welcomes WHERE commit_id >= %s', (commit,)) == [(0,)]
    assert bob.get(f"/api/e2ee/chats/{chat['id']}/messages").status_code == 200


def test_one_account_can_store_only_so_much_a_day_and_never_locks_the_owner_out(monkeypatch):
    alice, bob, mallory, mallory_id, chat = group_of_three()
    reset_rate_limits()
    monkeypatch.setattr(e2ee, 'MAX_STORED_BYTES_PER_DAY', 3000)
    big = commit_blob(chat['id'], 2, b'x' * 1500)
    url = f"/api/e2ee/chats/{chat['id']}"
    assert mallory.post(f'{url}/commits', json={'epoch': 2, 'commit': big}).status_code == 200
    full = mallory.post(f'{url}/commits', json={'epoch': 3, 'commit': commit_blob(chat['id'], 3, b'x' * 1500)})
    assert full.status_code == 429 and 'day' in full.get_json()['error']
    assert mallory.post(f'{url}/messages', json={'epoch': 3, 'data': app_blob(chat['id'], 3)}).status_code == 429
    assert post_commit(alice, chat, 3, remove_user_ids=[mallory_id]).status_code == 200


def test_the_owner_cannot_undo_a_healthy_chat():
    alice, bob, _, _, chat = group_of_three()
    url = f"/api/e2ee/chats/{chat['id']}/messages"
    alice.post(url, json={'epoch': 2, 'data': app_blob(chat['id'], 2)})
    before = sql('SELECT count(*) FROM mls_messages')
    for epoch in (0, 1):
        assert undo(alice, chat, epoch).status_code == 409
    assert sql('SELECT count(*) FROM mls_messages') == before


def test_deleting_ones_own_messages_first_does_not_open_a_way_around():
    alice, bob, _, _, chat = group_of_three()
    post_commit(bob, chat, 2)
    url = f"/api/e2ee/chats/{chat['id']}/messages"
    mine = alice.post(url, json={'epoch': 3, 'data': app_blob(chat['id'], 3)}).get_json()['id']
    assert undo(alice, chat, 2).status_code == 409
    assert alice.post(f'{url}/{mine}/delete').status_code == 200
    assert undo(alice, chat, 2).status_code == 409


def test_an_owner_whose_way_back_in_got_no_answer_can_still_repair():
    alice, _, mallory, mallory_id, chat = group_of_three()
    post_commit(mallory, chat, 2)
    laptop = device(alice, 'alice-laptop')
    r = alice.post(f"/api/e2ee/chats/{chat['id']}/commits", json={
        'epoch': 3, 'commit': public_commit(chat['id'], 3), 'external': True, 'device_id': laptop['device_id']})
    assert r.status_code == 200, r.get_json()
    assert undo(alice, chat, 2).get_json()['sender_user_id'] == mallory_id


def test_the_migration_counts_the_owners_epochs_like_the_server_does():
    alice, _, _, _, chat = group_of_three()
    url = f"/api/e2ee/chats/{chat['id']}/commits"
    laptop = device(alice, 'alice-laptop')
    assert alice.post(url, json={'epoch': 2, 'commit': public_commit(chat['id'], 2), 'external': True,
                                 'device_id': laptop['device_id']}).status_code == 200
    # Rows no released server would store, but a script that runs at start-up must not stop on one
    for data in ('AAAA', 'x', '', 'not base64!'):
        sql('''INSERT INTO mls_messages (chat_id, epoch, kind, data, sender_user_id)
               SELECT chat_id, 0, 'application', %s, user1_id FROM chats''', (data,))
    sql("DELETE FROM mls_messages WHERE kind = 'commit' AND epoch = 0")
    sql('''INSERT INTO mls_messages (chat_id, epoch, kind, data, sender_user_id)
           SELECT chat_id, 0, 'commit', 'AAAA', user1_id FROM chats''')
    live = sql('SELECT owner_epoch FROM chats')
    script = (Path(__file__).parent.parent / 'migrations/028_repair_and_limits.sql').read_text()
    sql('UPDATE chats SET owner_epoch = 0')
    sql(script[script.index('UPDATE chats c'):script.index('-- Who a commit let in')])
    assert sql('SELECT owner_epoch FROM chats') == live == [(2,)]


def test_undoing_forgets_approvals_given_since():
    alice, bob, mallory, _, chat = group_of_three()
    dave, _ = register('dave')
    device(dave, 'dave')
    post_commit(mallory, chat, 2)
    dave.post('/api/chats/join', data={'chat_code': chat['join_code']})
    url = f"/api/e2ee/chats/{chat['id']}/join-requests"
    request = bob.get(url).get_json()['requests'][0]
    bob_dev = sql("SELECT d.id FROM devices d JOIN users u ON u.id = d.user_id WHERE u.username = 'bob'")[0][0]
    r = bob.post(f"{url}/{request['id']}/approve", json={'device_id': bob_dev, 'signature': FAKE_SIGNATURE, 'epoch': 3})
    assert r.status_code == 200, r.get_json()
    undo(alice, chat, 2)
    assert sql('SELECT count(*) FROM join_request_approvals') == [(0,)]


def test_a_huge_cost_is_refused_not_an_error():
    from security import is_rate_limited
    assert [is_rate_limited('big', 10, 60, cost=2 ** 40) for _ in range(3)] == [True] * 3
