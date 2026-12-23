"""The app loads something only when its mark here changed: a mark must move with everything its screen shows, and stay
still for what this viewer may not know."""
import pulse as pulse_module
from conftest import sql
from test_contacts import befriend, direct_message
from test_contacts import user_id as id_of
from test_e2ee import app_blob, commit_blob, device, request_and_approve, setup_pair
from test_removal_votes import group_of_four, start, vote, votes
from test_safety import block
from test_security import register


def pulse(client, chat, device_id=0):
    r = client.get(f"/api/pulse?device={device_id}&chat={chat['id']}")
    assert r.status_code == 200, r.get_json()
    return r.get_json()


def changed(before, after):
    return {topic for topic in before if before[topic] != after[topic]}


def test_nothing_new_changes_no_mark_and_a_message_moves_only_messages_and_the_list():
    chat, people = group_of_four()
    bob, alice = people['bob'][0], people['alice'][0]
    before = pulse(bob, chat)
    assert pulse(bob, chat) == before
    alice.post(f"/api/e2ee/chats/{chat['id']}/messages", json={'epoch': 3, 'data': app_blob(chat['id'], 3)})
    assert changed(before, pulse(bob, chat)) == {'list', 'messages'}


def test_the_room_mark_moves_with_requests_approvals_commits_settings_and_welcomes():
    alice, bob, _, bob_dev, chat = setup_pair()
    url = f"/api/e2ee/chats/{chat['id']}"
    seen = pulse(alice, chat)

    def moved(client=alice, dev=0):
        nonlocal seen
        before, seen = seen, pulse(client, chat, dev)
        return 'room' in changed(before, seen)

    bob.post('/api/chats/join', data={'chat_code': chat['join_code']})
    assert moved()
    alice.put(f'{url}/group-info', json={'epoch': 0, 'group_info': 'AAEABA=='})
    assert moved()
    alice.post(f'{url}/commits', json={'epoch': 0, 'commit': commit_blob(chat['id'], 0)})
    assert moved()
    assert not moved()


def test_a_waiting_device_sees_its_request_answered():
    alice, bob, _, bob_dev, chat = setup_pair()
    bob.post('/api/chats/join', data={'chat_code': chat['join_code']})
    waiting = pulse(bob, chat, bob_dev['device_id'])
    assert (waiting['room'], waiting['messages']) == ('none', 0)
    request = alice.get(f"/api/e2ee/chats/{chat['id']}/join-requests").get_json()['requests'][0]
    alice.delete(f"/api/e2ee/chats/{chat['id']}/join-requests/{request['id']}")
    assert changed(waiting, pulse(bob, chat, bob_dev['device_id'])) == {'list'}


def test_an_outsider_learns_nothing_from_the_marks_of_a_chat():
    chat, people = group_of_four()
    outsider, _ = register('mallory')
    before = pulse(outsider, chat)
    people['alice'][0].post(f"/api/e2ee/chats/{chat['id']}/commits", json={'epoch': 3, 'commit': commit_blob(chat['id'], 3)})
    assert pulse(outsider, chat) == before == {**before, 'room': 'none', 'messages': 0}


def test_a_vote_moves_the_voters_marks_but_never_its_targets():
    chat, people = group_of_four()
    bob, dave = people['bob'][0], people['dave'][0]
    bobs, daves = pulse(bob, chat), pulse(dave, chat)
    assert start(people, chat, 'carol', 'dave').status_code == 201
    vote_id = votes(people, chat, 'bob')[0]['vote']['id']
    after_start = pulse(bob, chat)
    assert changed(bobs, after_start) == {'room'}
    assert vote(people, chat, 'bob', vote_id).status_code == 200
    assert changed(after_start, pulse(bob, chat)) == {'room'}
    assert pulse(dave, chat) == daves


def test_a_message_held_back_by_a_block_moves_nothing_for_the_blocker():
    alice, _ = register('alice')
    bob, _ = register('bob')
    chat = befriend(alice, bob)['chat']  # bob redeems, so he owns it
    sql('UPDATE chats SET mls_epoch = 1 WHERE chat_id = %s', (chat['id'],))
    block(alice, id_of(bob))
    alices, bobs = pulse(alice, chat), pulse(bob, chat)
    data = direct_message(chat['id'], id_of(bob), id_of(alice), 1, 1)
    assert bob.post(f"/api/e2ee/chats/{chat['id']}/messages", json={'epoch': 1, 'data': data}).status_code == 200
    assert pulse(alice, chat) == alices
    assert changed(bobs, pulse(bob, chat)) == {'list', 'messages'}


def test_a_request_from_someone_blocked_moves_nothing_for_the_blocker():
    alice, bob, _, _, chat = setup_pair()
    carol, _ = register('carol')
    device(carol, 'carol')
    before = pulse(alice, chat)
    block(alice, id_of(carol))
    bob.post('/api/chats/join', data={'chat_code': chat['join_code']})
    after = pulse(alice, chat)
    assert 'room' in changed(before, after)
    carol.post('/api/chats/join', data={'chat_code': chat['join_code']})
    assert pulse(alice, chat) == after


def test_one_request_opens_one_connection(monkeypatch):
    import psycopg2
    alice, _, _, _, chat = setup_pair()
    opened, connect = [], psycopg2.connect
    monkeypatch.setattr(psycopg2, 'connect', lambda *a, **k: opened.append(connect(*a, **k)) or opened[-1])
    pulse(alice, chat)
    assert len(opened) == 1
    assert opened[0].closed


def test_members_of_a_community_notice_the_owners_new_device_asking_to_join():
    alice, bob, _, bob_dev, chat = setup_pair()
    request_and_approve(alice, bob, chat, bob_dev['device_id'], epoch=0)
    sql("UPDATE chats SET kind = 'community' WHERE chat_id = %s", (chat['id'],))
    before = pulse(bob, chat)
    sql('''INSERT INTO join_requests (chat_id, device_id) SELECT %s, id FROM devices WHERE user_id = %s LIMIT 1''',
        (chat['id'], id_of(alice)))
    assert changed(before, pulse(bob, chat)) == {'room'}


def test_one_account_cannot_hammer_the_question_and_others_are_not_affected(monkeypatch):
    monkeypatch.setattr(pulse_module, 'MAX_PER_MINUTE', 3)
    alice, _ = register('alice')
    bob, _ = register('bob')
    assert [alice.get('/api/pulse').status_code for _ in range(4)] == [200, 200, 200, 429]
    assert bob.get('/api/pulse').status_code == 200
