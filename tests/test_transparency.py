"""'What Shield stores about you': every row tied to the account, with secrets reduced to what they are. And the
identicon pattern a person picks from their own six."""
import json

import psycopg2
import pytest

from conftest import TEST_DB
from test_e2ee import device, e2ee_chat, setup_pair, request_and_approve
from test_passkeys import add_passkey
from test_security import register

URL = '/api/account/stored'


@pytest.fixture(autouse=True)
def passkey_config(monkeypatch):
    import passkeys
    monkeypatch.setattr(passkeys, 'RP_ID', 'localhost')
    monkeypatch.setattr(passkeys, 'ORIGIN', 'http://localhost:3000')


def test_lists_what_is_stored_without_any_secret():
    alice, secret = register('alice')
    add_passkey(alice, secret, name='Laptop')
    device(alice, 'alice')
    chat = e2ee_chat(alice)
    stored = alice.get(URL).get_json()

    assert stored['account']['username'] == 'alice'
    assert stored['account']['password'] == {'algorithm': 'scrypt'}
    assert stored['account']['two_factor']['enabled'] is True
    assert [p['name'] for p in stored['passkeys']] == ['Laptop']
    assert len(stored['passkeys'][0]['credential']) == 8
    assert len(stored['devices']) == 1 and len(stored['devices'][0]['key_fingerprint']) == 16
    assert stored['sessions'][0]['this_device'] is True
    assert [c['id'] for c in stored['chats']] == [chat['id']] and stored['chats'][0]['role'] == 'owner'
    assert stored['login_history'][0]['ip_address']
    assert stored['retention']['login_history_days'] == 30

    text = json.dumps(stored)
    conn = psycopg2.connect(TEST_DB)
    cur = conn.cursor()
    cur.execute("SELECT password, totp_secret, webauthn_handle FROM users WHERE username = 'alice'")
    secrets = list(cur.fetchone())
    cur.execute('SELECT id FROM sessions')
    secrets += [row[0] for row in cur.fetchall()]
    cur.execute('SELECT credential_id, public_key FROM passkeys')
    secrets += list(cur.fetchone())
    cur.execute('SELECT signature_key FROM devices')
    secrets += [row[0] for row in cur.fetchall()]
    conn.close()
    for value in secrets:
        assert value and value not in text, 'a stored secret or full key leaked into the export'


def test_counts_and_other_people_stay_out():
    alice, bob, _, bob_dev, chat = setup_pair()
    request_and_approve(alice, bob, chat, bob_dev['device_id'], epoch=0)
    stored = bob.get(URL).get_json()
    assert stored['chats'][0]['role'] == 'member'
    assert stored['counts']['key_packages'] == 1  # bob uploaded two; one was used to add him
    assert 'alice' not in json.dumps(stored['chats'])  # members of a chat are other people's data
    assert alice.get(URL).get_json()['account']['username'] == 'alice'


def test_signed_out_gets_nothing():
    import Chat
    assert Chat.app.test_client().get(URL).status_code == 401


def test_pattern_choice_is_one_of_six_and_changes_rarely():
    alice, _ = register('alice')
    assert alice.get(URL).get_json()['account']['pattern_variant'] == 0
    for bad in (6, -1, '2', None, True, 2.0):
        assert alice.post('/api/account/pattern', json={'variant': bad}).status_code == 400, bad
    assert alice.post('/api/account/pattern', json={'variant': 3}).status_code == 200
    assert alice.post('/api/account/pattern', json={'variant': 4}).status_code == 429  # once a day
    assert alice.get(URL).get_json()['account']['pattern_variant'] == 3


def test_others_see_the_pattern_choice_where_members_and_requests_are_listed():
    alice, bob, _, _, chat = setup_pair()
    assert bob.post('/api/account/pattern', json={'variant': 5}).status_code == 200
    bob.post('/api/chats/join', data={'chat_code': chat['join_code']})
    requests = alice.get(f"/api/e2ee/chats/{chat['id']}/join-requests").get_json()['requests']
    assert requests[0]['pattern_variant'] == 5
    members = alice.get(f"/api/chats/{chat['id']}").get_json()['chat']['members']
    assert {m['username']: m['pattern_variant'] for m in members}['alice'] == 0
