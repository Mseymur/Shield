"""Safety settings: blocking people, app lock, and erasing an account left unused (see safety.py)."""
import re
from datetime import datetime, timedelta

import psycopg2
import pytest

import Chat
from conftest import TEST_DB
from migrate import housekeeping
from test_e2ee import device, e2ee_chat, request_and_approve, setup_pair, upload_key_packages
from test_passkeys import add_passkey, time_passes
from test_security import AUTH, NAME_CT, code_for, create_chat, older_session, register, user_id

__all__ = ['e2ee_chat']  # pytest fixture/setup imported for its side effect (keeps pyflakes quiet)

URL = '/api/safety'
LOCKED = {'error': 'Shield is locked.'}
UNLOCK_PATHS = {'/api/check-auth', '/logout', '/api/safety/unlock', '/api/client-policy',  # the update check carries no account data
                '/api/auth/params'}  # public anyway; a device unlocking with its password derives auth from it


def sql(statement, params=()):
    conn = psycopg2.connect(TEST_DB)
    cur = conn.cursor()
    cur.execute(statement, params)
    rows = cur.fetchall() if cur.description else None
    conn.commit()
    conn.close()
    return rows


def block(client, other_id):
    return client.post(f'{URL}/blocks', json={'user_id': other_id})


def lock(client):
    r = client.post(f'{URL}/lock')
    assert r.status_code == 200, r.get_json()


def last_active(username):
    return sql('SELECT last_active_at FROM users WHERE username = %s', (username,))[0][0]


def go_back(username, interval):
    sql(f"UPDATE users SET last_active_at = now() - interval '{interval}' WHERE username = %s", (username,))


# ---- blocking ----

def test_a_blocked_joiner_gets_exactly_the_invalid_code_answer():
    alice, _ = register('alice')
    bob, _ = register('bob')
    chat = create_chat(alice, is_group=True)
    wrong_code = f"{chat['id']}-not-the-token"
    assert bob.post('/api/chats/preview', data={'chat_code': chat['join_code']}).status_code == 200

    assert block(alice, user_id(bob)).status_code == 200
    for path in ('/api/chats/preview', '/api/chats/join'):
        blocked = bob.post(path, data={'chat_code': chat['join_code']})
        invalid = bob.post(path, data={'chat_code': wrong_code})
        assert (blocked.status_code, blocked.get_json()) == (invalid.status_code, invalid.get_json())
        assert blocked.status_code == 404


def test_a_blocked_member_still_sees_where_the_current_code_leads():
    alice, bob = register('alice')[0], register('bob')[0]
    chat = alice.post('/api/chats/create', data={'name_ct': NAME_CT, 'is_group': '1', 'e2ee': '1'}).get_json()['chat']
    sql("INSERT INTO chat_members (chat_id, user_id, joined_at) VALUES (%s, %s, now()::text)", (chat['id'], user_id(bob)))
    ask = lambda: [(r.status_code, r.get_json()) for r in (
        bob.post(path, data={'chat_code': chat['join_code']}) for path in ('/api/chats/preview', '/api/chats/join'))]
    before = ask()
    assert block(alice, user_id(bob)).status_code == 200
    assert ask() == before


def test_blocking_works_one_way_only():
    alice, _ = register('alice')
    bob, _ = register('bob')
    bobs_chat = create_chat(bob, is_group=True)
    assert block(alice, user_id(bob)).status_code == 200
    # alice blocked bob, not the reverse: she can still look at bob's chat
    assert alice.post('/api/chats/preview', data={'chat_code': bobs_chat['join_code']}).status_code == 200


def test_join_requests_from_blocked_people_are_hidden():
    alice, bob, _, bob_dev, chat = setup_pair()
    carol, _ = register('carol')
    carol_dev = device(carol, 'carol')
    upload_key_packages(carol, carol_dev['device_id'], ['carol-kp1'])
    request_and_approve(alice, carol, chat, carol_dev['device_id'], epoch=0)
    assert bob.post('/api/chats/join', data={'chat_code': chat['join_code']}).status_code == 200
    url = f"/api/e2ee/chats/{chat['id']}/join-requests"
    assert [r['username'] for r in carol.get(url).get_json()['requests']] == ['bob']

    assert block(carol, user_id(bob)).status_code == 200
    assert carol.get(url).get_json()['requests'] == []  # hidden from carol, who blocked him
    assert [r['username'] for r in alice.get(url).get_json()['requests']] == ['bob']  # alice didn't

    # The owner blocking him also withdraws his pending requests to her chats, so no member can let him in
    assert block(alice, user_id(bob)).status_code == 200
    assert alice.get(url).get_json()['requests'] == []
    assert sql('SELECT COUNT(*) FROM join_requests WHERE device_id = %s', (bob_dev['device_id'],))[0][0] == 0


def test_block_list_validation_and_privacy():
    alice, _ = register('alice')
    bob, _ = register('bob')
    bob_id = user_id(bob)
    assert block(alice, user_id(alice)).status_code == 400
    assert block(alice, 999999).status_code == 404
    for junk in ('2', True, None, 1.5, [bob_id], -1):
        assert block(alice, junk).status_code == 400, junk
    assert alice.post(f'{URL}/blocks', data={'user_id': bob_id}).status_code == 400  # JSON only

    assert block(alice, bob_id).status_code == 200
    assert block(alice, bob_id).status_code == 200  # idempotent
    listed = alice.get(f'{URL}/blocks').get_json()['blocks']
    assert [(b['user_id'], b['username']) for b in listed] == [(bob_id, 'bob')]
    assert listed[0]['created_at']
    assert bob.get(f'{URL}/blocks').get_json()['blocks'] == []  # nobody learns who blocked them
    assert Chat.app.test_client().get(f'{URL}/blocks').status_code == 401


def test_unblock():
    alice, _ = register('alice')
    bob, _ = register('bob')
    chat = create_chat(alice, is_group=True)
    bob_id = user_id(bob)
    block(alice, bob_id)
    assert alice.post(f'{URL}/blocks/{bob_id}/delete').status_code == 200
    assert alice.post(f'{URL}/blocks/{bob_id}/delete').status_code == 200  # idempotent
    assert alice.get(f'{URL}/blocks').get_json()['blocks'] == []
    assert bob.post('/api/chats/preview', data={'chat_code': chat['join_code']}).status_code == 200


def test_block_writes_are_rate_limited():
    alice, _ = register('alice')
    bob, _ = register('bob')
    statuses = [alice.post(f'{URL}/blocks/{user_id(bob)}/delete').status_code for _ in range(61)]
    assert statuses[-1] == 429


# ---- app lock ----

def _url_for(rule):
    return re.sub(r'<(?:\w+:)?(\w+)>', lambda m: '1' if 'int:' in m.group(0) else 'x', rule.rule)


def test_every_endpoint_but_unlock_answers_423_while_locked():
    alice, secret = register('alice')
    lock(alice)
    checked = 0
    for rule in Chat.app.url_map.iter_rules():
        if rule.endpoint == 'static' or rule.rule in UNLOCK_PATHS:
            continue
        for method in rule.methods & {'GET', 'POST', 'DELETE', 'PUT', 'PATCH'}:
            r = alice.open(_url_for(rule), method=method)
            assert (r.status_code, r.get_json()) == (423, LOCKED), (method, rule.rule)
            checked += 1
    assert checked > 40

    state = alice.get('/api/check-auth').get_json()
    assert state['authenticated'] is True and state['locked'] is True
    assert alice.post(f'{URL}/unlock', json={'totp_code': code_for(secret, 1)}).status_code == 200
    assert alice.get('/api/check-auth').get_json()['locked'] is False
    assert alice.get('/api/chats').status_code == 200
    lock(alice)
    assert alice.post('/logout').status_code == 200
    assert alice.get('/api/check-auth').get_json()['authenticated'] is False


def test_locking_affects_only_this_session():
    alice, _ = register('alice')
    other = older_session('alice')
    lock(alice)
    assert alice.get('/api/chats').status_code == 423
    assert other.get('/api/chats').status_code == 200
    assert Chat.app.test_client().post(f'{URL}/lock').status_code == 401


def test_totp_unlock_cannot_be_replayed():
    alice, secret = register('alice')
    code = code_for(secret, 1)
    lock(alice)
    assert alice.post(f'{URL}/unlock', json={'totp_code': code}).status_code == 200
    lock(alice)
    r = alice.post(f'{URL}/unlock', json={'totp_code': code})
    assert r.status_code == 400  # not 401: the client signs out on 401
    assert alice.get('/api/chats').status_code == 423
    for junk in ({}, {'totp_code': 123456}, {'totp_code': 'abcdef'}):
        assert alice.post(f'{URL}/unlock', json=junk).status_code == 400


def test_five_failed_unlocks_sign_out():
    alice, _ = register('alice')
    lock(alice)
    statuses = [alice.post(f'{URL}/unlock', json={'totp_code': '000000'}).status_code for _ in range(5)]
    assert statuses == [400, 400, 400, 400, 401]
    assert alice.get('/api/check-auth').get_json()['authenticated'] is False
    assert sql("SELECT COUNT(*) FROM sessions")[0][0] == 0


def test_a_successful_unlock_resets_the_failure_count():
    alice, secret = register('alice')
    lock(alice)
    for _ in range(4):
        alice.post(f'{URL}/unlock', json={'totp_code': '000000'})
    assert alice.post(f'{URL}/unlock', json={'totp_code': code_for(secret, 1)}).status_code == 200
    lock(alice)
    assert alice.post(f'{URL}/unlock', json={'totp_code': '000000'}).status_code == 400
    assert alice.get('/api/check-auth').get_json()['authenticated'] is True


# ---- settings ----

def test_settings_defaults_and_round_trip():
    alice, _ = register('alice')
    settings = alice.get(f'{URL}/settings').get_json()
    assert settings['autolock_minutes'] == 5 and settings['inactive_delete_days'] is None  # auto-lock on by default
    assert settings['erase_after'] is None

    r = alice.post(f'{URL}/settings', json={'autolock_minutes': 5})
    assert r.status_code == 200, r.get_json()
    r = alice.post(f'{URL}/settings', json={'inactive_delete_days': 90})
    settings = r.get_json()
    assert settings['autolock_minutes'] == 5 and settings['inactive_delete_days'] == 90
    erase_after = datetime.fromisoformat(settings['erase_after'])
    assert timedelta(days=89) < erase_after - datetime.now() < timedelta(days=91)

    r = alice.post(f'{URL}/settings', json={'autolock_minutes': None, 'inactive_delete_days': None})
    assert r.get_json()['autolock_minutes'] is None and r.get_json()['inactive_delete_days'] is None


def test_settings_accept_only_the_listed_values():
    alice, _ = register('alice')
    for value in (0, 2, 30, -5, '5', 5.0, True, [5], {'m': 5}):
        assert alice.post(f'{URL}/settings', json={'autolock_minutes': value}).status_code == 400, value
    for value in (1, 7, 29, 60, 730, '30', True, 30.0):
        assert alice.post(f'{URL}/settings', json={'inactive_delete_days': value}).status_code == 400, value
    assert alice.post(f'{URL}/settings', json={}).status_code == 400
    assert alice.post(f'{URL}/settings', json={'is_admin': True}).status_code == 400
    assert alice.post(f'{URL}/settings', data={'autolock_minutes': '5'}).status_code == 400
    # A bad value never half-applies a good one sent with it
    assert alice.post(f'{URL}/settings', json={'autolock_minutes': 5, 'inactive_delete_days': 7}).status_code == 400
    assert alice.get(f'{URL}/settings').get_json()['autolock_minutes'] == 5
    for minutes in (1, 5, 15, 60):
        assert alice.post(f'{URL}/settings', json={'autolock_minutes': minutes}).status_code == 200
    for days in (30, 90, 180, 365):
        assert alice.post(f'{URL}/settings', json={'inactive_delete_days': days}).status_code == 200


# ---- last active and erasing unused accounts ----

def test_last_active_is_written_at_most_once_a_day():
    alice, secret = register('alice')
    go_back('alice', '2 hours')
    before = last_active('alice')
    alice.get('/api/chats')
    assert last_active('alice') == before  # throttled

    go_back('alice', '2 days')
    alice.get('/api/chats')
    assert datetime.now() - last_active('alice') < timedelta(minutes=5)

    go_back('alice', '2 days')
    time_passes('alice')
    r = Chat.app.test_client().post('/login', data={'username': 'alice', 'auth': AUTH,
                                                    'totp_code': code_for(secret)})
    assert r.status_code == 200
    assert datetime.now() - last_active('alice') < timedelta(minutes=5)


@pytest.fixture
def passkeys_on(monkeypatch):
    import passkeys
    monkeypatch.setattr(passkeys, 'RP_ID', 'localhost')
    monkeypatch.setattr(passkeys, 'ORIGIN', 'http://localhost:3000')


def test_passkey_sign_in_counts_as_activity(passkeys_on):
    alice, secret = register('alice')
    authenticator = add_passkey(alice, secret)
    go_back('alice', '2 days')
    client = Chat.app.test_client()
    options = client.post('/api/passkeys/login/options').get_json()['options']
    r = client.post('/api/passkeys/login/verify', json={'credential': authenticator.assert_(options)})
    assert r.status_code == 200
    assert datetime.now() - last_active('alice') < timedelta(minutes=5)


def test_a_locked_session_is_not_activity():
    alice, _ = register('alice')
    lock(alice)
    go_back('alice', '2 days')
    before = last_active('alice')
    alice.get('/api/check-auth')
    assert last_active('alice') == before


def test_housekeeping_erases_only_expired_accounts_that_opted_in():
    alice, _ = register('alice')
    bob, _ = register('bob')
    carol, _ = register('carol')
    dave, _ = register('dave')
    for client in (alice, bob):
        assert client.post(f'{URL}/settings', json={'inactive_delete_days': 30}).status_code == 200
    alice_id, carol_id = user_id(alice), user_id(carol)
    block(alice, carol_id)
    block(dave, alice_id)
    go_back('alice', '31 days')  # opted in, away too long
    go_back('bob', '10 days')  # opted in, not yet
    go_back('carol', '400 days')  # never opted in

    housekeeping()

    remaining = {row[0] for row in sql('SELECT username FROM users')}
    assert remaining == {'bob', 'carol', 'dave'}
    assert sql('SELECT COUNT(*) FROM blocks WHERE %s IN (blocker_id, blocked_id)', (alice_id,))[0][0] == 0
    assert alice.get('/api/check-auth').get_json()['authenticated'] is False


def test_housekeeping_spares_someone_who_came_back():
    alice, _ = register('alice')
    alice.post(f'{URL}/settings', json={'inactive_delete_days': 30})
    go_back('alice', '31 days')
    alice.get('/api/chats')  # came back just in time
    housekeeping()
    assert alice.get('/api/check-auth').get_json()['authenticated'] is True
