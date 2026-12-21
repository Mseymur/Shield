"""Account erasure, disappearing-message expiry and delete-for-everyone on the server side. The server only holds
ciphertext; these tests check it forgets the right rows (and never a commit, which every member still needs)."""
import psycopg2

import Chat
from conftest import TEST_DB
from migrate import housekeeping
from test_e2ee import app_blob, commit_blob, request_and_approve, setup_pair
from test_security import AUTH, code_for, register

DAY = 86400


def user_id(client):
    return client.get('/api/check-auth').get_json()['user_id']


def post_app(client, chat_id, epoch, **extra):
    r = client.post(f'/api/e2ee/chats/{chat_id}/messages', json={'epoch': epoch, 'data': app_blob(chat_id, epoch), **extra})
    assert r.status_code == 200, r.get_json()
    return r.get_json()['id']


def server_rows(chat_id):
    conn = psycopg2.connect(TEST_DB)
    cur = conn.cursor()
    cur.execute('SELECT id, kind, sender_user_id FROM mls_messages WHERE chat_id = %s ORDER BY id', (chat_id,))
    rows = cur.fetchall()
    conn.close()
    return rows


def sql(statement, params=()):
    conn = psycopg2.connect(TEST_DB)
    conn.cursor().execute(statement, params)
    conn.commit()
    conn.close()


def joined_pair():
    alice, bob, alice_dev, bob_dev, chat = setup_pair()
    request_and_approve(alice, bob, chat, bob_dev['device_id'], epoch=0)
    return alice, bob, chat


def delete_account(client, secret):
    r = client.post('/api/delete-account', data={'auth': AUTH, 'totp_code': code_for(secret, 1)})
    assert r.status_code == 200, r.get_json()


def test_deleting_an_account_erases_its_messages_from_other_peoples_chats_but_keeps_commits():
    alice, _ = register('alice')
    bob, bob_secret = register('bob')
    from test_e2ee import device, e2ee_chat, upload_key_packages
    device(alice, 'alice')
    bob_dev = device(bob, 'bob')
    upload_key_packages(bob, bob_dev['device_id'], ['bob-kp1'])
    chat = e2ee_chat(alice)
    request_and_approve(alice, bob, chat, bob_dev['device_id'], epoch=0)
    bob_id = user_id(bob)

    bob_message = post_app(bob, chat['id'], 1)
    alice_message = post_app(alice, chat['id'], 1)
    r = bob.post(f"/api/e2ee/chats/{chat['id']}/commits", json={'epoch': 1, 'commit': commit_blob(chat['id'], 1)})
    assert r.status_code == 200, r.get_json()

    delete_account(bob, bob_secret)

    listed = alice.get(f"/api/e2ee/chats/{chat['id']}/messages").get_json()
    ids = [m['id'] for m in listed['messages']]
    assert bob_message not in ids and alice_message in ids
    assert [m['kind'] for m in listed['messages']].count('commit') == 2  # the epoch chain stays intact
    assert listed['erased_user_ids'] == [bob_id]  # every member's device purges its local copies
    assert all(sender != bob_id for _, _, sender in server_rows(chat['id']))  # no row names them any more


def test_messages_record_their_sender_for_erasure():
    alice, bob, chat = joined_pair()
    post_app(bob, chat['id'], 1)
    assert server_rows(chat['id'])[-1][2] == user_id(bob)


def test_disappearing_messages_expire_on_the_server_too():
    alice, bob, chat = joined_pair()
    kept = post_app(alice, chat['id'], 1)
    expiring = post_app(bob, chat['id'], 1, ttl=DAY)
    sql("UPDATE mls_messages SET expires_at = now() - interval '1 second' WHERE id = %s", (expiring,))
    housekeeping()
    ids = [m['id'] for m in alice.get(f"/api/e2ee/chats/{chat['id']}/messages").get_json()['messages']]
    assert kept in ids and expiring not in ids


def test_message_lifetime_is_validated():
    alice, bob, chat = joined_pair()
    for ttl in ('1 day', -1, 0, 10, 366 * DAY, True):
        r = alice.post(f"/api/e2ee/chats/{chat['id']}/messages",
                       json={'epoch': 1, 'data': app_blob(chat['id'], 1), 'ttl': ttl})
        assert r.status_code == 400, ttl


def test_only_the_author_removes_the_server_copy():
    alice, bob, chat = joined_pair()
    carol, _ = register('carol')
    first = post_app(bob, chat['id'], 1)
    second = post_app(bob, chat['id'], 1)
    url = f"/api/e2ee/chats/{chat['id']}/messages"
    assert carol.post(f'{url}/{first}/delete').status_code == 404  # not a member
    assert bob.post(f'{url}/{first}/delete').status_code == 200  # the author
    # The owner moderates with a visible, encrypted instruction only; never by silently removing ciphertext
    assert alice.post(f'{url}/{second}/delete').status_code == 403
    commit_id = next(row_id for row_id, kind, _ in server_rows(chat['id']) if kind == 'commit')
    assert bob.post(f'{url}/{commit_id}/delete').status_code == 404  # commits can never be deleted
    ids = [m['id'] for m in alice.get(url).get_json()['messages']]
    assert first not in ids and second in ids


def test_members_cannot_delete_each_others_messages():
    alice, bob, chat = joined_pair()
    alices = post_app(alice, chat['id'], 1)
    assert bob.post(f"/api/e2ee/chats/{chat['id']}/messages/{alices}/delete").status_code == 403


def test_scheduled_housekeeping_needs_the_cron_secret(monkeypatch):
    client = Chat.app.test_client()
    monkeypatch.delenv('CRON_SECRET', raising=False)
    assert client.get('/api/internal/housekeeping').status_code == 503
    monkeypatch.setenv('CRON_SECRET', 's3cret-value-for-tests')
    assert client.get('/api/internal/housekeeping').status_code == 401
    assert client.get('/api/internal/housekeeping', headers={'Authorization': 'Bearer wrong'}).status_code == 401
    r = client.get('/api/internal/housekeeping', headers={'Authorization': 'Bearer s3cret-value-for-tests'})
    assert r.status_code == 200
