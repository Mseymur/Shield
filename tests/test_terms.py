"""Terms acceptance (terms.py): people agree at sign-up, and again whenever TERMS_VERSION changes. Until they do,
the API answers 428, except what's needed to read the Terms, accept them, sign out or delete the account."""
import psycopg2

import Chat
import terms
from conftest import TEST_DB
from test_security import AUTH, SALT, code_for, register


def sql(query, args=()):
    conn = psycopg2.connect(TEST_DB)
    cur = conn.cursor()
    cur.execute(query, args)
    rows = cur.fetchall() if cur.description else None
    conn.commit()
    conn.close()
    return rows


def signup(fields):
    return Chat.app.test_client().post('/signup', data={'username': 'zoe', 'auth': AUTH,
                                                         'salt': SALT, **fields})


def test_sign_up_needs_the_current_terms_accepted():
    for fields in ({}, {'accept_terms': '1'}, {'terms_version': terms.TERMS_VERSION}, {'accept_terms': '0',
                   'terms_version': terms.TERMS_VERSION}, {'accept_terms': '1', 'terms_version': '2000-01-01'}):
        r = signup(fields)
        assert r.status_code == 400 and r.get_json()['error'] == terms.ACCEPT_TERMS, fields
    assert sql("SELECT count(*) FROM temporary_registrations WHERE username = 'zoe'") == [(0,)]


def test_a_new_account_records_which_terms_it_accepted_and_when():
    client, _ = register('alice')  # accepts the current Terms at sign-up
    assert sql("SELECT terms_version, terms_accepted_at IS NOT NULL FROM users WHERE username = 'alice'") == \
        [(terms.TERMS_VERSION, True)]
    auth = client.get('/api/check-auth').get_json()
    assert auth['terms_required'] is False and auth['terms_version'] == terms.TERMS_VERSION
    stored = client.get('/api/account/stored').get_json()['account']['terms']
    assert stored['version'] == terms.TERMS_VERSION and stored['accepted_at']


def test_new_terms_hold_everything_but_reading_accepting_leaving_and_deleting(monkeypatch):
    client, secret = register('alice')
    monkeypatch.setattr(terms, 'TERMS_VERSION', '2099-01-01')
    auth = client.get('/api/check-auth').get_json()
    assert auth['terms_required'] is True and auth['terms_version'] == '2099-01-01'
    r = client.get('/api/chats')
    assert r.status_code == 428 and r.get_json()['code'] == 'terms_required'
    assert client.get('/api/client-policy').status_code == 200
    # Accepting an older version doesn't count; the current one lifts the hold
    assert client.post('/api/account/accept-terms', json={'terms_version': '2026-01-01'}).status_code == 400
    r = client.post('/api/account/accept-terms', json={'terms_version': '2099-01-01'})
    assert r.status_code == 200 and r.get_json()['terms_version'] == '2099-01-01'
    assert client.get('/api/chats').status_code == 200
    assert client.get('/api/check-auth').get_json()['terms_required'] is False


def test_people_can_leave_without_accepting(monkeypatch):
    client, secret = register('alice')
    monkeypatch.setattr(terms, 'TERMS_VERSION', '2099-01-01')
    assert client.post('/logout').status_code == 200
    # Signing in again works; only then is the hold applied
    r = client.post('/login', data={'username': 'alice', 'auth': AUTH, 'totp_code': code_for(secret, 1)})
    assert r.status_code == 200, r.get_json()
    assert client.get('/api/chats').status_code == 428
    r = client.post('/api/delete-account', data={'auth': AUTH, 'totp_code': code_for(secret, 2)})
    assert r.status_code != 428


def test_signed_out_requests_are_not_held(monkeypatch):
    monkeypatch.setattr(terms, 'TERMS_VERSION', '2099-01-01')
    assert Chat.app.test_client().get('/api/chats').status_code == 401
