"""Account keys, server side (docs/security/account-keys.md): the server gets only `auth` (derived from the password
on the device), never the password, after an account is upgraded; it hands out sign-in parameters without revealing
whether a username exists; it stores the account's public key and sealed private key and never replaces them."""
import base64

import Chat
import terms
from conftest import sql
from test_security import code_for

PASSWORD = 'correct horse battery'  # what an old app would send: never accepted
from test_passkeys import time_passes

PARAMS = '/api/auth/params'
KEY = '/api/account/key'
AUTH = 'a1' * 32  # what a device derives from the password (64 hex)
SALT = base64.b64encode(b'sixteen-byte-sal').decode()
PUBLIC = base64.b64encode(bytes(range(32))).decode()
SEALED = base64.b64encode(bytes(60)).decode()
TERMS = {'accept_terms': '1', 'terms_version': terms.TERMS_VERSION}  # sign-up's Terms box (terms.py); ignored where it isn't checked


def params(username):
    r = Chat.app.test_client().post(PARAMS, json={'username': username})
    assert r.status_code == 200, r.get_json()
    return r.get_json()


def signup_v2(username, auth=AUTH, salt=SALT):
    client = Chat.app.test_client()
    r = client.post('/signup', data={**TERMS, 'username': username, 'auth': auth, 'salt': salt})
    assert r.status_code == 200, r.get_json()
    secret = r.get_json()['totp_secret']
    r = client.post('/api/verify-2fa', data={'totp_code': code_for(secret)})
    assert r.status_code == 200, r.get_json()
    return client, secret


def login(username, secret, **fields):
    time_passes(username)
    return Chat.app.test_client().post('/login', data={'username': username, 'totp_code': code_for(secret), **fields})


def test_sign_in_parameters_look_the_same_for_real_and_unknown_usernames():
    signup_v2('alice')
    real, unknown = params('alice'), params('nobody_here')
    assert set(real) == set(unknown) == {'version', 'salt', 'kdf'}
    assert real['version'] == unknown['version'] == 2 and real['kdf'] == unknown['kdf']
    assert len(base64.b64decode(unknown['salt'])) == len(base64.b64decode(real['salt'])) == 16
    assert real['salt'] == SALT
    assert params('nobody_here')['salt'] == unknown['salt'] != params('someone_else')['salt']  # stable, per name


def test_an_upgraded_account_signs_in_with_auth_and_never_with_the_password():
    _, secret = signup_v2('alice')
    assert login('alice', secret, auth=AUTH).status_code == 200
    assert login('alice', secret, auth='b2' * 32).status_code == 401


def test_the_server_never_takes_a_password_itself():
    """Every app since account keys sends `auth`. A request carrying the password (an old app) is refused before
    anything is checked, so the password is never hashed, logged or compared here."""
    signup_v2('alice')
    r = Chat.app.test_client().post('/signup', data={**TERMS, 'username': 'zed', 'password': PASSWORD, 'confirm-password': PASSWORD})
    assert r.status_code == 400 and 'no longer supported' in r.get_json()['error']
    time_passes('alice')
    r = Chat.app.test_client().post('/login', data={'username': 'alice', 'password': PASSWORD, 'totp_code': '000000'})
    assert r.status_code == 400 and 'no longer supported' in r.get_json()['error']


def test_auth_and_salt_are_checked_for_shape():
    client = Chat.app.test_client()
    for fields in ({'auth': 'short', 'salt': SALT}, {'auth': AUTH, 'salt': 'c2hvcnQ='}, {'auth': 'zz' * 32, 'salt': SALT}):
        assert client.post('/signup', data={**TERMS, 'username': 'carol', **fields}).status_code == 400


def test_the_account_key_is_stored_once_and_never_replaced():
    client, _ = signup_v2('alice')
    assert client.get(KEY).status_code == 404
    assert client.put(KEY, json={'public_key': PUBLIC, 'sealed': SEALED}).status_code == 200
    assert client.get(KEY).get_json() == {'public_key': PUBLIC, 'sealed': SEALED}
    other = base64.b64encode(bytes(32)).decode()
    assert client.put(KEY, json={'public_key': other, 'sealed': SEALED}).status_code == 409
    assert client.get(KEY).get_json()['public_key'] == PUBLIC
    for bad in ({'public_key': 'x', 'sealed': SEALED}, {'public_key': PUBLIC, 'sealed': 'AAAA'}, {}):
        assert signup_v2('dave')[0].put(KEY, json=bad).status_code == 400
        sql("DELETE FROM users WHERE username = 'dave'")
    assert Chat.app.test_client().get(KEY).status_code == 401


def test_changing_the_password_takes_auth_values_and_reseals_the_account_key():
    client, secret = signup_v2('alice')
    client.put(KEY, json={'public_key': PUBLIC, 'sealed': SEALED})
    new_auth, new_salt = 'c3' * 32, base64.b64encode(b'another-16-bytes').decode()
    resealed = base64.b64encode(bytes([1]) * 60).decode()
    r = client.post('/api/change-password', data={'current_auth': 'b2' * 32, 'new_auth': new_auth, 'new_salt': new_salt,
                                                  'sealed': resealed})
    assert r.status_code == 400
    r = client.post('/api/change-password', data={'current_auth': AUTH, 'new_auth': new_auth, 'new_salt': new_salt,
                                                  'sealed': resealed})
    assert r.status_code == 200, r.get_json()
    assert client.get(KEY).get_json() == {'public_key': PUBLIC, 'sealed': resealed}  # same key, sealed anew
    assert params('alice')['salt'] == new_salt
    assert login('alice', secret, auth=new_auth).status_code == 200


def test_a_password_change_never_leaves_the_account_key_under_the_old_password():
    client, secret = signup_v2('alice')
    client.put(KEY, json={'public_key': PUBLIC, 'sealed': SEALED})
    r = client.post('/api/change-password', data={'current_auth': AUTH, 'new_auth': 'c3' * 32,
                                                  'new_salt': base64.b64encode(b'another-16-bytes').decode()})
    assert r.status_code == 409 and 'wasn’t changed' in r.get_json()['error']
    time_passes('alice')
    assert login('alice', secret, auth=AUTH).status_code == 200  # the old password still works


def test_deleting_an_upgraded_account_takes_auth():
    client, secret = signup_v2('alice')
    time_passes('alice')
    r = client.post('/api/delete-account', data={'password': PASSWORD, 'totp_code': code_for(secret)})
    assert r.status_code == 400
    r = client.post('/api/delete-account', data={'auth': AUTH, 'totp_code': code_for(secret)})
    assert r.status_code == 200, r.get_json()


def test_sign_in_parameters_are_rate_limited():
    codes = [Chat.app.test_client().post(PARAMS, json={'username': f'n{i}'}).status_code for i in range(40)]
    assert codes[0] == 200 and codes[-1] == 429


def test_the_database_alone_holds_nothing_to_test_password_guesses_against():
    client, _ = signup_v2('alice')
    client.put(KEY, json={'public_key': PUBLIC, 'sealed': SEALED})
    stored_hash, stored_sealed = sql("SELECT password, account_key_sealed FROM users WHERE username = 'alice'")[0]
    from werkzeug.security import check_password_hash
    assert not check_password_hash(stored_hash, AUTH)  # peppered with a server secret
    assert stored_sealed != SEALED and SEALED not in stored_sealed  # encrypted again at rest


def test_the_password_unlocks_a_locked_session_and_wrong_ones_count():
    alice, secret = signup_v2('pwlock')
    alice.post('/api/safety/lock')
    assert alice.post(PARAMS, json={'username': 'pwlock'}).status_code == 200  # works while locked, to derive auth
    assert alice.post('/api/safety/unlock', json={'auth': 'b2' * 32}).status_code == 400
    assert alice.get('/api/chats').status_code == 423
    assert alice.post('/api/safety/unlock', json={'auth': AUTH}).status_code == 200
    assert alice.get('/api/chats').status_code == 200


def test_wrong_passwords_choosing_password_unlock_count_toward_signing_out():
    alice, secret = signup_v2('pwguess')
    statuses = [alice.post('/api/safety/unlock-method', json={'password': True, 'auth': 'c3' * 32}).status_code for _ in range(5)]
    assert statuses == [400, 400, 400, 400, 401]


def test_new_accounts_lock_after_five_idle_minutes():
    signup_v2('idle5')
    assert sql("SELECT autolock_minutes FROM users WHERE username = 'idle5'")[0][0] == 5


def test_capitals_neither_reveal_an_account_nor_keep_its_owner_out():
    from test_security import AUTH, code_for, register
    _, secret = register('Alice')
    salt = lambda name: Chat.app.test_client().post(PARAMS, json={'username': name}).get_json()['salt']  # noqa: E731
    assert salt('Alice') == salt('alice') == salt('ALICE')
    assert salt('Zorro') == salt('zorro') != salt('alice')
    register('kim')
    assert salt('\u212aim') == salt('\u212aIM')  # the Kelvin sign: a k to Python, not always to Postgres
    assert salt('\u212aim') != salt('kim')
    r = Chat.app.test_client().post('/login', data={'username': 'alice', 'auth': AUTH, 'totp_code': code_for(secret, 1)})
    assert r.status_code == 200 and r.get_json()['username'] == 'Alice', r.get_json()
