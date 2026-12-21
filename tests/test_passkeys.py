"""Passkeys (WebAuthn): phishing-resistant sign-in. Uses a software authenticator that produces real signatures."""
import psycopg2
import pytest

import Chat
from conftest import TEST_DB
from soft_authenticator import FLAG_UP, SoftAuthenticator
from test_security import AUTH, code_for, register

URL = '/api/passkeys'


@pytest.fixture(autouse=True)
def passkey_config(monkeypatch):
    import passkeys
    monkeypatch.setattr(passkeys, 'RP_ID', 'localhost')
    monkeypatch.setattr(passkeys, 'ORIGIN', 'http://localhost:3000')


def time_passes(username):
    """Each 2FA code works once; a real user waits for the next one. Forget the last-used step instead."""
    conn = psycopg2.connect(TEST_DB)
    conn.cursor().execute('UPDATE users SET last_totp_step = NULL WHERE username = %s', (username,))
    conn.commit()
    conn.close()


def add_passkey(client, secret, authenticator=None, offset=1, name='Laptop'):
    authenticator = authenticator or SoftAuthenticator()
    r = client.post(f'{URL}/register/options', json={'totp_code': code_for(secret, offset)})
    assert r.status_code == 200, r.get_json()
    response = authenticator.register(r.get_json()['options'])
    r = client.post(f'{URL}/register/verify', json={'credential': response, 'name': name})
    assert r.status_code == 200, r.get_json()
    return authenticator


def passkey_login(authenticator, client=None, **assert_kwargs):
    client = client or Chat.app.test_client()
    options = client.post(f'{URL}/login/options').get_json()['options']
    r = client.post(f'{URL}/login/verify', json={'credential': authenticator.assert_(options, **assert_kwargs)})
    return client, r


def test_passkey_registration_and_sign_in():
    alice, secret = register('alice')
    authenticator = add_passkey(alice, secret)
    listed = alice.get(URL).get_json()['passkeys']
    assert [p['name'] for p in listed] == ['Laptop']

    client, r = passkey_login(authenticator)
    assert r.status_code == 200, r.get_json()
    assert r.get_json()['username'] == 'alice'
    assert client.get('/api/check-auth').get_json()['authenticated'] is True


def test_right_after_sign_up_the_first_passkey_needs_no_second_code_and_only_the_first():
    alice, secret = register('alice')
    authenticator = SoftAuthenticator()
    r = alice.post(f'{URL}/register/options', json={})
    assert r.status_code == 200, r.get_json()
    r = alice.post(f'{URL}/register/verify', json={'credential': authenticator.register(r.get_json()['options'])})
    assert r.status_code == 200, r.get_json()
    assert alice.post(f'{URL}/register/options', json={}).status_code == 400  # the second one takes a code


def test_adding_a_passkey_needs_a_fresh_2fa_code():
    _, secret = register('alice')
    time_passes('alice')
    alice = Chat.app.test_client()  # signed in later: no sign-up window
    assert alice.post('/login', data={'username': 'alice', 'auth': AUTH, 'totp_code': code_for(secret, 1)}).status_code == 200
    assert alice.post(f'{URL}/register/options', json={'totp_code': '000000'}).status_code == 400
    assert alice.post(f'{URL}/register/options', json={}).status_code == 400
    assert Chat.app.test_client().post(f'{URL}/register/options', json={'totp_code': code_for(secret, 1)}).status_code == 401
    # A code already used (here: at signup) can't be replayed to add a passkey
    assert alice.post(f'{URL}/register/options', json={'totp_code': code_for(secret)}).status_code == 400


def test_challenges_are_single_use():
    """An attacker who captured both the pre-verify cookie (holding the challenge id) and the signed response can't
    replay them after the real sign-in: Apple/Google passkeys keep sign_count at 0, so only single use stops this."""
    alice, secret = register('alice')
    authenticator = add_passkey(alice, secret)
    victim = Chat.app.test_client()
    options = victim.post(f'{URL}/login/options').get_json()['options']
    captured_cookie = victim.get_cookie('session').value
    response = authenticator.assert_(options)
    assert victim.post(f'{URL}/login/verify', json={'credential': response}).status_code == 200
    attacker = Chat.app.test_client()
    attacker.set_cookie('session', captured_cookie)
    assert attacker.post(f'{URL}/login/verify', json={'credential': response}).status_code == 401

def test_phishing_origin_and_wrong_rp_are_refused():
    alice, secret = register('alice')
    authenticator = add_passkey(alice, secret)
    _, r = passkey_login(authenticator, origin='https://shield-login.example')
    assert r.status_code == 401
    _, r = passkey_login(authenticator, rp_id='evil.example')
    assert r.status_code == 401


def test_user_verification_is_required():
    alice, secret = register('alice')
    authenticator = add_passkey(alice, secret)
    _, r = passkey_login(authenticator, flags=FLAG_UP)  # presence only: no biometric or PIN
    assert r.status_code == 401
    bob, bob_secret = register('bob')
    r = bob.post(f'{URL}/register/options', json={'totp_code': code_for(bob_secret, 1)})
    response = SoftAuthenticator().register(r.get_json()['options'], flags=FLAG_UP | 0x40)
    assert bob.post(f'{URL}/register/verify', json={'credential': response, 'name': 'x'}).status_code == 400


def test_user_handle_must_match_the_credential_owner():
    alice, secret = register('alice')
    authenticator = add_passkey(alice, secret)
    bob, bob_secret = register('bob')
    bob_auth = add_passkey(bob, bob_secret)
    _, r = passkey_login(authenticator, user_handle=bob_auth.user_handle)
    assert r.status_code == 401


def test_an_unknown_passkey_is_told_so_and_nothing_about_any_account():
    _, r = passkey_login(SoftAuthenticator())
    assert r.status_code == 401
    assert r.get_json() == {'error': passkeys_module().UNKNOWN_PASSKEY, 'code': 'unknown_passkey'}


def passkeys_module():
    import passkeys
    return passkeys


def test_expired_challenges_are_refused():
    alice, secret = register('alice')
    authenticator = add_passkey(alice, secret)
    client = Chat.app.test_client()
    options = client.post(f'{URL}/login/options').get_json()['options']
    conn = psycopg2.connect(TEST_DB)
    conn.cursor().execute("UPDATE webauthn_challenges SET expires_at = now() - interval '1 second'")
    conn.commit()
    conn.close()
    assert client.post(f'{URL}/login/verify', json={'credential': authenticator.assert_(options)}).status_code == 401


def test_removing_a_passkey_needs_2fa_and_disables_it():
    alice, secret = register('alice')
    authenticator = add_passkey(alice, secret)
    passkey_id = alice.get(URL).get_json()['passkeys'][0]['id']
    assert alice.post(f'{URL}/{passkey_id}/delete', json={'totp_code': '000000'}).status_code == 400
    time_passes('alice')
    assert alice.post(f'{URL}/{passkey_id}/delete', json={'totp_code': code_for(secret)}).status_code == 200
    _, r = passkey_login(authenticator)
    assert r.status_code == 401


def test_one_users_passkeys_are_invisible_to_another():
    alice, secret = register('alice')
    add_passkey(alice, secret)
    passkey_id = alice.get(URL).get_json()['passkeys'][0]['id']
    bob, bob_secret = register('bob')
    assert bob.get(URL).get_json()['passkeys'] == []
    assert bob.post(f'{URL}/{passkey_id}/delete', json={'totp_code': code_for(bob_secret, 1)}).status_code == 404


def test_passkey_login_is_rate_limited():
    client = Chat.app.test_client()
    statuses = [client.post(f'{URL}/login/options').status_code for _ in range(31)]
    assert statuses[-1] == 429


def test_passkeys_are_off_until_the_server_is_configured(monkeypatch):
    import passkeys
    monkeypatch.setattr(passkeys, 'RP_ID', None)
    assert Chat.app.test_client().post(f'{URL}/login/options').status_code == 503


def test_password_sign_in_still_works_alongside_passkeys():
    alice, secret = register('alice')
    add_passkey(alice, secret)
    time_passes('alice')
    r = Chat.app.test_client().post('/login', data={'username': 'alice', 'auth': AUTH,
                                                     'totp_code': code_for(secret)})
    assert r.status_code == 200


def test_a_cloned_authenticator_is_detected_by_its_counter():
    alice, secret = register('alice')
    authenticator = add_passkey(alice, secret)
    _, r = passkey_login(authenticator)  # counter 1
    assert r.status_code == 200
    _, r = passkey_login(authenticator, bump=False)  # a clone replaying counter 1 with a fresh challenge
    assert r.status_code == 401


# ---- security keys (USB / NFC FIDO2 keys) ----

USB_KEY = {'attachment': 'cross-platform', 'transports': ('usb',)}


def register_options(client, secret, offset=1, **body):
    return client.post(f'{URL}/register/options', json={'totp_code': code_for(secret, offset), **body})


def add_key(client, secret, kind, authenticator=None, name='', **register_kwargs):
    authenticator = authenticator or SoftAuthenticator()
    r = register_options(client, secret, type=kind)
    assert r.status_code == 200, r.get_json()
    response = authenticator.register(r.get_json()['options'], **register_kwargs)
    r = client.post(f'{URL}/register/verify', json={'credential': response, 'name': name})
    assert r.status_code == 200, r.get_json()
    return authenticator


def listed_types(client):
    return [(p['name'], p['type']) for p in client.get(URL).get_json()['passkeys']]


def test_security_key_options_ask_for_a_roaming_key_with_a_pin():
    alice, secret = register('alice')
    options = register_options(alice, secret, type='security-key').get_json()['options']
    assert options['hints'] == ['security-key']
    assert options['authenticatorSelection'] == {'authenticatorAttachment': 'cross-platform', 'residentKey': 'required',
                                                 'requireResidentKey': True, 'userVerification': 'required'}


def test_passkey_options_are_unchanged():
    alice, secret = register('alice')
    options = register_options(alice, secret).get_json()['options']
    assert 'hints' not in options
    assert 'authenticatorAttachment' not in options['authenticatorSelection']
    assert options['authenticatorSelection']['userVerification'] == 'required'


def test_unknown_types_are_refused_before_the_2fa_code_is_spent():
    alice, secret = register('alice')
    for junk in ('platform', 'SECURITY-KEY', 1, ['security-key']):
        assert register_options(alice, secret, type=junk).status_code == 400
    assert register_options(alice, secret, type='passkey').status_code == 200


def test_a_security_key_is_labelled_and_signs_in_without_a_username():
    alice, secret = register('alice')
    key = add_key(alice, secret, 'security-key', **USB_KEY)
    assert listed_types(alice) == [('Security key', 'security-key')]
    _, r = passkey_login(key)
    assert r.status_code == 200, r.get_json()
    _, r = passkey_login(key, flags=FLAG_UP)  # touched but no PIN: refused
    assert r.status_code == 401


def test_the_label_follows_what_the_authenticator_reports():
    alice, secret = register('alice')
    # A USB key added through "Add a passkey" is still a security key
    add_key(alice, secret, 'passkey', name='Yubi', **USB_KEY)
    time_passes('alice')
    # A phone over QR also reports cross-platform, but with hybrid: a passkey, whichever button was used
    add_key(alice, secret, 'security-key', name='Phone', attachment='cross-platform', transports=('hybrid', 'internal'))
    time_passes('alice')
    add_key(alice, secret, 'security-key', name='Touch ID')  # platform, internal
    assert listed_types(alice) == [('Yubi', 'security-key'), ('Phone', 'passkey'), ('Touch ID', 'passkey')]


def test_without_attachment_or_transports_the_requested_type_decides():
    alice, secret = register('alice')
    add_key(alice, secret, 'security-key', name='Old browser key', attachment=None, transports=None)
    time_passes('alice')
    add_key(alice, secret, 'passkey', name='Old browser passkey', attachment=None, transports=None)
    assert listed_types(alice) == [('Old browser key', 'security-key'), ('Old browser passkey', 'passkey')]


def test_a_trailing_slash_in_the_origin_setting_doesnt_refuse_every_passkey(monkeypatch):
    import importlib
    import passkeys
    monkeypatch.setenv('WEBAUTHN_ORIGIN', ' https://shield.example/ ')
    assert importlib.reload(passkeys).ORIGIN == 'https://shield.example'
    monkeypatch.delenv('WEBAUTHN_ORIGIN')
    assert importlib.reload(passkeys).ORIGIN is None
    monkeypatch.setenv('WEBAUTHN_ORIGIN', 'http://localhost:3000')
    importlib.reload(passkeys)


def test_a_passkey_the_server_doesnt_know_says_so():
    authenticator = SoftAuthenticator()
    alice, secret = register('alice')
    add_passkey(alice, secret, authenticator)
    sql_conn = psycopg2.connect(TEST_DB)
    sql_conn.cursor().execute('DELETE FROM passkeys')
    sql_conn.commit()
    sql_conn.close()
    _, r = passkey_login(authenticator)
    assert r.status_code == 401
    assert r.get_json()['code'] == 'unknown_passkey' and 'isn’t linked' in r.get_json()['error']


def test_a_passkey_made_on_the_wrong_address_says_why_and_to_remove_it(monkeypatch):
    import passkeys
    alice, secret = register('alice')
    r = alice.post(f'{URL}/register/options', json={'totp_code': code_for(secret, 1)})
    response = SoftAuthenticator().register(r.get_json()['options'])
    monkeypatch.setattr(passkeys, 'ORIGIN', 'https://elsewhere.example')
    r = alice.post(f'{URL}/register/verify', json={'credential': response})
    assert r.status_code == 400
    assert 'address doesn’t match' in r.get_json()['error'] and 'Remove the Shield passkey' in r.get_json()['error']


def test_an_account_from_before_account_keys_signs_in_with_its_password_first():
    alice, secret = register('alice')
    authenticator = add_passkey(alice, secret)

    def kdf_version(n):  # an account from before account keys (none are left, but the check stays)
        conn = psycopg2.connect(TEST_DB)
        conn.cursor().execute("UPDATE users SET kdf_version = %s WHERE username = 'alice'", (n,))
        conn.commit()
        conn.close()
    kdf_version(1)
    _, r = passkey_login(authenticator)
    assert (r.status_code, r.get_json()['code']) == (403, 'needs_password')
    kdf_version(2)
    _, r = passkey_login(authenticator)
    assert r.status_code == 200


def test_an_account_whose_sign_up_never_saved_its_key_signs_in_with_the_password_first():
    alice, secret = register('alice')
    authenticator = add_passkey(alice, secret)
    conn = psycopg2.connect(TEST_DB)
    conn.cursor().execute("UPDATE users SET account_key = NULL, account_key_sealed = NULL WHERE username = 'alice'")
    conn.commit()
    conn.close()
    _, r = passkey_login(authenticator)
    assert (r.status_code, r.get_json()['code']) == (403, 'needs_password')
