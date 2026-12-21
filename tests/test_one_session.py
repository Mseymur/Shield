"""One signed-in device at a time: every sign-in ends the account's other sessions, and the signed-out device is
told why on its next request. E2EE devices (browser keys) are untouched, so the user can switch back."""
import Chat
from migrate import housekeeping
from test_e2ee import device
from test_passkeys import add_passkey, passkey_config, passkey_login, time_passes  # noqa: F401 - fixture
from test_safety import lock, sql
from test_security import AUTH, code_for, register

__all__ = ['passkey_config']  # pytest fixture/setup imported for its side effect (keeps pyflakes quiet)

SIGNED_IN_ELSEWHERE = {'error': 'You signed in on another device, so Shield signed you out here.',
                       'code': 'signed_in_elsewhere'}
DESKTOP_UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Shield/1.0 Electron/33.0.0'


def sign_in(username, secret, **headers):
    time_passes(username)
    client = Chat.app.test_client()
    r = client.post('/login', headers=headers,
                    data={'username': username, 'auth': AUTH, 'totp_code': code_for(secret)})
    assert r.status_code == 200, r.get_json()
    return client


def session_count(username):
    return sql('SELECT COUNT(*) FROM sessions s JOIN users u ON u.id = s.user_id WHERE u.username = %s',
               (username,))[0][0]


def test_signing_in_on_another_device_signs_out_here_and_says_why():
    laptop, secret = register('alice')
    phone = sign_in('alice', secret)

    r = laptop.get('/api/chats')
    assert r.status_code == 401
    assert r.get_json() == SIGNED_IN_ELSEWHERE
    # Told once: the cookie session is cleared and the row is gone
    assert laptop.get('/api/check-auth').get_json()['authenticated'] is False
    assert laptop.get('/api/chats').get_json() == {'error': 'Not authenticated'}
    assert session_count('alice') == 1
    assert phone.get('/api/chats').status_code == 200


def test_the_new_session_stays_valid_and_the_next_sign_in_ends_it():
    _, secret = register('alice')
    phone = sign_in('alice', secret)
    assert phone.get('/api/check-auth').get_json()['authenticated'] is True
    assert phone.get('/api/chats').status_code == 200
    tablet = sign_in('alice', secret)
    assert phone.get('/api/check-auth').get_json() == SIGNED_IN_ELSEWHERE
    assert tablet.get('/api/chats').status_code == 200


def test_a_failed_sign_in_ends_nothing():
    laptop, secret = register('alice')
    time_passes('alice')
    r = Chat.app.test_client().post('/login', data={'username': 'alice', 'auth': 'b2' * 32,
                                                    'totp_code': code_for(secret)})
    assert r.status_code == 401
    r = Chat.app.test_client().post('/login', data={'username': 'alice', 'auth': AUTH,
                                                    'totp_code': '000000'})
    assert r.status_code == 401
    assert laptop.get('/api/chats').status_code == 200


def test_other_accounts_are_untouched():
    alice, _ = register('alice')
    _, bob_secret = register('bob')
    sign_in('bob', bob_secret)
    assert alice.get('/api/chats').status_code == 200


def test_a_locked_session_is_ended_like_any_other():
    laptop, secret = register('alice')
    lock(laptop)
    sign_in('alice', secret)
    r = laptop.get('/api/check-auth')  # allowed while locked, but the session is over: 401, not 423
    assert r.status_code == 401
    assert r.get_json() == SIGNED_IN_ELSEWHERE
    assert session_count('alice') == 1


def test_passkey_sign_in_ends_other_sessions_too():
    laptop, secret = register('alice')
    authenticator = add_passkey(laptop, secret)
    phone, r = passkey_login(authenticator)
    assert r.status_code == 200
    assert laptop.get('/api/chats').get_json() == SIGNED_IN_ELSEWHERE
    assert phone.get('/api/chats').status_code == 200


def test_the_desktop_app_is_just_another_session():
    laptop, secret = register('alice')
    desktop = sign_in('alice', secret, **{'User-Agent': DESKTOP_UA})
    assert laptop.get('/api/chats').get_json() == SIGNED_IN_ELSEWHERE
    sign_in('alice', secret)
    assert desktop.get('/api/chats').get_json() == SIGNED_IN_ELSEWHERE


def test_encryption_devices_are_kept_so_the_user_can_switch_back():
    laptop, secret = register('alice')
    laptop_device = device(laptop, 'alice-laptop')
    phone = sign_in('alice', secret)
    phone_device = device(phone, 'alice-phone')
    listed = {d['id'] for d in phone.get('/api/e2ee/devices').get_json()['devices']}
    assert listed == {laptop_device['device_id'], phone_device['device_id']}

    laptop = sign_in('alice', secret)  # back on the laptop: its keys are still there
    assert laptop.get(f"/api/e2ee/devices/{laptop_device['device_id']}/welcomes").status_code == 200


def test_the_stored_data_page_shows_the_ended_session_as_ended():
    _, secret = register('alice')
    phone = sign_in('alice', secret)
    sessions = phone.get('/api/account/stored').get_json()['sessions']
    assert [(s['this_device'], s['ended']) for s in sessions] == [(False, True), (True, False)]


def test_housekeeping_forgets_ended_sessions_after_a_day():
    register('alice')
    _, secret = register('bob')
    sign_in('bob', secret)
    assert session_count('bob') == 2  # the ended one waits to tell its device why
    housekeeping()
    assert session_count('bob') == 2
    sql("UPDATE sessions SET ended_at = now() - interval '25 hours' WHERE ended_reason IS NOT NULL")
    housekeeping()
    assert session_count('bob') == 1
    assert session_count('alice') == 1


def test_a_signed_out_device_can_sign_straight_back_in():
    """Its first request may be the sign-in itself (the app was closed when it was signed out): that must work."""
    laptop, secret = register('alice')
    sign_in('alice', secret)  # the phone
    time_passes('alice')
    r = laptop.post('/login', data={'username': 'alice', 'auth': AUTH, 'totp_code': code_for(secret)})
    assert r.status_code == 200, r.get_json()
    assert laptop.get('/api/chats').status_code == 200
