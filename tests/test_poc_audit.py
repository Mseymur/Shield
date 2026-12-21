"""Repro tests from the internal architecture review, adopted as regressions.
Each asserts the SECURE behaviour."""
import Chat
from test_security import TERMS, AUTH, SALT, code_for, register, seed_legacy_chat, user_id


def test_m1_removed_member_loses_access_after_group_toggle():
    alice, _ = register('alice')
    bob, _ = register('bob')
    chat = seed_legacy_chat(alice, [bob])  # legacy direct chat: bob is in user2_id
    assert alice.post(f"/api/chats/{chat['id']}/settings", json={'is_group': True}).status_code == 200

    r = alice.post(f"/api/chats/{chat['id']}/members/{user_id(bob)}/remove")
    assert r.status_code == 200
    assert bob.get(f"/api/chats/{chat['id']}").status_code == 404, 'bob still reads the chat after removal'
    assert bob.post(f"/api/chats/{chat['id']}/messages", data={'message': 'still here'}).status_code == 404


def test_m2_strangers_cannot_lock_out_a_known_username():
    alice, secret = register('alice')
    alice.post('/logout')
    for i in range(10):
        Chat.app.test_client().post('/login', headers={'X-Real-IP': f'203.0.113.{i}'},
                                    data={'username': 'alice', 'auth': 'b2' * 32, 'totp_code': '000000'})
    r = Chat.app.test_client().post('/login', headers={'X-Real-IP': '198.51.100.7'},
                                    data={'username': 'alice', 'auth': AUTH, 'totp_code': code_for(secret, 1)})
    assert r.status_code == 200, f'alice locked out by strangers: {r.status_code}'


def test_m3_logout_revokes_a_copied_session_cookie():
    alice, _ = register('alice')
    thief = Chat.app.test_client()
    thief.set_cookie('session', alice.get_cookie('session').value)
    assert thief.get('/api/check-auth').get_json()['authenticated'] is True

    alice.post('/logout')
    assert thief.get('/api/check-auth').get_json()['authenticated'] is False, 'stolen cookie survives logout'


def test_l4_second_signup_does_not_discard_pending_registration():
    victim = Chat.app.test_client()
    r = victim.post('/signup', data={**TERMS, 'username': 'carol', 'auth': AUTH, 'salt': SALT})
    secret = r.get_json()['totp_secret']
    Chat.app.test_client().post('/signup', data={**TERMS, 'username': 'carol', 'auth': 'c3' * 32, 'salt': SALT})
    assert victim.post('/api/verify-2fa', data={'totp_code': code_for(secret)}).status_code == 200


def test_l2_usernames_are_unique_regardless_of_case():
    register('alice')
    r = Chat.app.test_client().post('/signup', data={**TERMS, 'username': 'Alice', 'auth': AUTH, 'salt': SALT})
    assert r.status_code == 400


def test_f6_flask_serves_no_html():
    # The SPA comes from the static build; the API answers only JSON, so it needs no HTML CSP at all
    client = Chat.app.test_client()
    for method, path in (('GET', '/'), ('GET', '/chat/1'), ('GET', '/api/nope'), ('GET', '/logout')):
        r = client.open(path, method=method)
        assert r.mimetype == 'application/json', (path, r.mimetype)
        assert r.headers['Content-Security-Policy'] == "default-src 'none'; frame-ancestors 'none'"
    assert client.get('/').status_code == 404
    assert client.get('/logout').status_code == 405


def test_l1_secret_key_is_always_required():
    import subprocess
    import sys
    env = {k: v for k, v in __import__('os').environ.items() if k != 'SECRET_KEY'}
    env['FLASK_ENV'] = 'development'
    result = subprocess.run([sys.executable, '-c', 'import Chat'], env=env, capture_output=True, text=True,
                            cwd=__import__('os').path.dirname(__import__('os').path.dirname(__file__)))
    assert result.returncode != 0 and 'SECRET_KEY' in result.stderr
