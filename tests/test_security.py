"""Security regression tests (see conftest.py for the database setup)."""
from datetime import datetime, timedelta

import psycopg2
import pyotp

import Chat
import terms
import chats
import keys
from conftest import TEST_DB

import base64  # noqa: E402

# What a device derives from the password (account_keys.py): the server never sees the password itself
AUTH = 'a1' * 32
SALT = base64.b64encode(b'sixteen-byte-sal').decode()


# Sign-up accepts the current Terms (terms.py); tests that check refusing them build their own form
TERMS = {'accept_terms': '1', 'terms_version': terms.TERMS_VERSION}


def code_for(secret, offset_steps=0):
    return pyotp.TOTP(secret).at(datetime.now() + timedelta(seconds=30 * offset_steps))


def register(username):
    """Sign up + verify 2FA. Returns (logged-in client, totp secret)."""
    client = Chat.app.test_client()
    r = client.post('/signup', data={**TERMS, 'username': username, 'auth': AUTH, 'salt': SALT})
    assert r.status_code == 200, r.get_json()
    secret = r.get_json()['totp_secret']
    r = client.post('/api/verify-2fa', data={'totp_code': code_for(secret)})
    assert r.status_code == 200, r.get_json()
    # The app saves the account key it made at sign-up (account_keys.py); a stand-in here
    r = client.put('/api/account/key', json={'public_key': base64.b64encode(bytes(range(32))).decode(),
                                             'sealed': base64.b64encode(bytes(60)).decode()})
    assert r.status_code == 200, r.get_json()
    return client, secret


def older_session(username):
    """A second live session of the account, e.g. a stolen cookie. Signing in now ends every other session, so only
    a session from before that rule (a raw row) can still run alongside the current one."""
    import secrets
    session_id = secrets.token_urlsafe(32)
    conn = psycopg2.connect(TEST_DB)
    cur = conn.cursor()
    cur.execute('INSERT INTO sessions (id, user_id) SELECT %s, id FROM users WHERE username = %s RETURNING user_id',
                (session_id, username))
    owner_id = cur.fetchone()[0]
    conn.commit()
    conn.close()
    client = Chat.app.test_client()
    with client.session_transaction() as cookie:
        cookie.update(user_id=owner_id, username=username, sid=session_id)
    return client


NAME_CT = 'c2VjcmV0IHBsYW5z' + 'A' * 40  # stands in for an encrypted name: the server can't and needn't read it


def create_chat(client, is_group=False):
    r = client.post('/api/chats/create', data={'name_ct': NAME_CT, 'is_group': '1' if is_group else '0'})
    assert r.status_code == 200, r.get_json()
    return r.get_json()['chat']


def user_id(client):
    return client.get('/api/check-auth').get_json()['user_id']


def seed_legacy_chat(owner, members=(), is_group=False, messages=(), name='old chat'):
    """An older server-encrypted chat as it exists in production; the API can no longer create one.
    `members` are clients (a direct chat takes one, in user2_id); `messages` are (client, text) pairs."""
    import base64
    import secrets
    from cryptography.fernet import Fernet
    member_ids = [user_id(m) for m in members]
    key = Fernet.generate_key()
    conn = psycopg2.connect(TEST_DB)
    cur = conn.cursor()
    cur.execute('''INSERT INTO chats (encryption_key, join_token, chat_name, user1_id, user2_id, is_group, is_e2ee)
                   VALUES (%s, %s, %s, %s, %s, %s, FALSE) RETURNING chat_id, join_token''',
                (keys.encrypt_text(key.decode()), secrets.token_urlsafe(16), name, user_id(owner),
                 None if is_group or not member_ids else member_ids[0], is_group))
    chat_id, token = cur.fetchone()
    for member_id in member_ids if is_group else ():
        cur.execute('INSERT INTO chat_members (chat_id, user_id, joined_at) VALUES (%s, %s, now()::text)',
                    (chat_id, member_id))
    ids = []
    for sender, text in messages:
        cur.execute('''INSERT INTO messages (chat_id, sender_id, message, timestamp) VALUES (%s, %s, %s, now()::text)
                       RETURNING message_id''',
                    (chat_id, user_id(sender), base64.b64encode(Fernet(key).encrypt(text.encode())).decode()))
        ids.append(cur.fetchone()[0])
    conn.commit()
    conn.close()
    return {'id': chat_id, 'join_code': chats.make_join_code(chat_id, token), 'message_ids': ids}


def test_join_requires_valid_invite_code():
    alice, _ = register('alice')
    mallory, _ = register('mallory')
    chat = create_chat(alice, is_group=True)

    r = mallory.post('/api/chats/join', data={'chat_code': f"{chat['id']}-guess"})
    assert r.status_code in (400, 403, 404)
    assert mallory.get(f"/api/chats/{chat['id']}").status_code == 404

    # The real code gets past the token check; this browser just has no encryption keys yet
    r = mallory.post('/api/chats/join', data={'chat_code': chat['join_code']})
    assert r.status_code == 409


def test_join_code_contains_no_key_material():
    alice, _ = register('alice')
    chat = seed_legacy_chat(alice)
    conn = psycopg2.connect(TEST_DB)
    cur = conn.cursor()
    cur.execute('SELECT encryption_key FROM chats WHERE chat_id = %s', (chat['id'],))
    key = keys.decrypt_text(cur.fetchone()[0])
    conn.close()
    assert key[:8] not in chat['join_code']


def test_verify_2fa_cannot_claim_someone_elses_pending_registration():
    victim = Chat.app.test_client()
    r = victim.post('/signup', data={**TERMS, 'username': 'victim', 'auth': AUTH, 'salt': SALT})
    secret = r.get_json()['totp_secret']

    attacker = Chat.app.test_client()
    for form in ({'totp_code': code_for(secret)}, {'totp_code': code_for(secret), 'username': 'victim'}):
        r = attacker.post('/api/verify-2fa', data=form)
        assert r.status_code in (400, 401, 403)
        assert 'debug' not in (r.get_json() or {})
    assert attacker.get('/api/check-auth').get_json()['authenticated'] is False


def test_verify_2fa_attempts_are_limited():
    client = Chat.app.test_client()
    client.post('/signup', data={**TERMS, 'username': 'bob', 'auth': AUTH, 'salt': SALT})
    statuses = [client.post('/api/verify-2fa', data={'totp_code': '000000'}).status_code for _ in range(8)]
    assert 429 in statuses


def test_verify_2fa_does_not_log_secrets(caplog):
    client = Chat.app.test_client()
    r = client.post('/signup', data={**TERMS, 'username': 'carol', 'auth': AUTH, 'salt': SALT})
    secret = r.get_json()['totp_secret']
    with caplog.at_level('DEBUG'):
        client.post('/api/verify-2fa', data={'totp_code': code_for(secret)})
    assert secret not in caplog.text
    assert 'pbkdf2' not in caplog.text and 'scrypt' not in caplog.text


def test_signup_does_not_put_password_hash_in_cookie():
    client = Chat.app.test_client()
    client.post('/signup', data={**TERMS, 'username': 'dave', 'auth': AUTH, 'salt': SALT})
    cookie = client.get_cookie('session')
    raw = Chat.app.session_interface.get_signing_serializer(Chat.app).loads(cookie.value)
    assert 'pending_registration' not in raw


def test_totp_code_cannot_be_replayed():
    _, secret = register('erin')
    code = code_for(secret, 1)
    first = Chat.app.test_client().post('/login', data={'username': 'erin', 'auth': AUTH, 'totp_code': code})
    assert first.status_code == 200
    replay = Chat.app.test_client().post('/login', data={'username': 'erin', 'auth': AUTH, 'totp_code': code})
    assert replay.status_code == 401


def test_login_is_rate_limited():
    register('frank')
    # Password guessing from one address is throttled per IP...
    client = Chat.app.test_client()
    statuses = [client.post('/login', data={'username': 'frank', 'auth': 'b2' * 32, 'totp_code': '000000'}).status_code
                for _ in range(21)]
    assert statuses[-1] == 429


def test_second_factor_cannot_be_brute_forced_once_the_password_is_known():
    _, secret = register('gail')
    conn = psycopg2.connect(TEST_DB)
    conn.cursor().execute('TRUNCATE rate_limits')
    conn.commit()
    conn.close()
    client = Chat.app.test_client()
    statuses = [client.post('/login', data={'username': 'gail', 'auth': AUTH, 'totp_code': '000000'}).status_code
                for _ in range(11)]
    assert statuses[-1] == 429

def test_reset_database_endpoint_is_gone(monkeypatch):
    register('gina')
    monkeypatch.setenv('VERCEL_ENV', 'preview')
    r = Chat.app.test_client().post('/api/reset-database')
    assert r.status_code in (404, 405)
    conn = psycopg2.connect(TEST_DB)
    cur = conn.cursor()
    cur.execute('SELECT COUNT(*) FROM users')
    assert cur.fetchone()[0] == 1
    conn.close()


def test_legacy_key_leaking_routes_are_gone():
    alice, _ = register('alice')
    assert alice.get('/get_chats').status_code in (404, 405) or b'encryption_key' not in alice.get('/get_chats').data
    assert alice.post('/delete_all_chats').status_code in (404, 405)


def test_new_chats_are_always_end_to_end_encrypted():
    alice, _ = register('alice')
    r = alice.post('/api/chats/create', data={'name_ct': NAME_CT, 'e2ee': '0'})
    assert r.status_code == 200 and r.get_json()['chat']['is_e2ee'] is True
    conn = psycopg2.connect(TEST_DB)
    cur = conn.cursor()
    cur.execute('SELECT encryption_key FROM chats')
    assert cur.fetchall() == [(None,)]  # no server-side key exists for any chat created now
    conn.close()


def test_legacy_chats_are_read_only():
    alice, _ = register('alice')
    bob, _ = register('bob')
    carol, _ = register('carol')
    chat = seed_legacy_chat(alice, [bob], messages=[(bob, 'from before')])
    url = f"/api/chats/{chat['id']}/messages"
    assert [m['text'] for m in alice.get(url).get_json()['messages']] == ['from before']
    assert bob.post(url, data={'message': 'new plaintext'}).status_code == 409
    assert carol.post(url, data={'message': 'probe'}).status_code == 404  # outsiders can't tell it exists
    assert carol.post('/api/chats/join', data={'chat_code': chat['join_code']}).status_code == 409
    assert carol.get(f"/api/chats/{chat['id']}").status_code == 404
    assert bob.post(f"{url}/{chat['message_ids'][0]}/delete").status_code == 200


def test_removing_a_legacy_member_rotates_the_invite_code():
    alice, _ = register('alice')
    bob, _ = register('bob')
    chat = seed_legacy_chat(alice, [bob], is_group=True)
    assert alice.post(f"/api/chats/{chat['id']}/members/{user_id(bob)}/remove").status_code == 200
    assert alice.get(f"/api/chats/{chat['id']}").get_json()['chat']['join_code'] != chat['join_code']
    assert bob.get(f"/api/chats/{chat['id']}").status_code == 404


def test_password_change_revokes_other_sessions():
    alice, _ = register('alice')
    other = older_session('alice')
    assert other.get('/api/check-auth').get_json()['authenticated'] is True

    r = alice.post('/api/change-password', data={'current_auth': AUTH, 'new_auth': 'b2' * 32, 'new_salt': SALT})
    assert r.status_code == 200
    assert alice.get('/api/check-auth').get_json()['authenticated'] is True
    assert other.get('/api/check-auth').get_json()['authenticated'] is False


def test_logout_rejects_get():
    alice, _ = register('alice')
    alice.get('/logout')
    assert alice.get('/api/check-auth').get_json()['authenticated'] is True


def test_qrcode_endpoint_is_gone_and_signup_returns_inline_qr():
    client = Chat.app.test_client()
    r = client.post('/signup', data={**TERMS, 'username': 'hank', 'auth': AUTH, 'salt': SALT})
    assert r.get_json()['qr_code'].startswith('data:image/svg+xml;base64,')
    assert client.get('/qrcode?totp_uri=otpauth://x').status_code in (404, 405) or \
        client.get('/qrcode?totp_uri=otpauth://x').mimetype != 'image/png'


def test_api_responses_are_not_cacheable_and_have_security_headers():
    alice, _ = register('alice')
    r = alice.get('/api/chats')
    assert 'no-store' in r.headers.get('Cache-Control', '')
    assert r.headers.get('X-Content-Type-Options') == 'nosniff'
    assert 'max-age' in r.headers.get('Strict-Transport-Security', '')


def test_normal_user_journey_still_works():
    alice, alice_secret = register('alice')
    bob, _ = register('bob')
    chat = seed_legacy_chat(alice, [bob], messages=[(bob, 'hello alice')])

    r = alice.get(f"/api/chats/{chat['id']}").get_json()
    assert r['chat']['join_code'] == chat['join_code']
    msgs = alice.get(f"/api/chats/{chat['id']}/messages").get_json()['messages']
    assert [m['text'] for m in msgs] == ['hello alice']
    assert [c['join_code'] for c in alice.get('/api/chats').get_json()['chats']] == [chat['join_code']]

    # Owner deletes their account while the chat holds someone else's messages
    r = alice.post('/api/delete-account', data={'auth': AUTH, 'totp_code': code_for(alice_secret, 1)})
    assert r.status_code == 200, r.get_json()
    assert bob.get('/api/chats').get_json()['chats'] == []
    assert alice.post('/logout').status_code == 200


def test_non_ascii_codes_are_rejected_not_crashing():
    alice, _ = register('alice')
    chat = create_chat(alice)
    r = Chat.app.test_client().post('/login', data={'username': 'alice', 'auth': AUTH, 'totp_code': '\u0663\u0663\u0663\u0663\u0663\u0663'})
    assert r.status_code == 401
    r = alice.post('/api/chats/join', data={'chat_code': f"{chat['id']}-\u00e9"})
    assert r.status_code == 404


def test_cross_site_writes_are_refused():
    alice, _ = register('alice')
    evil = {'Sec-Fetch-Site': 'cross-site', 'Origin': 'https://evil.example'}
    assert alice.post('/api/chats/create', data={'name_ct': NAME_CT}, headers=evil).status_code == 403
    assert alice.post('/api/chats/create', data={'name_ct': NAME_CT},
                      headers={'Origin': 'https://evil.example'}).status_code == 403
    same = {'Sec-Fetch-Site': 'same-origin', 'Origin': 'http://localhost'}
    assert alice.post('/api/chats/create', data={'name_ct': NAME_CT}, headers=same).status_code == 200
    assert alice.get('/api/chats', headers=evil).status_code == 200  # reads are not state-changing


def test_totp_secrets_are_encrypted_at_rest_and_legacy_ones_upgraded():
    _, secret = register('alice')
    conn = psycopg2.connect(TEST_DB)
    cur = conn.cursor()
    cur.execute("SELECT totp_secret FROM users WHERE username = 'alice'")
    stored = cur.fetchone()[0]
    assert secret not in stored and keys.decrypt_text(stored) == secret

    cur.execute("UPDATE users SET totp_secret = %s WHERE username = 'alice'", (secret,))  # pre-migration row
    conn.commit()
    r = Chat.app.test_client().post('/login', data={'username': 'alice', 'auth': AUTH,
                                                    'totp_code': code_for(secret, 1)})
    assert r.status_code == 200
    cur.execute("SELECT totp_secret FROM users WHERE username = 'alice'")
    assert keys.is_sealed(cur.fetchone()[0])
    conn.close()


def test_legacy_messages_poll_incrementally_and_report_deletions():
    alice, _ = register('alice')
    chat = seed_legacy_chat(alice, messages=[(alice, 'one'), (alice, 'two')])
    url = f"/api/chats/{chat['id']}/messages"
    first = chat['message_ids'][0]
    page = alice.get(f'{url}?after=0').get_json()
    assert [m['text'] for m in page['messages']] == ['one', 'two']
    assert alice.get(f"{url}?after={page['cursor']}").get_json()['messages'] == []

    assert alice.post(f'{url}/{first}/delete').status_code == 200
    change = alice.get(f"{url}?after={page['cursor']}").get_json()['messages']
    assert [(m['id'], m['deleted'], m['text']) for m in change] == [(first, True, '')]
    assert [m['text'] for m in alice.get(f'{url}?after=0').get_json()['messages']] == ['two']


def test_migrations_are_idempotent():
    import migrate
    assert migrate.migrate() == []


# ---- findings from the final backend review ----

def test_logout_revokes_the_session_even_for_a_stolen_cookie():
    alice, _ = register('alice')
    stolen = alice.get_cookie('session').value
    assert alice.post('/logout').status_code == 200
    thief = Chat.app.test_client()
    thief.set_cookie('session', stolen)
    assert thief.get('/api/check-auth').get_json()['authenticated'] is False


def test_oversized_username_on_login_is_rejected_cleanly():
    r = Chat.app.test_client().post('/login', data={'username': 'x' * 3000, 'auth': AUTH, 'totp_code': '000000'})
    assert r.status_code == 401


def test_ip_header_is_only_trusted_behind_a_known_proxy(monkeypatch):
    import security
    monkeypatch.delenv('VERCEL', raising=False)
    monkeypatch.delenv('TRUST_X_REAL_IP', raising=False)
    with Chat.app.test_request_context('/', headers={'X-Real-IP': '6.6.6.6'}, environ_base={'REMOTE_ADDR': '10.1.2.3'}):
        assert security.client_ip() == '10.1.2.3'
    monkeypatch.setenv('VERCEL', '1')
    with Chat.app.test_request_context('/', headers={'X-Real-IP': '6.6.6.6'}, environ_base={'REMOTE_ADDR': '10.1.2.3'}):
        assert security.client_ip() == '6.6.6.6'


def test_non_object_json_bodies_are_rejected_not_crashing():
    alice, _ = register('alice')
    chat = create_chat(alice)
    assert alice.post(f"/api/chats/{chat['id']}/settings", json=[1, 2]).status_code == 400
    assert alice.post('/api/e2ee/devices', json='x').status_code == 400


def test_chat_creation_is_rate_limited():
    alice, _ = register('alice')
    statuses = [alice.post('/api/chats/create', data={'name_ct': NAME_CT}).status_code for i in range(35)]
    assert statuses[-1] == 429


def test_group_toggle_never_hides_members_who_keep_access():
    alice, _ = register('alice')
    bob, _ = register('bob')
    group = seed_legacy_chat(alice, [bob], is_group=True)
    assert alice.post(f"/api/chats/{group['id']}/settings", json={'is_group': False}).status_code == 409

    direct = seed_legacy_chat(alice, [bob])
    assert alice.post(f"/api/chats/{direct['id']}/settings", json={'is_group': True}).status_code == 200
    members = [m['username'] for m in alice.get(f"/api/chats/{direct['id']}").get_json()['chat']['members']]
    assert members == ['alice', 'bob']
    assert alice.post(f"/api/chats/{direct['id']}/members/{user_id(bob)}/remove").status_code == 200
    assert bob.get(f"/api/chats/{direct['id']}").status_code == 404


def test_legacy_deletions_are_serialized_per_chat():
    """A delete must wait while another transaction holds the chat's write lock, so tombstone versions commit
    in order and a poller can never step past one (a skipped tombstone leaves a deleted message visible).
    The holder takes exactly the production lock, so a weakened WRITE_LOCK makes this test fail."""
    alice, _ = register('alice')
    chat = seed_legacy_chat(alice, messages=[(alice, 'x')])
    assert _delete_waits_for_lock(alice, chat, chats.WRITE_LOCK), 'delete did not wait for the in-flight writer'


def test_the_write_lock_test_detects_a_weakened_lock(monkeypatch):
    alice, _ = register('alice')
    chat = seed_legacy_chat(alice, messages=[(alice, 'x')])
    monkeypatch.setattr(chats, 'WRITE_LOCK', 'FOR SHARE')
    assert _delete_waits_for_lock(alice, chat, chats.WRITE_LOCK) is False


def _delete_waits_for_lock(client, chat, lock):
    import threading
    holder = psycopg2.connect(TEST_DB)
    holder.cursor().execute(f'SELECT 1 FROM chats WHERE chat_id = %s {lock}', (chat['id'],))
    done = threading.Event()
    url = f"/api/chats/{chat['id']}/messages/{chat['message_ids'][0]}/delete"
    threading.Thread(target=lambda: (client.post(url), done.set()), daemon=True).start()
    waited = not done.wait(0.7)
    holder.rollback()
    holder.close()
    assert done.wait(5)
    return waited


# ---- impersonation: one person per visual identity ----

TAKEN = 'That username is taken or too similar to an existing one.'


def signup(username, client=None):
    """One signup attempt; these tests try many names, so the per-IP signup limit is reset for each."""
    conn = psycopg2.connect(TEST_DB)
    conn.cursor().execute("DELETE FROM rate_limits WHERE key LIKE 'signup-ip:%%'")
    conn.commit()
    conn.close()
    client = client or Chat.app.test_client()
    return client.post('/signup', data={**TERMS, 'username': username, 'auth': AUTH, 'salt': SALT})


def assert_refused(username):
    r = signup(username)
    assert (r.status_code, r.get_json().get('error')) == (400, TAKEN), username


def test_lookalike_usernames_are_refused():
    for existing in ('alice', 'mary', 'wendy', 'dave', 'bob', 'clara'):
        register(existing)
    for lookalike in ('Alice', 'ALICE', 'a1ice', 'aIice', 'al1ce', 'alice_', 'a.lice', 'alice-', '_alice.',
                      'rnary', 'vvendy', 'clave', 'b0b', 'B0B', 'cIara', 'c1ara', 'ciara', 'dara'):
        assert_refused(lookalike)
    for distinct in ('alicia', 'malice', 'bobby', 'davey'):
        assert signup(distinct).status_code == 200, distinct


def test_reserved_names_cannot_pose_as_shield():
    for name in ('shield', 'Shield_Support', 'sh1eld', 'theShieldTeam', 'admin', 'adm1n', 'siteadmin', 'support',
                 'security-desk', 'official.news', 'moderator', 'verified', 'root', 'help', 'staff', 'system'):
        assert_refused(name)
    for name in ('admin_bob', 'bobadmin', 'supportdesk', 'supportive', 'insecurity'):  # role words at either end
        assert_refused(name)
    for name in ('rooted', 'helpful', 'staffan', 'ecosystem', 'badminton', 'unofficially'):
        assert signup(name).status_code == 200, name


def test_a_deleted_accounts_name_is_retired_forever():
    erin, secret = register('erin')
    r = erin.post('/api/delete-account', data={'auth': AUTH, 'totp_code': code_for(secret, 1)})
    assert r.status_code == 200, r.get_json()
    for name in ('erin', 'Erin', 'er1n'):
        assert_refused(name)
    conn = psycopg2.connect(TEST_DB)
    cur = conn.cursor()
    cur.execute('SELECT * FROM retired_usernames')
    rows = cur.fetchall()
    conn.close()
    assert len(rows) == 1 and 'erin' not in str(rows)  # only the skeleton is kept, not the name itself


def test_pending_signups_block_lookalikes_too():
    assert signup('nadia').status_code == 200  # pending, not yet verified
    assert_refused('Nadia')
    assert_refused('nad1a')


def test_lookalike_race_at_verification_is_refused_cleanly():
    client = Chat.app.test_client()
    secret = signup('oscar', client).get_json()['totp_secret']
    conn = psycopg2.connect(TEST_DB)
    cur = conn.cursor()
    # Someone else's lookalike account appears between signup and verification
    cur.execute("INSERT INTO users (username, password, totp_secret, totp_verified) VALUES ('0scar', 'x', 'x', TRUE)")
    conn.commit()
    conn.close()
    r = client.post('/api/verify-2fa', data={'totp_code': code_for(secret)})
    assert (r.status_code, r.get_json().get('error')) == (400, TAKEN)


def preview(client, code):
    return client.post('/api/chats/preview', data={'chat_code': code})


def test_join_preview_shows_who_is_behind_a_code_without_joining():
    alice, _ = register('alice')
    mallory, _ = register('mallory')
    chat = create_chat(alice, is_group=True)

    r = preview(mallory, chat['join_code'])
    assert r.status_code == 200
    assert r.get_json()['chat'] == {'id': chat['id'], 'name': None, 'name_ct': NAME_CT, 'owner': 'alice',
                                    'member_count': 1, 'is_e2ee': True, 'read_only': False, 'already_member': False}
    assert mallory.get(f"/api/chats/{chat['id']}").status_code == 404  # looking is not joining
    conn = psycopg2.connect(TEST_DB)
    cur = conn.cursor()
    cur.execute('SELECT COUNT(*) FROM join_requests')
    assert cur.fetchone()[0] == 0
    conn.close()

    assert preview(alice, chat['join_code']).get_json()['chat']['already_member'] is True
    assert preview(mallory, f"{chat['id']}-wrong").status_code == 404
    assert preview(mallory, 'nonsense').status_code == 400


def test_join_preview_marks_older_chats_read_only_and_is_rate_limited():
    alice, _ = register('alice')
    bob, _ = register('bob')
    legacy = seed_legacy_chat(alice)
    assert preview(bob, legacy['join_code']).get_json()['chat']['read_only'] is True
    statuses = [preview(bob, f"{legacy['id']}-guess{i}").status_code for i in range(61)]
    assert statuses[-1] == 429


def test_login_locations_classify_private_addresses_correctly():
    import auth
    assert auth.get_location_from_ip('172.16.0.5') == 'Private Network'
    assert auth.get_location_from_ip('192.168.1.1') == 'Private Network'
    assert auth.get_location_from_ip('169.254.1.1') == 'Link-Local'
    assert auth.get_location_from_ip('172.200.1.1') == 'Public network'  # public despite the 172 prefix; no IP shown
    assert auth.get_location_from_ip('not-an-ip') == 'Unknown'


def test_names_stored_before_these_rules_are_shown_without_hidden_characters():
    alice, _ = register('alice')
    chat = seed_legacy_chat(alice, name='invoice\u202etxt.exe\u200b')
    shown = alice.get('/api/chats').get_json()['chats'][0]['name']
    assert shown == 'invoicetxt.exe'
    assert alice.post('/api/chats/preview', data={'chat_code': chat['join_code']}).get_json()['chat']['name'] == shown


def test_every_http_error_is_json():
    client = Chat.app.test_client()
    r = client.post('/login', data={'username': 'x' * 70_000})  # over MAX_CONTENT_LENGTH
    assert (r.status_code, r.mimetype) == (413, 'application/json')
    assert client.open('/api/chats', method='BREW').mimetype == 'application/json'


def test_no_source_file_hides_text_with_direction_controls():
    """Trojan Source (CVE-2021-42574): bidi controls make code read differently from how it runs."""
    import os
    import subprocess
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    files = subprocess.run(['git', 'ls-files'], cwd=root, capture_output=True, text=True, check=True).stdout.split()
    controls = {chr(c) for c in [*range(0x202A, 0x202F), *range(0x2066, 0x206A), 0x200E, 0x200F, 0x061C]}
    offenders = []
    for name in files:
        try:
            text = open(os.path.join(root, name), encoding='utf-8').read()
        except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
            continue
        offenders += [name] if controls & set(text) else []
    assert offenders == []


def tags(text):
    return ''.join(chr(0xE0000 + ord(c)) for c in text)


def test_stored_names_are_shown_without_smuggled_tags_but_keep_real_flags():
    alice, _ = register('alice')
    flag, wales = chr(0x1F3F4), chr(0x1F3F4) + tags('gbwls') + chr(0xE007F)
    seed_legacy_chat(alice, name='hi' + flag + tags('hidden') + ' ' + wales)
    assert alice.get('/api/chats').get_json()['chats'][0]['name'] == 'hi' + flag + ' ' + wales


def test_pending_join_list_shows_cleaned_chat_names():
    import e2ee
    with Chat.app.test_request_context():
        cleaned = e2ee.clean_pending_name({'chat_id': 1, 'chat_name': 'pay\u202emoc.evil', 'name_ct': None})
        assert cleaned == {'chat_name': 'paymoc.evil', 'name_ct': None}


def test_chat_names_reach_the_server_only_encrypted():
    alice, _ = register('alice')
    assert alice.post('/api/chats/create', data={'chat_name': 'secret plans'}).status_code == 400  # plaintext refused
    assert alice.post('/api/chats/create', data={'name_ct': 'not base64 <script>'}).status_code == 400
    chat = create_chat(alice, is_group=True)
    assert (chat['name'], chat['name_ct']) == (None, NAME_CT)
    assert alice.get('/api/chats').get_json()['chats'][0]['name_ct'] == NAME_CT
    renamed = 'cmVuYW1lZA' + 'B' * 40
    assert alice.post(f"/api/chats/{chat['id']}/settings", json={'name_ct': renamed}).get_json()['chat']['name_ct'] == renamed
    assert alice.post(f"/api/chats/{chat['id']}/settings", json={'name_ct': 'x'}).status_code == 400
    conn = psycopg2.connect(TEST_DB)
    cur = conn.cursor()
    cur.execute('SELECT chat_name FROM chats WHERE chat_id = %s', (chat['id'],))
    assert cur.fetchone()[0] is None
    conn.close()
