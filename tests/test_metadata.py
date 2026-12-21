"""Metadata Shield keeps about sign-ins: as little as still lets people spot a sign-in that wasn't them."""
import psycopg2

import auth
import Chat
from conftest import TEST_DB
from migrate import housekeeping
from test_security import AUTH, code_for, register


def stored_addresses(username):
    conn = psycopg2.connect(TEST_DB)
    cur = conn.cursor()
    cur.execute('''SELECT h.ip_address FROM login_history h JOIN users u ON u.id = h.user_id
                   WHERE u.username = %s''', (username,))
    rows = [row[0] for row in cur.fetchall()]
    conn.close()
    return rows


def test_sign_in_history_keeps_the_network_not_the_address(monkeypatch):
    _, secret = register('alice')
    for address, network in (('203.0.113.77', '203.0.113.0/24'), ('2001:db8:1:2:3:4:5:6', '2001:db8:1::/48')):
        monkeypatch.setattr(auth, 'client_ip', lambda address=address: address)
        Chat.app.test_client().post('/login', data={'username': 'alice', 'auth': AUTH,
                                                    'totp_code': code_for(secret, 1 if '.' in address else 2)})
        assert network in stored_addresses('alice')
    assert not any(a in ('203.0.113.77', '2001:db8:1:2:3:4:5:6') for a in stored_addresses('alice'))


def test_sign_in_history_is_kept_30_days():
    register('alice')
    conn = psycopg2.connect(TEST_DB)
    conn.cursor().execute("UPDATE login_history SET timestamp = (now() - interval '31 days')::text")
    conn.commit()
    conn.close()
    housekeeping()
    assert stored_addresses('alice') == []
