"""Flood resistance: per-IP limits must not be dodged by rotating IPv6 addresses, and signups have a global
ceiling so a botnet spread over many addresses still can't mint accounts without limit."""
import Chat
import security
from test_security import AUTH, SALT, TERMS, register  # noqa: F401  (imports the fixtures' setup)

__all__ = ['register']  # pytest fixture/setup imported for its side effect (keeps pyflakes quiet)


def test_ipv6_addresses_share_a_limit_per_64_block():
    assert security.ip_bucket('2001:db8:1:2:aaaa::1') == security.ip_bucket('2001:db8:1:2:ffff::9')
    assert security.ip_bucket('2001:db8:1:3::1') != security.ip_bucket('2001:db8:1:2::1')
    assert security.ip_bucket('203.0.113.7') == '203.0.113.7'
    assert security.ip_bucket('::ffff:203.0.113.7') == '203.0.113.7'  # IPv4-mapped is the IPv4 address
    assert security.ip_bucket('not an ip') == 'not an ip'


def test_rotating_ipv6_addresses_does_not_reset_the_login_limit(monkeypatch):
    client = Chat.app.test_client()
    statuses = []
    for host in range(21):
        monkeypatch.setattr(security, 'client_ip', lambda host=host: f'2001:db8:0:1::{host + 1:x}')
        statuses.append(client.post('/login', data={'username': 'nobody', 'auth': 'b2' * 32, 'totp_code': '000000'}).status_code)
    assert statuses[-1] == 429


def test_networks_share_a_wider_limit_but_nobody_can_stop_everyone():
    assert security.network_bucket('2001:db8:1:ff00::1') == security.network_bucket('2001:db8:1:1::9')  # one /48
    assert security.network_bucket('203.0.113.7') == security.network_bucket('203.0.113.250')  # one /24
    assert security.network_bucket('203.0.114.7') != security.network_bucket('203.0.113.7')


def test_hopping_between_64s_in_one_48_still_hits_the_signup_limit(monkeypatch):
    client = Chat.app.test_client()
    statuses = []
    for n in range(51):
        monkeypatch.setattr(security, 'client_ip', lambda n=n: f'2001:db8:7:{n:x}::1')  # a new /64 every time
        statuses.append(client.post('/signup', data={**TERMS, 'username': f'hop{n}', 'auth': AUTH,
                                                     'salt': SALT}).status_code)
    assert 429 not in statuses[:50] and statuses[50] == 429
    monkeypatch.setattr(security, 'client_ip', lambda: '198.51.100.9')  # someone else entirely is unaffected
    assert client.post('/signup', data={**TERMS, 'username': 'elsewhere', 'auth': AUTH,
                                        'salt': SALT}).status_code != 429
