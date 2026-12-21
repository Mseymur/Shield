"""Update notices (client_policy.py): the server names the current and the oldest safe desktop version, and refuses
desktop apps older than that everywhere except the policy itself. Web clients are never refused by version."""
import Chat
import client_policy
from test_security import register

OLD = {'X-Shield-Client': 'desktop/1.0.1'}


def test_policy_is_public_and_names_versions_only(monkeypatch):
    monkeypatch.setenv('VERCEL_GIT_COMMIT_SHA', 'abc123')
    r = Chat.app.test_client().get('/api/client-policy')
    assert r.status_code == 200
    assert r.get_json() == {
        'desktop': {'latest': client_policy.DESKTOP_LATEST, 'minimum': client_policy.DESKTOP_MINIMUM},
        'web': {'build': 'abc123', 'reload_required': False},
    }


def test_versions_are_strict():
    assert client_policy.parse_version('1.0.2') == (1, 0, 2)
    for bad in ('', '1.0', '1.0.2.3', 'v1.0.2', '01.0.2', '1.0.2-beta', '1.0.2\n', '１.0.2', '٣.0.0', None):
        assert client_policy.parse_version(bad) is None, bad


def test_an_old_desktop_app_is_refused_everywhere_but_the_policy(monkeypatch):
    monkeypatch.setattr(client_policy, 'DESKTOP_MINIMUM', '1.0.2')
    client, _ = register('alice')
    r = client.get('/api/chats', headers=OLD)
    assert r.status_code == 426
    assert r.get_json()['code'] == 'update_required' and r.get_json()['minimum'] == '1.0.2'
    assert Chat.app.test_client().post('/login', data={'username': 'alice'}, headers=OLD).status_code == 426
    assert client.get('/api/client-policy', headers=OLD).status_code == 200


def test_current_desktop_apps_and_web_clients_pass(monkeypatch):
    monkeypatch.setattr(client_policy, 'DESKTOP_MINIMUM', '1.0.2')
    client, _ = register('alice')
    for headers in ({'X-Shield-Client': 'desktop/1.0.2'}, {'X-Shield-Client': 'desktop/1.10.0'}, {},
                    {'X-Shield-Client': 'web/0.0.1'}):
        assert client.get('/api/chats', headers=headers).status_code == 200, headers


def test_a_desktop_version_that_does_not_parse_counts_as_too_old(monkeypatch):
    monkeypatch.setattr(client_policy, 'DESKTOP_MINIMUM', '1.0.2')
    client, _ = register('alice')
    for garbage in ('desktop/', 'desktop/latest', 'desktop/9.9', 'desktop/2.0.0 ', 'desktop/2.0.0-rc1'):
        assert client.get('/api/chats', headers={'X-Shield-Client': garbage}).status_code == 426, garbage


def test_the_web_can_be_told_to_reload(monkeypatch):
    monkeypatch.setenv('WEB_RELOAD_REQUIRED', '1')
    assert Chat.app.test_client().get('/api/client-policy').get_json()['web']['reload_required'] is True


def test_desktop_apps_without_the_header_are_known_by_their_user_agent(monkeypatch):
    # 1.0.2 sends no X-Shield-Client, only its session's User-Agent: "ShieldDesktop/<version> (<platform>)"
    monkeypatch.setattr(client_policy, 'DESKTOP_MINIMUM', '1.0.3')
    client, _ = register('alice')
    for agent, status in (('ShieldDesktop/1.0.2 (macOS)', 426), ('ShieldDesktop/1.0.2 (Windows)', 426),
                          ('ShieldDesktop/1.0.3 (macOS)', 200), ('ShieldDesktop/x (macOS)', 426),
                          ('Mozilla/5.0 (Macintosh) AppleWebKit/537.36 Chrome/141.0 Safari/537.36', 200),
                          ('Mozilla/5.0 ShieldDesktop/1.0.0 (macOS)', 200)):  # only at the start, as the app sets it
        assert client.get('/api/chats', headers={'User-Agent': agent}).status_code == status, agent


def test_sign_in_history_names_the_desktop_app():
    from auth import _describe_user_agent
    assert _describe_user_agent('ShieldDesktop/1.0.4 (macOS)') == ('Shield app', 'macOS')
    assert _describe_user_agent('ShieldDesktop/1.0.4 (Windows)') == ('Shield app', 'Windows')
