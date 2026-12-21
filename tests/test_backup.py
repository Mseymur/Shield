"""History backup: the server keeps one sealed blob per person (sealed on their device with a recovery key it never
sees), returns it only to them, and forgets it with the account."""
import Chat
from test_safety import sql
from test_security import register

URL = '/api/account/backup'
BLOB = 'A' * 100 + '_-'


def test_a_backup_is_stored_replaced_and_returned_only_to_its_owner():
    alice, _ = register('alice')
    bob, _ = register('bob')
    assert alice.get(URL).status_code == 404
    assert alice.put(URL, json={'backup': BLOB}).status_code == 200
    assert alice.put(URL, json={'backup': 'C' * 3_000_000}).status_code == 200  # a real history is megabytes
    assert alice.put(URL, json={'backup': BLOB + 'B'}).status_code == 200  # one per person: replaced
    got = alice.get(URL).get_json()
    assert got['backup'] == BLOB + 'B' and got['updated_at']
    assert alice.get(URL + '?meta=1').get_json() == {'updated_at': got['updated_at']}  # no megabytes for a status
    assert bob.get(URL).status_code == 404
    assert Chat.app.test_client().get(URL).status_code == 401


def test_only_sealed_looking_data_of_a_bounded_size_is_accepted():
    alice, _ = register('alice')
    for bad in ('', 'has spaces in it', '{"plaintext": true}', 123, None, 'A' * 4_000_001):
        assert alice.put(URL, json={'backup': bad}).status_code in (400, 413), str(bad)[:20]


def test_a_backup_can_be_deleted_and_goes_with_the_account():
    alice, secret = register('alice')
    alice.put(URL, json={'backup': BLOB})
    assert alice.delete(URL).status_code == 200
    assert alice.get(URL).status_code == 404
    alice.put(URL, json={'backup': BLOB})
    sql("DELETE FROM users WHERE username = 'alice'")
    assert sql('SELECT COUNT(*) FROM history_backups')[0][0] == 0


def test_the_stored_data_page_shows_the_backups_size_not_its_contents():
    alice, _ = register('alice')
    alice.put(URL, json={'backup': BLOB})
    stored = alice.get('/api/account/stored').get_json()['history_backup']
    assert stored['size_bytes'] == len(BLOB) and 'backup' not in stored


def test_backups_are_rate_limited():
    alice, _ = register('alice')
    codes = [alice.put(URL, json={'backup': BLOB}).status_code for _ in range(31)]
    assert codes[-1] == 429 and codes[0] == 200
