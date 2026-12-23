"""Photo blobs (media.py): members upload ciphertext (the key and the type travel inside the encrypted message), every
other member device fetches it once, and the server deletes it as soon as the last one has, or after 7 days. Files
never pile up on the server."""
import psycopg2

import media
from conftest import TEST_DB
from migrate import housekeeping
from test_e2ee import device, register, reset_rate_limits, setup_pair, request_and_approve

BLOB = bytes(range(256)) * 40  # stands in for ciphertext


def sql(query, args=()):
    conn = psycopg2.connect(TEST_DB)
    cur = conn.cursor()
    cur.execute(query, args)
    rows = cur.fetchall() if cur.description else None
    conn.commit()
    conn.close()
    return rows


def pair_in_chat():
    alice, bob, alice_dev, bob_dev, chat = setup_pair()
    request_and_approve(alice, bob, chat, bob_dev['device_id'], epoch=0)
    return alice, bob, alice_dev['device_id'], bob_dev['device_id'], chat['id']


def upload(client, chat_id, device_id, data=BLOB, content_type='application/octet-stream'):
    return client.post(f'/api/e2ee/chats/{chat_id}/media?device_id={device_id}', data=data,
                       headers={'Content-Type': content_type})


def fetch(client, chat_id, media_id, device_id):
    return client.get(f'/api/e2ee/chats/{chat_id}/media/{media_id}?device_id={device_id}')


def test_a_photo_is_deleted_once_every_other_member_device_has_it():
    alice, bob, alice_dev, bob_dev, chat_id = pair_in_chat()
    bob_phone = device(bob, 'bob-phone')['device_id']
    r = upload(alice, chat_id, alice_dev)
    assert r.status_code == 200, r.get_json()
    media_id = r.get_json()['id']

    got = fetch(bob, chat_id, media_id, bob_dev)
    assert got.status_code == 200 and got.data == BLOB
    assert got.headers['Cache-Control'] == 'no-store' and got.mimetype == 'application/octet-stream'
    assert sql('SELECT count(*) FROM media_blobs') == [(1,)]  # bob's phone hasn't fetched it yet
    assert fetch(bob, chat_id, media_id, bob_phone).data == BLOB
    assert sql('SELECT count(*) FROM media_blobs') == [(0,)]  # everyone has it: gone from the server
    assert fetch(bob, chat_id, media_id, bob_dev).status_code == 404


def test_only_members_with_their_own_device_upload_or_fetch():
    alice, bob, alice_dev, bob_dev, chat_id = pair_in_chat()
    mallory, _ = register('mallory')
    mallory_dev = device(mallory, 'mallory')['device_id']
    assert upload(mallory, chat_id, mallory_dev).status_code == 404
    media_id = upload(alice, chat_id, alice_dev).get_json()['id']
    assert fetch(mallory, chat_id, media_id, mallory_dev).status_code == 404
    assert upload(bob, chat_id, alice_dev).status_code == 404  # someone else's device
    assert fetch(bob, chat_id, media_id, alice_dev).status_code == 404
    assert fetch(bob, chat_id + 1000, media_id, bob_dev).status_code == 404


def test_uploads_are_raw_ciphertext_of_at_most_2_mb():
    alice, _, alice_dev, _, chat_id = pair_in_chat()
    assert upload(alice, chat_id, alice_dev, data=b'').status_code == 400
    assert upload(alice, chat_id, alice_dev, content_type='image/jpeg').status_code == 415
    assert upload(alice, chat_id, alice_dev, data=b'x' * (media.MAX_BYTES + 1)).status_code == 413
    assert upload(alice, chat_id, alice_dev, data=b'x' * media.MAX_BYTES).status_code == 200


def test_the_uploader_can_delete_and_nobody_else():
    alice, bob, alice_dev, bob_dev, chat_id = pair_in_chat()
    media_id = upload(alice, chat_id, alice_dev).get_json()['id']
    assert bob.post(f'/api/e2ee/chats/{chat_id}/media/{media_id}/delete').status_code == 404
    assert alice.post(f'/api/e2ee/chats/{chat_id}/media/{media_id}/delete').status_code == 200
    assert fetch(bob, chat_id, media_id, bob_dev).status_code == 404


def test_week_old_photos_are_swept_and_leaving_the_chat_stops_access():
    alice, bob, alice_dev, bob_dev, chat_id = pair_in_chat()
    old = upload(alice, chat_id, alice_dev).get_json()['id']
    fresh = upload(alice, chat_id, alice_dev).get_json()['id']
    sql("UPDATE media_blobs SET created_at = now() - interval '7 days 1 minute' WHERE id = %s", (old,))
    housekeeping()
    assert sql('SELECT id FROM media_blobs ORDER BY id') == [(fresh,)]
    sql('DELETE FROM chat_members WHERE chat_id = %s', (chat_id,))
    assert fetch(bob, chat_id, fresh, bob_dev).status_code == 404


def test_uploads_are_rate_limited_and_capped_per_person():
    reset_rate_limits()
    alice, _, alice_dev, _, chat_id = pair_in_chat()
    for _ in range(media.UPLOADS_PER_HOUR):
        assert upload(alice, chat_id, alice_dev, data=b'x').status_code == 200
    assert upload(alice, chat_id, alice_dev, data=b'x').status_code == 429
    reset_rate_limits()
    sql('UPDATE media_blobs SET size = %s', (media.MAX_BYTES_PER_USER,))
    r = upload(alice, chat_id, alice_dev, data=b'x')
    assert r.status_code == 507 and 'your photos' in r.get_json()['error']  # hers, stored but not yet fetched: full


def test_photos_stop_before_they_could_crowd_out_chats(monkeypatch):
    alice, bob, alice_dev, bob_dev, chat_id = pair_in_chat()
    half = media.MAX_BYTES_TOTAL // 2
    hers, older, newer = (upload(c, chat_id, d, data=b'x').get_json()['id']
                          for c, d in ((alice, alice_dev), (bob, bob_dev), (bob, bob_dev)))
    sql('UPDATE media_blobs SET size = 10 WHERE id = %s', (hers,))
    sql('UPDATE media_blobs SET size = %s WHERE id IN (%s, %s)', (half, older, newer))  # everyone's photos: full
    # Bob holds the most: he can't add more, and his oldest makes room for Alice, who holds next to nothing
    monkeypatch.setattr(media, 'MAX_BYTES_PER_USER', media.MAX_BYTES_TOTAL * 2)
    r = upload(bob, chat_id, bob_dev, data=b'x')
    assert r.status_code == 507 and r.get_json()['error'] == media.STORAGE_FULL
    assert upload(alice, chat_id, alice_dev, data=b'x').status_code == 200
    left = [row[0] for row in sql('SELECT id FROM media_blobs ORDER BY id')]
    assert older not in left and hers in left and newer in left

    # Making room deletes nothing when it wouldn't be enough
    sql('UPDATE media_blobs SET size = CASE WHEN id = %s THEN %s ELSE 0 END', (newer, half * 2))
    monkeypatch.setattr(media, 'MAX_BYTES_PER_USER', half * 4)
    sql('UPDATE media_blobs SET size = %s WHERE id = %s', (half * 2 - 1, hers))
    assert upload(alice, chat_id, alice_dev, data=b'x').status_code == 507
    assert [row[0] for row in sql('SELECT id FROM media_blobs ORDER BY id')] == left


def test_a_download_that_broke_off_can_be_tried_again():
    alice, bob, alice_dev, bob_dev, chat_id = pair_in_chat()
    media_id = upload(alice, chat_id, alice_dev).get_json()['id']
    url = f'/api/e2ee/chats/{chat_id}/media/{media_id}'
    for _ in range(2):  # the first answer never arrived
        assert bob.get(f'{url}?device_id={bob_dev}&keep=1').data == BLOB
    assert bob.post(f'{url}/received?device_id={alice_dev}').status_code == 404  # only for one's own device
    for _ in range(2):  # so may the confirmation's answer
        assert bob.post(f'{url}/received?device_id={bob_dev}').status_code == 200
    assert sql('SELECT count(*) FROM media_blobs') == [(0,)]


def test_what_shield_stores_counts_your_photos():
    alice, _, alice_dev, _, chat_id = pair_in_chat()
    upload(alice, chat_id, alice_dev)
    stored = alice.get('/api/account/stored').get_json()
    assert stored['media'] == {'count': 1, 'size_bytes': len(BLOB)}
