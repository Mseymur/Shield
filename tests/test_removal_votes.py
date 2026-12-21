"""Removal votes (removal_votes.py): in a group, a member can propose removing someone, and a non-owner may then
commit the removal only once every other member has signed yes. The person concerned never sees the vote. The
server checks completeness; members' devices verify the signatures themselves."""
import secrets
import time

import psycopg2

import removal_votes
from conftest import TEST_DB
from test_e2ee import (FAKE_SIGNATURE, commit_blob, device, e2ee_chat, register, request_and_approve, reset_rate_limits,
                       upload_key_packages)


DAY_MS = 24 * 3600 * 1000


def when(days):
    return int(time.time() * 1000) + int(days * DAY_MS)


def sql(query, args=()):
    conn = psycopg2.connect(TEST_DB)
    cur = conn.cursor()
    cur.execute(query, args)
    conn.commit()
    conn.close()


def group_of_four():
    """alice (owner), bob, carol, dave in a group at epoch 3: {name: (client, device)}"""
    people = {}
    for name in ('alice', 'bob', 'carol', 'dave'):
        client, _ = register(name)
        dev = device(client, name)
        upload_key_packages(client, dev['device_id'], [f'{name}-kp'])
        people[name] = (client, dev)
    alice = people['alice'][0]
    chat = e2ee_chat(alice)
    inside = []
    for epoch, name in enumerate(('bob', 'carol', 'dave')):
        client, dev = people[name]
        request_and_approve(alice, client, chat, dev['device_id'], epoch=epoch,
                            voters=[(people[v][0], people[v][1]['device_id']) for v in inside])
        inside.append(name)
    return chat, people


def ids(people, *names):
    return [people[n][1]['user_id'] for n in names]


def member_set(people, *names):
    return sorted(ids(people, *(names or ('alice', 'bob', 'carol', 'dave'))))


def start(people, chat, starter, target, vote_fields=None, **extra):
    """The client's wire format: the signed vote itself, plus the starter's device and signature."""
    client, dev = people[starter]
    proposal = {'id': secrets.token_hex(16), 'targetId': ids(people, target)[0], 'memberSet': member_set(people),
                'expiresAt': when(1), 'epoch': 3, **(vote_fields or {})}
    return client.post(f"/api/e2ee/chats/{chat['id']}/removal-votes",
                       json={'vote': proposal, 'device_id': dev['device_id'], 'sig': FAKE_SIGNATURE, **extra})


def votes(people, chat, who):
    r = people[who][0].get(f"/api/e2ee/chats/{chat['id']}/removal-votes")
    assert r.status_code == 200, r.get_json()
    return r.get_json()['votes']


def vote(people, chat, who, vote_id, answer='yes'):
    client, dev = people[who]
    return client.post(f"/api/e2ee/chats/{chat['id']}/removal-votes/{vote_id}/{answer}",
                       json={'device_id': dev['device_id'], 'sig': FAKE_SIGNATURE})


def remove(people, chat, who, target, vote_id=None, epoch=3):
    return people[who][0].post(f"/api/e2ee/chats/{chat['id']}/commits", json={
        'epoch': epoch, 'commit': commit_blob(chat['id'], epoch), 'remove_user_ids': ids(people, target),
        **({'removal_vote_id': vote_id} if vote_id else {})})


def test_a_member_removes_someone_once_everyone_else_signed_and_the_target_never_sees_it():
    chat, people = group_of_four()
    r = start(people, chat, 'carol', 'dave')
    assert r.status_code == 201, r.get_json()
    vote_id = r.get_json()['vote']['id']

    assert votes(people, chat, 'dave') == []  # the person concerned sees nothing
    [seen] = votes(people, chat, 'bob')
    assert seen['vote']['id'] == vote_id and seen['vote']['targetId'] == ids(people, 'dave')[0]
    assert seen['vote']['memberSet'] == member_set(people) and seen['vote']['epoch'] == 3
    assert seen['started_by'] == ids(people, 'carol')[0]
    assert [s['userId'] for s in seen['signatures']] == ids(people, 'carol')  # the starter's yes
    assert seen['signatures'][0]['sig'] == FAKE_SIGNATURE
    assert vote(people, chat, 'dave', vote_id).status_code == 404

    assert remove(people, chat, 'carol', 'dave').status_code == 403  # no vote named
    assert remove(people, chat, 'carol', 'dave', vote_id).status_code == 403  # bob and alice haven't signed
    assert vote(people, chat, 'bob', vote_id).status_code == 200
    assert vote(people, chat, 'bob', vote_id).status_code == 409  # once
    assert remove(people, chat, 'carol', 'dave', vote_id).status_code == 403
    assert vote(people, chat, 'alice', vote_id).status_code == 200
    assert remove(people, chat, 'carol', 'bob', vote_id).status_code == 403  # the vote was about dave
    assert remove(people, chat, 'bob', 'dave', vote_id).status_code == 200  # any member may now commit it
    assert people['dave'][0].get(f"/api/e2ee/chats/{chat['id']}/messages").status_code == 404
    assert votes(people, chat, 'carol') == []  # closed with the removal


def test_one_no_ends_the_vote_for_everyone():
    chat, people = group_of_four()
    vote_id = start(people, chat, 'carol', 'dave').get_json()['vote']['id']
    assert vote(people, chat, 'bob', vote_id, 'no').status_code == 200
    assert votes(people, chat, 'alice') == []
    assert remove(people, chat, 'carol', 'dave', vote_id).status_code == 403


def test_a_vote_must_describe_the_chat_as_it_is():
    chat, people = group_of_four()
    assert start(people, chat, 'carol', 'dave', {'memberSet': member_set(people, 'alice', 'bob', 'carol')}).status_code == 409
    for bad in (when(8), when(-1), '1777000000000', 1.5, None, True):
        assert start(people, chat, 'carol', 'dave', {'expiresAt': bad}).status_code == 400, bad
    for bad in ('ABC', 'g' * 32, secrets.token_hex(16).upper(), None):
        assert start(people, chat, 'carol', 'dave', {'id': bad}).status_code == 400, bad
    unsorted = list(reversed(member_set(people)))
    for bad in (unsorted, member_set(people) + member_set(people)[:1], ['1', '2'], 'all', None):
        assert start(people, chat, 'carol', 'dave', {'memberSet': bad}).status_code in (400, 409), bad
    assert start(people, chat, 'carol', 'dave', {'epoch': 'three'}).status_code == 400
    assert start(people, chat, 'carol', 'carol').status_code == 400  # yourself: just leave
    assert start(people, chat, 'carol', 'alice').status_code == 400  # the owner can't be removed
    other_client, other_dev = people['bob']
    assert start(people, chat, 'carol', 'dave', device_id=other_dev['device_id']).status_code == 404  # not her device
    assert start(people, chat, 'carol', 'dave', sig='not base64!').status_code == 400
    r = start(people, chat, 'carol', 'dave')
    assert r.status_code == 201
    assert start(people, chat, 'bob', 'dave').status_code == 409  # one open vote per person
    assert start(people, chat, 'bob', 'bob', {'id': r.get_json()['vote']['id']}).status_code in (400, 409)


def test_a_membership_change_or_expiry_closes_the_vote():
    chat, people = group_of_four()
    vote_id = start(people, chat, 'carol', 'dave').get_json()['vote']['id']
    eve, _ = register('eve')
    eve_dev = device(eve, 'eve')
    upload_key_packages(eve, eve_dev['device_id'], ['eve-kp'])
    request_and_approve(people['alice'][0], eve, chat, eve_dev['device_id'], epoch=3,
                        voters=[(people[n][0], people[n][1]['device_id']) for n in ('bob', 'carol', 'dave')])
    assert votes(people, chat, 'bob') == []  # the members it was put to are no longer the members
    assert vote(people, chat, 'bob', vote_id).status_code == 404

    members = sorted(ids(people, 'alice', 'bob', 'carol', 'dave') + [eve_dev['user_id']])
    r = start(people, chat, 'carol', 'dave', {'memberSet': members})
    assert r.status_code == 201
    sql('UPDATE removal_votes SET expires_at_ms = 1 WHERE id = %s', (r.get_json()['vote']['id'],))
    assert votes(people, chat, 'bob') == []


def test_only_groups_and_only_members():
    chat, people = group_of_four()
    outsider, _ = register('mallory')
    assert outsider.get(f"/api/e2ee/chats/{chat['id']}/removal-votes").status_code == 404
    sql("UPDATE chats SET kind = 'community' WHERE chat_id = %s", (chat['id'],))
    assert start(people, chat, 'carol', 'dave').status_code == 400  # communities: the owner decides


def test_starting_votes_is_rate_limited():
    reset_rate_limits()
    chat, people = group_of_four()
    for _ in range(removal_votes.STARTS_PER_DAY):
        vote_id = start(people, chat, 'carol', 'dave').get_json()['vote']['id']
        vote(people, chat, 'bob', vote_id, 'no')
    assert start(people, chat, 'carol', 'dave').status_code == 429
