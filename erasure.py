"""Erasing an account: used when someone deletes their account and when an inactive account expires.

The person disappears as if they had never been in a chat: their messages go from the server (ciphertext of
end-to-end encrypted chats included), every chat they own goes for everyone, and each chat they were a member of
records the erasure so members' devices delete their decrypted copies too. Their MLS commits stay, anonymised:
every other member needs them to reach later epochs. Copies someone already took (a screenshot, a modified app)
are out of anyone's reach; Shield can only stop honest software from keeping them.
"""


def erase_account(cur, user_id):
    # Chats they were in but don't own: tell members' devices to forget them
    cur.execute('''INSERT INTO e2ee_erasures (chat_id, user_id)
                   SELECT c.chat_id, %s FROM chats c
                   WHERE c.is_e2ee AND c.user1_id <> %s AND (c.user2_id = %s OR EXISTS (
                       SELECT 1 FROM chat_members m WHERE m.chat_id = c.chat_id AND m.user_id = %s))
                   ON CONFLICT DO NOTHING''', (user_id, user_id, user_id, user_id))
    cur.execute("DELETE FROM mls_messages WHERE sender_user_id = %s AND kind = 'application'", (user_id,))
    cur.execute('UPDATE mls_messages SET sender_user_id = NULL WHERE sender_user_id = %s', (user_id,))
    # Messages they sent in legacy chats, plus every message in chats they own (that FK has no cascade)
    cur.execute('''DELETE FROM messages
                   WHERE sender_id = %s OR chat_id IN (SELECT chat_id FROM chats WHERE user1_id = %s)''',
                (user_id, user_id))
    cur.execute('DELETE FROM chat_members WHERE user_id = %s', (user_id,))
    cur.execute('UPDATE chats SET user2_id = NULL WHERE user2_id = %s', (user_id,))
    # Owned chats cascade to members, E2EE ciphertext, welcomes and join requests;
    # the user row cascades to devices, key packages, sessions, passkeys, login history and departures.
    cur.execute('DELETE FROM chats WHERE user1_id = %s', (user_id,))
    # Retire the name forever, so nobody can later sign up as this person to their old contacts
    cur.execute('''INSERT INTO retired_usernames (skeleton) SELECT username_skeleton FROM users WHERE id = %s
                   ON CONFLICT DO NOTHING''', (user_id,))
    cur.execute('DELETE FROM users WHERE id = %s', (user_id,))
