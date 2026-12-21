"""Who may let someone into an end-to-end encrypted chat.

group      Someone new comes in only once every member has approved them. Each approval is signed by the member's
           device over the exact key package; the adder carries all of them in the commit and every device verifies
           them, so this holds even if the server lies. Any member can say no.
community  Only the owner adds and removes people. Members' devices enforce this too: a community's MLS group id
           ends in "-community", and their commit policy refuses adds and removals by anyone else.

A member's own new device (they signed in elsewhere) is not a newcomer: any member's device adds it without a
vote, in either kind, and every device shows "<name> signed in on a new device".
"""
COMMUNITY = 'community'
APPROVAL_EPOCHS = 2  # an approval counts in the epoch it was signed in and the next one (mls.js: APPROVAL_EPOCHS)
NOT_ALLOWED = 'Only the owner adds people to a community'
WAITING = 'Waiting for every member to approve'


def _voters(cur, chat, requester_id):
    cur.execute('''SELECT user1_id AS user_id FROM chats WHERE chat_id = %s
                   UNION SELECT user_id FROM chat_members WHERE chat_id = %s''', (chat['chat_id'], chat['chat_id']))
    return sorted(row['user_id'] for row in cur.fetchall() if row['user_id'] != requester_id)


def _fresh(chat):
    return chat['mls_epoch'] - (APPROVAL_EPOCHS - 1)


def _approvals(cur, chat, request_id):
    """Approvals still counting: given in this epoch or the one before."""
    cur.execute('SELECT user_id FROM join_request_approvals WHERE request_id = %s AND epoch >= %s',
                (request_id, _fresh(chat)))
    return {row['user_id'] for row in cur.fetchall()}


def status(cur, chat, req):
    """{required, approved_by, ready} for a join request row with user_id and is_member."""
    if req['is_member'] or chat['kind'] == COMMUNITY:
        return {'required': [] if req['is_member'] else [chat['owner_id']], 'approved_by': [], 'ready': True, 'needs_group': False}
    voters = _voters(cur, chat, req['user_id'])
    approved = sorted(_approvals(cur, chat, req['id']) & set(voters))
    cur.execute('''SELECT user_id, device_id, signature, epoch FROM join_request_approvals
                   WHERE request_id = %s AND signature IS NOT NULL AND epoch >= %s ORDER BY user_id''',
                (req['id'], _fresh(chat)))
    signed = [dict(row) for row in cur.fetchall()]  # the adder puts these in its commit; devices verify them
    # A chat still set to two people can't take a third: not ready (so no device keeps trying an add the commit check
    # refuses) until its owner allows more people
    needs_group = not chat['is_group'] and _people(cur, chat) >= 2
    return {'required': voters, 'approved_by': approved, 'ready': approved == voters and not needs_group,
            'approvals': signed, 'needs_group': needs_group}


def _people(cur, chat):
    cur.execute('SELECT COUNT(*) AS n FROM chat_members WHERE chat_id = %s AND user_id <> %s', (chat['chat_id'], chat['owner_id']))
    return 1 + cur.fetchone()['n']


def admit_error(cur, chat, req, actor_id):
    """None if actor_id may add this request's device now, else (message, status)."""
    if req['is_member']:
        return None  # they signed in on another device: any member's device adds it
    if chat['kind'] == COMMUNITY:
        return None if actor_id == chat['owner_id'] else (NOT_ALLOWED, 403)
    missing = set(_voters(cur, chat, req['user_id'])) - _approvals(cur, chat, req['id']) - {actor_id}
    return (WAITING, 409) if missing else None


def may_handle(chat, req, actor_id):
    """Seeing and declining a request: anyone in a group; in a community the owner, or the member it's for, except
    that any member sees a member's new device (their devices add it automatically)."""
    return chat['kind'] != COMMUNITY or req['is_member'] or actor_id in (chat['owner_id'], req['user_id'])
