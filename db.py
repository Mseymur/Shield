"""The only way to get a database connection: commit on success, roll back on error, always close."""
import contextlib
import os
from datetime import datetime, timezone

import psycopg2
import psycopg2.extras
from flask import g, has_request_context

DATABASE_URL = os.environ.get('DATABASE_URL')
if not DATABASE_URL:
    raise RuntimeError('DATABASE_URL environment variable not set')


def utc_now():
    return datetime.now(timezone.utc).isoformat()


@contextlib.contextmanager
def db():
    """Yield a dict cursor inside one transaction. One request reuses its connection for each transaction in turn
    (opening one takes longer than most queries); a nested db() gets its own, so it commits by itself."""
    conn = (has_request_context() and g.pop('idle_connection', None)) or psycopg2.connect(
        DATABASE_URL, cursor_factory=psycopg2.extras.RealDictCursor)
    try:
        yield conn.cursor()
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        if has_request_context() and not conn.closed and 'idle_connection' not in g:
            g.idle_connection = conn
        else:
            conn.close()


def close_idle_connection(_error=None):
    """After each request (Chat.py)."""
    conn = g.pop('idle_connection', None)
    if conn:
        conn.close()
