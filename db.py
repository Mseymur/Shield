"""The only way to get a database connection: commit on success, roll back on error, always close."""
import contextlib
import os
from datetime import datetime, timezone

import psycopg2
import psycopg2.extras

DATABASE_URL = os.environ.get('DATABASE_URL')
if not DATABASE_URL:
    raise RuntimeError('DATABASE_URL environment variable not set')


def utc_now():
    return datetime.now(timezone.utc).isoformat()


@contextlib.contextmanager
def db():
    """Yield a dict cursor inside one transaction."""
    conn = psycopg2.connect(DATABASE_URL, cursor_factory=psycopg2.extras.RealDictCursor)
    try:
        yield conn.cursor()
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()
