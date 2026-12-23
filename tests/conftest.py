"""Shared test setup. Needs a throwaway Postgres (it is wiped before every test):

    TEST_DATABASE_URL=postgresql://postgres@127.0.0.1:5432/shield_test pytest tests/
"""
import os
import sys

import pytest

TEST_DB = os.environ.get('TEST_DATABASE_URL')


def pytest_ignore_collect(collection_path, config):
    # Without a database there is nothing meaningful to run; CI always sets TEST_DATABASE_URL
    return not TEST_DB and collection_path.suffix == '.py' and collection_path.name.startswith('test_')


if TEST_DB:
    from cryptography.fernet import Fernet

    os.environ['DATABASE_URL'] = TEST_DB
    os.environ.setdefault('SECRET_KEY', 'test-secret')
    os.environ.setdefault('MASTER_KEY', Fernet.generate_key().decode())
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture(autouse=True)
def clean_db():
    import psycopg2

    import Chat
    Chat.app.config['SESSION_COOKIE_SECURE'] = False
    conn = psycopg2.connect(TEST_DB)
    cur = conn.cursor()
    # CASCADE reaches every table that references users or chats (E2EE tables included)
    cur.execute('TRUNCATE users, chats, temporary_registrations, rate_limits, retired_usernames RESTART IDENTITY CASCADE')
    conn.commit()
    conn.close()


def sql(statement, params=()):
    """Runs one statement on the test database, past the server; its rows, if it has any."""
    import psycopg2
    conn = psycopg2.connect(TEST_DB)
    try:
        cur = conn.cursor()
        cur.execute(statement, params)
        rows = cur.fetchall() if cur.description else None
        conn.commit()
        return rows
    finally:
        conn.close()
