# Contributing to Shield

Thanks for helping. Shield is security software, so changes get careful review. Small, focused pull requests
are merged fastest.

## Reporting security issues

**Do not open a public issue for a vulnerability.** Follow [SECURITY.md](SECURITY.md).

## Development setup

Prerequisites: Python 3.12, Node 22, PostgreSQL 13+.

```bash
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt pytest
(cd frontend && npm ci)
cp .env.example .env    # then fill in the values (see the README)
set -a; . ./.env; set +a
./start.sh              # Flask on :5002, the web client on :3000
```

## Before you open a pull request

Run what CI runs (`.github/workflows/ci.yml`):

```bash
TEST_DATABASE_URL=postgresql://localhost/shield_test pytest tests/   # wipes that database: use a throwaway one
TEST_DATABASE_URL=postgresql://localhost/shield_test SHIELD_PYTHON=$(which python) node --test frontend/e2ee-tests/*.test.mjs
(cd frontend && npm run lint && npm test && npm run build)
(cd desktop && npm ci && npm test)
```

- The test database must use UTF-8 encoding (`createdb -E UTF8 -T template0 shield_test`), and the tests run
  from a git checkout.
- Add a test for every bug fix and every new behaviour. Security fixes need a regression test that fails
  without the fix.
- Keep the README and `docs/security/` accurate. If a change alters what the server can see or store, say so in
  the pull request and update the docs in the same change.
- Pin new dependencies to exact versions and explain why the dependency is needed. Fewer is better.
- Commit messages: `<type>: <description>`, where type is one of feat, fix, refactor, docs, test, chore, perf, ci.

## Licence

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
