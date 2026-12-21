#!/bin/bash
# Local development: Flask API on :5002 and the React dev server on :3000 (which proxies /api to Flask).
# Needs DATABASE_URL, SECRET_KEY and MASTER_KEY in the environment; schema migrations run on start-up.
set -e
cd "$(dirname "$0")"
[ -f venv/bin/activate ] && source venv/bin/activate

FLASK_ENV=development python3 Chat.py &
BACKEND_PID=$!
(cd frontend && npm start) &
FRONTEND_PID=$!

trap 'kill $BACKEND_PID $FRONTEND_PID 2>/dev/null; exit' SIGINT SIGTERM
echo "Shield running: http://localhost:3000 (Ctrl+C to stop)"
wait
