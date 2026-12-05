#!/usr/bin/env sh
# The Fernet key must be injected separately from the encrypted .env blobs.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

: "${CREDENTIALS_ENCRYPTION_KEY:?Set this via a protected process environment or secret manager.}"

if [ ! -x .venv/bin/python ]; then
  if command -v uv >/dev/null 2>&1; then
    uv venv .venv
    uv pip install --python .venv/bin/python --no-deps -r requirements.txt
    uv pip check --python .venv/bin/python
  else
    python3 -m venv .venv
    .venv/bin/python -m pip install --upgrade pip
    .venv/bin/python -m pip install --no-deps -r requirements.txt
    .venv/bin/python -m pip check
  fi
fi

exec .venv/bin/python -m uvicorn app:app --host 127.0.0.1 --port 8787
