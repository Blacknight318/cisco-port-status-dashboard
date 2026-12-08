#!/usr/bin/env sh
set -eu

# Interactive setup helpers must run before the Fernet key exists. The normal
# dashboard process must not start without the separately injected key.
if [ "$#" -ge 3 ] && [ "$1" = "python" ] && [ "$2" = "-m" ] && [ "$3" = "app" ]; then
  : "${CREDENTIALS_ENCRYPTION_KEY:?Load the separate Fernet key into the Compose environment before starting the dashboard.}"
fi

exec "$@"
