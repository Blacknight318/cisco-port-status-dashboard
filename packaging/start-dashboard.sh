#!/usr/bin/env sh
set -eu

APP_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
: "${CREDENTIALS_ENCRYPTION_KEY:?Set this protected environment variable before starting the dashboard.}"
exec "$APP_DIR/cisco-port-status-dashboard"
