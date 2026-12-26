#!/bin/sh
# Local dev only. Authenticate over the isolated DB network, not a trust socket.
set -eu
: "${DUETVAULT_APP_PASSWORD:?DUETVAULT_APP_PASSWORD is required}"
# Expand inside the container into child environment, never into argv or
# Compose's healthcheck command. No passwords printed or temporary files.
export PGPASSWORD="$DUETVAULT_APP_PASSWORD"
export PGCONNECT_TIMEOUT=2 PGSSLMODE=disable
exec psql -XqAtw -h postgres -U duetvault_app -d duovault -c 'SELECT 1'
