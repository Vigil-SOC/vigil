#!/bin/sh
# Check the three database passwords, apply the schema, then set vigil_app's
# and vigil_agent's passwords. The check runs before core.upgrade logs in, so
# an empty, shared or published password never reaches the schema. A non-zero
# exit at any step stops here, and nothing waiting on this container starts.
set -eu
sh /vigil-app-password.sh --check
dir="${VIGIL_UPGRADE_DIR:?VIGIL_UPGRADE_DIR is required}"
point="$dir/restore-point"
if [ -s "$point" ]; then
    id=$(tr -d '[:space:]' < "$point")
else
    id=""
fi
# core.upgrade reads the owner password through POSTGRES_PASSWORD_FILE.
if [ -n "$id" ]; then
    python -m core.upgrade --restore-point "$id"
else
    python -m core.upgrade
fi
# Clients 16 and 19 are installed off PATH (see Dockerfile.backend); 16 is
# enough for vigil-app-password.sh's psql. core.backup picks its own per server.
export PATH="/usr/lib/postgresql/16/bin:${PATH}"
export PGHOST="${POSTGRES_HOST:?}"
export PGPORT="${POSTGRES_PORT:-5432}"
export PGUSER="${POSTGRES_USER:?}"
export PGDATABASE="${POSTGRES_DB:?}"
exec sh /vigil-app-password.sh
