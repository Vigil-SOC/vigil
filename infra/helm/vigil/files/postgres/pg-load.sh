#!/bin/bash
# /docker-entrypoint-initdb.d hook: load the dump pg-export.sh left, on the new
# major's first start. The entrypoint has already created POSTGRES_USER and
# POSTGRES_DB, so exactly those two CREATE statements are dropped from the dump;
# any other error fails the load.
#   DUMP_FILE, POSTGRES_USER, POSTGRES_DB, PGDATA
set -euo pipefail
: "${DUMP_FILE:?}" "${POSTGRES_USER:?}" "${POSTGRES_DB:?}" "${PGDATA:?}"
log() { echo "pg-load: $*"; }

if [ ! -s "$DUMP_FILE" ]; then
  log "no dump at $DUMP_FILE; fresh cluster"; exit 0
fi

# A failed load must not leave a half-loaded cluster the entrypoint would serve
# on its next start: empty it so the next start initialises and loads again.
trap 'rc=$?; if [ $rc -ne 0 ]; then
  log "load failed; emptying $PGDATA and keeping $DUMP_FILE for the next start"
  pg_ctl -D "$PGDATA" -m immediate -w stop >/dev/null 2>&1 || true
  find "$PGDATA" -mindepth 1 -delete || true; fi' EXIT

log "loading $DUMP_FILE"
awk -v role="$POSTGRES_USER" -v db="$POSTGRES_DB" '
  function ids(n) { return n "\t\"" n "\"" }   # pg_dumpall quotes only when needed
  BEGIN { split(ids(role), r, "\t"); split(ids(db), d, "\t") }
  $0 == "CREATE ROLE " r[1] ";" || $0 == "CREATE ROLE " r[2] ";" { next }
  index($0, "CREATE DATABASE " d[1] " ") == 1 || index($0, "CREATE DATABASE " d[2] " ") == 1 \
    || $0 == "CREATE DATABASE " d[1] ";" || $0 == "CREATE DATABASE " d[2] ";" { next }
  { print }
' "$DUMP_FILE" | PGHOST= PGHOSTADDR= psql -v ON_ERROR_STOP=1 -q --no-psqlrc \
  --username "$POSTGRES_USER" --no-password --dbname postgres >/dev/null

rm -f "$DUMP_FILE"
log "load done; removed $DUMP_FILE"
