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
# Each database's section loads in one transaction, so every row restored into a
# database shares one xmin: adopt.restamped() compares system_config's xmin with
# alembic_version's, and per-COPY commits would order them by table name.
# CREATE DATABASE and \connect cannot run inside one, so close it before each.
awk -v role="$POSTGRES_USER" -v db="$POSTGRES_DB" '
  function ids(n) { return n "\t\"" n "\"" }   # pg_dumpall quotes only when needed
  function commit() { if (tx) print "COMMIT;"; tx = 0 }
  BEGIN { split(ids(role), r, "\t"); split(ids(db), d, "\t") }
  copy { print; if ($0 == "\\.") copy = 0; next }   # COPY data passes untouched
  /^COPY .* FROM stdin;$/ { copy = 1 }
  $0 == "CREATE ROLE " r[1] ";" || $0 == "CREATE ROLE " r[2] ";" { next }
  index($0, "CREATE DATABASE " d[1] " ") == 1 || index($0, "CREATE DATABASE " d[2] " ") == 1 \
    || $0 == "CREATE DATABASE " d[1] ";" || $0 == "CREATE DATABASE " d[2] ";" { next }
  /^CREATE DATABASE / { commit() }
  /^\\connect / { commit(); print; print "BEGIN;"; tx = 1; next }
  { print }
  END { commit() }
' "$DUMP_FILE" | PGHOST= PGHOSTADDR= psql -v ON_ERROR_STOP=1 -q --no-psqlrc \
  --username "$POSTGRES_USER" --no-password --dbname postgres >/dev/null

rm -f "$DUMP_FILE"
log "load done; removed $DUMP_FILE"
