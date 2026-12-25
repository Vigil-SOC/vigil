#!/bin/sh
# Export an older-major Postgres cluster for the next major to load on first
# start (pg-load.sh). Runs on the previous-major image, before the server.
#   PG_ROOT     volume root; free space is checked here
#   OLD_PGDATA  old cluster (left exactly as it is)
#   NEW_PGDATA  the new major's data directory
#   DUMP_FILE   pg_dumpall output, on the volume, outside both data directories
#   POSTGRES_USER (and POSTGRES_PASSWORD, if local auth wants one)
#   OLD_HOST    optional (Compose, where servers may run beside this): where the
#               old server would answer
set -eu
: "${PG_ROOT:?}" "${OLD_PGDATA:?}" "${NEW_PGDATA:?}" "${DUMP_FILE:?}" "${POSTGRES_USER:?}"
log() { echo "pg-export: $*"; }

# The one place that decides whether the new major is already in place. A dump
# still present means pg-load.sh never finished (it removes the dump last), so a
# cluster next to one is half-loaded: empty it and export again.
# An old cluster written after the new one was made (a rollback, then this
# upgrade again) holds data the new one lacks: move the new one aside, never
# delete it, and export again. The export's own server stops before the new
# cluster's initdb, so a first migration never trips this.
new_cluster_exists() {
  [ -s "$NEW_PGDATA/PG_VERSION" ] || return 1
  if [ -e "$DUMP_FILE" ] && [ -n "${OLD_HOST:-}" ] && [ -e "$NEW_PGDATA/postmaster.pid" ]; then
    # Compose runs this on every `up`, beside a new server that may be loading
    # now; that server's own start reloads a partial cluster (docker-compose.yml).
    log "$NEW_PGDATA is being loaded by its server; leaving it"
    return 0
  fi
  if [ -e "$DUMP_FILE" ]; then
    log "$NEW_PGDATA was not fully loaded from $DUMP_FILE; emptying it to load again"
    find "$NEW_PGDATA" -mindepth 1 -delete
    return 1
  fi
  [ "$OLD_PGDATA/global/pg_control" -nt "$NEW_PGDATA/PG_VERSION" ] || return 0
  stale="$NEW_PGDATA.stale-$(date -u +%Y%m%dT%H%M%SZ)"
  log "$OLD_PGDATA was written after $NEW_PGDATA was created (a rollback?);" \
      "moving $NEW_PGDATA to $stale and migrating again"
  mv "$NEW_PGDATA" "$stale" || { log "could not move $NEW_PGDATA; nothing changed"; exit 1; }
  return 1
}

if new_cluster_exists; then
  log "$NEW_PGDATA already initialised; nothing to do"; exit 0
fi
if [ ! -s "$OLD_PGDATA/PG_VERSION" ]; then
  log "no cluster at $OLD_PGDATA; nothing to migrate"; exit 0
fi

old_major=$(cat "$OLD_PGDATA/PG_VERSION")
this_major=$(postgres --version | sed -E 's/[^0-9]*([0-9]+).*/\1/')
if [ "$old_major" != "$this_major" ]; then
  log "refusing: $OLD_PGDATA is Postgres $old_major but this exporter is Postgres $this_major;" \
      "upgrade it to $this_major first. Old data is untouched."
  exit 1
fi

free_kb=$(df -Pk "$PG_ROOT" | awk 'NR==2 {print $4}')
used_kb=$(du -sk "$OLD_PGDATA" | awk '{print $1}')
if [ "$free_kb" -lt "$used_kb" ]; then
  log "refusing: $PG_ROOT has ${free_kb} KiB free but $OLD_PGDATA uses ${used_kb} KiB;" \
      "grow the volume and restart the pod. Old data is untouched."
  exit 1
fi

# Run as the image's postgres user, like its entrypoint does.
as_pg() { if [ "$(id -u)" = 0 ]; then
  if command -v su-exec >/dev/null; then su-exec postgres "$@"; else gosu postgres "$@"; fi
else "$@"; fi; }

dump_dir=$(dirname "$DUMP_FILE")
mkdir -p "$dump_dir"
# The new image's postgres user may not share this one's uid (alpine 70, Debian
# 999), and pg-load.sh must be able to remove the dump.
chmod 0777 "$dump_dir"
# `docker compose up` stops the old server before this starts. Its lock file
# would not stop a second postmaster from another container, so refuse if a
# server on the old cluster still answers (2: nothing does).
if [ -n "${OLD_HOST:-}" ] && [ -e "$OLD_PGDATA/postmaster.pid" ]; then
  rc=0; pg_isready -q -t 5 -h "$OLD_HOST" || rc=$?
  if [ "$rc" != 2 ]; then
    log "refusing: a server at $OLD_HOST still runs on $OLD_PGDATA; stop it and start again. Old data is untouched."
    exit 1
  fi
fi

sock=$(mktemp -d)
[ "$(id -u)" = 0 ] && chown postgres:postgres "$sock"

log "exporting Postgres $old_major from $OLD_PGDATA to $DUMP_FILE"
# Socket only: nothing can reach the old cluster while it is being exported.
trap 'as_pg pg_ctl -D "$OLD_PGDATA" -m fast -w stop >/dev/null 2>&1 || true' EXIT
# Generous timeout: an old pod killed mid-write leaves crash recovery to do first.
as_pg pg_ctl -D "$OLD_PGDATA" -w -t 3600 -o "-c listen_addresses='' -c unix_socket_directories=$sock" start
# pg-load.sh loads each database in one transaction, which erases the xmin order
# core.upgrade (adopt.restamped) reads to spot a pre-0.9 release's init path run
# after the baseline stamp. Refuse such a database here, while the order is real.
old_psql() { PGPASSWORD="${POSTGRES_PASSWORD:-}" as_pg psql -X -q -t -A -v ON_ERROR_STOP=1 -h "$sock" -U "$POSTGRES_USER" "$@"; }
dbs=$(old_psql -d postgres -c "SELECT datname FROM pg_database WHERE datallowconn AND NOT datistemplate")
restamped=
nl='
'
IFS=$nl; for db in $dbs; do unset IFS
  has=$(export PGDATABASE="$db"; old_psql -c "SELECT to_regclass('public.system_config') IS NOT NULL
    AND to_regclass('public.alembic_version') IS NOT NULL")
  [ "$has" = t ] || continue
  # adopt.restamped(): a pre-baseline (<= 0.8) stamp written after alembic_version.
  v=$(export PGDATABASE="$db"; old_psql -c "SELECT s.value ->> 'version'
    FROM public.system_config s, public.alembic_version a
    WHERE s.key = 'schema_version' AND s.xmin <> a.xmin AND age(s.xmin) < age(a.xmin)
      AND s.value ->> 'version' ~ '^0*0\.0*[0-8]\.'")
  [ -z "$v" ] || { log "refusing: release $v ran its old init path against database $db after it" \
    "was stamped: restore first, from the restore point taken before the upgrade. Old data is untouched."
    restamped=1; }
done; unset IFS
[ -z "$restamped" ] || exit 1
# Written under a temp name so a half-written dump is never loaded.
PGPASSWORD="${POSTGRES_PASSWORD:-}" as_pg pg_dumpall -h "$sock" -U "$POSTGRES_USER" -f "$DUMP_FILE.partial"
mv "$DUMP_FILE.partial" "$DUMP_FILE"
log "export done ($(du -k "$DUMP_FILE" | awk '{print $1}') KiB)"
