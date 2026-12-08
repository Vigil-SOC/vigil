#!/usr/bin/env bash
# Starts the TypeScript agent layer against a stack already running locally.
#
# start.sh calls this from start_agent_layer (SKIP_AGENT=1 to run it by hand).
# Nothing else drains the BullMQ queue the backend enqueues to: without these the
# console accepts a run, reports it queued and nothing ever picks it up. Same two
# commands and the same environment as infra/docker/docker-compose.yml's
# x-agent-env anchor, with host-side hosts.
set -euo pipefail

source "$(dirname "$0")/lib.sh"
cd "$(dirname "$0")/.."
ROOT="$PWD"

[ -f .env ] || { echo "no .env — copy env.example first" >&2; exit 1; }

# The backend checks this on every /internal call. Empty on either side answers
# 503, so a run fails before its first model call rather than at the seam.
# Read as the backend reads .env through dotenv: the last assignment, unquoted. A
# token carrying a literal `"` at each end, or an earlier line's value, is a
# different string, and every /internal call answers 401 rather than 503 -- a run
# that fails at the seam while both sides insist they were configured.
AGENT_INTERNAL_TOKEN="$(env_file_value AGENT_INTERNAL_TOKEN)"
if [ -z "$AGENT_INTERNAL_TOKEN" ]; then
    echo "AGENT_INTERNAL_TOKEN is unset in .env; every /internal call would answer 503" >&2
    exit 1
fi
export AGENT_INTERNAL_TOKEN

export POSTGRES_HOST="${POSTGRES_HOST:-localhost}"
export POSTGRES_PORT="${POSTGRES_PORT:-5432}"
export POSTGRES_DB="${POSTGRES_DB:-deeptempo_soc}"
export POSTGRES_USER="${POSTGRES_USER:-vigil_agent}"
# vigil_agent's password (the agent tables and nothing else), read from its file
# in the State Directory. No password value reaches these processes: this script
# doesn't set the database to match, so an exported one is ignored and named.
stash_exported_postgres_passwords
note_exported_postgres_passwords
_agent_pw_file="$(vigil_state_dir)/postgres_agent_password" || exit 1
if [ ! -s "$_agent_pw_file" ] || [ ! -r "$_agent_pw_file" ]; then
    echo "$_agent_pw_file is missing or empty; run ./start.sh once, which creates it and sets the database to match" >&2
    exit 1
fi
export POSTGRES_PASSWORD_FILE="$_agent_pw_file"
export REDIS_URL="${REDIS_URL:-redis://localhost:6379/0}"
# Redis requires a password (a REDIS_PASSWORD in .env wins, as for the backend).
# The agent reads it only alongside REDIS_HOST, so name the parts of a plain
# redis:// URL; a rediss:// one keeps its TLS through the URL.
[ -n "${REDIS_PASSWORD:-}" ] || REDIS_PASSWORD="$(env_file_value REDIS_PASSWORD)"
[ -z "$REDIS_PASSWORD" ] || export REDIS_PASSWORD
ensure_redis_password >&2
case "$REDIS_URL" in
    redis://*)
        _r="${REDIS_URL#redis://}"; _r="${_r##*@}"
        _hp="${_r%%/*}"; _db=""; case "$_r" in */*) _db="${_r#*/}" ;; esac
        export REDIS_HOST="${REDIS_HOST:-${_hp%%:*}}"
        case "$_hp" in *:*) export REDIS_PORT="${REDIS_PORT:-${_hp##*:}}" ;; esac
        [ -z "$_db" ] || export REDIS_DB="${REDIS_DB:-${_db%%[?#]*}}" ;;
esac

# All four, because each defaults to this process rather than the backend.
export VIGIL_PLAYBOOKS_URL="${VIGIL_PLAYBOOKS_URL:-http://localhost:6987/internal/playbooks}"
export VIGIL_PRICING_URL="${VIGIL_PRICING_URL:-http://localhost:6987/internal/pricing}"
export VIGIL_RUNS_URL="${VIGIL_RUNS_URL:-http://localhost:6987/internal/runs}"
export VIGIL_TOOLS_URL="${VIGIL_TOOLS_URL:-http://localhost:6987/internal/tools/invoke}"
export BIFROST_URL="${BIFROST_URL:-http://localhost:8080}"
export VIGIL_ACTOR="${VIGIL_ACTOR:-$(whoami)}"

mkdir -p logs
cd services/agent
# The binary, not just the directory: a partial install has no tsx to run.
[ -x node_modules/.bin/tsx ] || npm install

# Runs node_modules/.bin/tsx directly rather than through `npx tsx`: with npx,
# $! is npx's PID, and killing it orphans the tsx child that binds the port, so
# shutdown_all.sh and start.sh's cleanup left the listeners running and the next
# start hit EADDRINUSE (#970). tsx itself relays SIGTERM/SIGINT to the node
# process it spawns, so the recorded PID is one whose death stops the listener.
start() {
    rotate_log "$ROOT/logs/agent-$1.log"
    AGENT_HEALTH_PORT=6990 AGENT_HTTP_PORT=6989 \
    AGENT_BIND_HOST="${AGENT_BIND_HOST:-${BIND_HOST:-127.0.0.1}}" \
        nohup node_modules/.bin/tsx "$1.ts" > "$ROOT/logs/agent-$1.log" 2>&1 &
    echo $! > "$ROOT/logs/agent-$1.pid"
}
start worker
start serve

for port in 6990 6989; do
    for _ in $(seq 1 30); do
        curl -sf -m 2 "http://localhost:$port/healthz" >/dev/null 2>&1 && break
        sleep 1
    done
done

echo "agent worker  → logs/agent-worker.log  (health :6990)"
echo "agent serve   → logs/agent-serve.log   (health :6989)"
echo "stop with: kill \$(cat logs/agent-worker.pid logs/agent-serve.pid)"
