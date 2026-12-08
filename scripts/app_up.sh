#!/usr/bin/env bash
# Bring the Vigil stack up for the desktop app and block until the backend is
# healthy, then exit 0. Unlike start.sh: no uvicorn --reload, no Vite dev server
# (the built SPA is served by the backend at :6987), backend is backgrounded
# with a pidfile so this script returns for the Electron main process to poll.
#
# Emits `STEP <phase> <status>` on stdout (start|ok|fail); detail on stderr.
source "$(dirname "$0")/lib.sh"

step() { echo "STEP $1 $2"; }

step env start
_CALLER_BIND_HOST="${BIND_HOST:-}"
# Set aside before .env's replace them; named below when they differ from the files.
stash_exported_postgres_passwords
load_env
[ -n "$_CALLER_BIND_HOST" ] && BIND_HOST="$_CALLER_BIND_HOST"
export BIND_HOST="${BIND_HOST:-127.0.0.1}"
# Daemon and agent listeners follow BIND_HOST unless the operator opts out.
export DAEMON_BIND_HOST="${DAEMON_BIND_HOST:-$BIND_HOST}"
export AGENT_BIND_HOST="${AGENT_BIND_HOST:-$BIND_HOST}"
# bifrost:8080 only resolves inside the compose network; host processes use
# localhost. Rewrite before starting services (Ollama sync talks to Bifrost).
if [ -z "${BIFROST_URL+x}" ] || [ "${BIFROST_URL}" = "http://bifrost:8080" ]; then
    export BIFROST_URL="http://localhost:8080"
fi
# The desktop app is a real-auth surface: its login and first-run bootstrap are
# the whole point. Force auth on regardless of the repo's .env (a developer may
# have opted into DEV_MODE=true there) — for the backend, and baked into the SPA
# build below via VITE_DEV_MODE. Terminal start.sh keeps the .env value.
export DEV_MODE=false
export VITE_DEV_MODE=false

# Shared with start.sh / setup_dev.sh; respects a JWT_SECRET_KEY the desktop app
# already set.
ensure_jwt_secret >&2 || { step env fail; exit 1; }
# The host backend and the gateway need the same value on /api/*. A set .env
# value is kept. An empty one leaves the management API answering 401.
ensure_bifrost_admin_password >&2
# Host backend and workers inherit it; compose gives Redis the same value.
ensure_redis_password >&2 || { step env fail; exit 1; }
# Database passwords stay in their files (dc moves any left in .env there). The
# API reads the owner's file; this script doesn't set the database to match, so
# an exported value that differs is named and not used.
ensure_postgres_passwords >&2 || { step env fail; exit 1; }
note_exported_postgres_passwords differing
POSTGRES_PASSWORD_FILE="$(vigil_state_dir)/postgres_password" || { step env fail; exit 1; }
export POSTGRES_PASSWORD_FILE
step env ok

step docker start
ensure_docker >&2 || { step docker fail; exit 1; }
step docker ok

step services start
start_autostart_services >&2 || true
step services ok

# Use the venv binaries explicitly: the desktop app spawns this with a minimal
# GUI PATH, so we can't rely on an activated venv being on PATH.
VENV_PY="$REPO_ROOT/venv/bin/python"
VENV_UVICORN="$REPO_ROOT/venv/bin/uvicorn"
[ -x "$VENV_PY" ] || VENV_PY="$(command -v python3)"
[ -x "$VENV_UVICORN" ] || VENV_UVICORN="$(command -v uvicorn)"

# Rebuild the SPA if the source is newer than the built bundle. The backend
# serves clients/web/build at :6987; without this, a stale build (e.g. from before
# the last pull) is shown in the window even though the source moved on.
step frontend start
REBUILT_FRONTEND=0
# Marker recording that build/ was produced in real-auth mode. Rebuild when it's
# missing so a bundle baked with DEV_MODE=true (which mocks a signed-in user and
# skips the login/bootstrap the desktop app exists to show) is replaced even
# when it is newer than src and the mtime check alone would pass it.
AUTH_MARKER="$REPO_ROOT/clients/web/build/.vigil-real-auth"
if [ -d "$REPO_ROOT/clients/web" ]; then
    if [ ! -f "$REPO_ROOT/clients/web/build/index.html" ] || \
       [ ! -f "$AUTH_MARKER" ] || \
       [ -n "$(find "$REPO_ROOT/clients/web/src" -type f -newer "$REPO_ROOT/clients/web/build/index.html" -print -quit 2>/dev/null)" ]; then
        echo "SPA build is stale; rebuilding…" >&2
        ensure_npm_on_path || { step frontend fail; exit 1; }
        # Clean first so a prior build's orphaned chunks (e.g. a DEV_MODE=true
        # bundle) can't linger beside the fresh output.
        rm -rf "$REPO_ROOT/clients/web/build"
        (cd "$REPO_ROOT/clients/web" && npm run build) >&2 || { step frontend fail; exit 1; }
        touch "$AUTH_MARKER"
        REBUILT_FRONTEND=1
    fi
fi
step frontend ok

step schema start
# Same one-shot as start.sh: pre-upgrade snapshot, then python -m core.upgrade.
# A non-zero exit leaves the API unstarted.
run_schema_upgrade >&2 || { step schema fail; exit 1; }
step schema ok

step backend start
# The backend caches index.html in memory, so a reused backend would keep
# serving the old asset hashes after a rebuild (blank window). Restart it if we
# just rebuilt the SPA.
if [ "$REBUILT_FRONTEND" = "1" ] && [ -n "$(pgrep -f 'uvicorn services.api.main:app')" ]; then
    echo "SPA rebuilt; restarting backend to serve the fresh bundle." >&2
    pkill -f 'uvicorn services.api.main:app' 2>/dev/null || true
    sleep 2
fi
if [ -n "$(pgrep -f 'uvicorn services.api.main:app')" ]; then
    echo "Backend already running; reusing it." >&2
else
    mkdir -p "$REPO_ROOT/logs"
    cd "$REPO_ROOT"
    unset POSTGRES_PASSWORD POSTGRES_APP_PASSWORD POSTGRES_AGENT_PASSWORD
    rotate_log "$REPO_ROOT/logs/backend.log"
    # Fully detach the daemon: stdin from /dev/null and disown so this script
    # doesn't wait4() the backgrounded uvicorn and can return once it's healthy.
    nohup "$VENV_UVICORN" services.api.main:app --host "$BIND_HOST" --port 6987 \
        </dev/null > "$REPO_ROOT/logs/backend.log" 2>&1 &
    BACKEND_PID=$!
    echo "$BACKEND_PID" > "$REPO_ROOT/logs/backend.pid"
    disown "$BACKEND_PID" 2>/dev/null || true
fi

health_host="$BIND_HOST"; [ "$health_host" = "0.0.0.0" ] && health_host="127.0.0.1"
if wait_for_url "http://${health_host}:6987/api/health" 90; then
    step backend ok
else
    echo "Backend did not become healthy; see logs/backend.log:" >&2
    tail -n 20 "$REPO_ROOT/logs/backend.log" >&2 2>/dev/null || true
    step backend fail
    exit 1
fi

echo "URL http://${health_host}:6987"
# uvicorn writes logs/backend.log, not this script's stderr, and the desktop
# splash only relays stderr (clients/desktop/src/main.ts runScript). Repeat the
# API's own line — the mark matches SETUP_CODE_LOG_MARK in
# core/auth/bootstrap_code.py. Absent once an account exists.
if [ -f "$REPO_ROOT/logs/backend.log" ]; then
    setup_line=$(grep -F "First-run setup code:" "$REPO_ROOT/logs/backend.log" | tail -n 1 || true)
    if [ -n "$setup_line" ]; then
        echo "$setup_line" >&2
    fi
fi
step up done
