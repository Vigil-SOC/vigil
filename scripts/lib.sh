#!/usr/bin/env bash
# scripts/lib.sh — shared helpers for Vigil scripts. Source this, don't execute.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# --- Docker Compose wrapper ---
# Compose v2 only (`docker compose`), 2.6.1 or newer: the app services' database
# passwords are secrets built from an environment value, which v1
# (`docker-compose`, end of life) and older v2 releases can't do. The check runs
# when `dc` is used, so scripts that only source this file still load.
_DC_CMD=(docker compose)
_dc_check() {
    local v
    v="$(docker compose version --short 2>/dev/null)" || v=""
    v="${v#v}"
    if [ -z "$v" ] || [ "$(printf '%s\n2.6.1\n' "$v" | sort -V | head -n1)" != "2.6.1" ]; then
        echo "Docker Compose v2.6.1 or newer is required (found: ${v:-none}). Install the" \
             "Docker Compose v2 plugin; the standalone docker-compose v1 can't be used." >&2
        return 1
    fi
}
# --- WSL2 ---
# True inside Windows Subsystem for Linux. Both probes are Linux-only and fail
# quietly elsewhere (macOS has neither the variable nor /proc/version).
is_wsl() {
    [ -n "${WSL_DISTRO_NAME:-}" ] || grep -qi microsoft /proc/version 2>/dev/null
}

# Open URL in the user's browser, never failing: it is a convenience, and the
# URL is already printed in the ready banner. `open` is macOS only (on Debian
# and Ubuntu `open` is openvt, which is not a browser launcher). WSL prefers
# wslview, then explorer.exe (which exits 1 even when it opens the page).
open_url() {
    local url="$1"
    if [ "$(uname -s)" = Darwin ]; then
        open "$url" &>/dev/null || true
    elif is_wsl && command -v wslview &>/dev/null; then
        wslview "$url" &>/dev/null || true
    elif is_wsl && command -v explorer.exe &>/dev/null; then
        explorer.exe "$url" &>/dev/null || true
    elif command -v xdg-open &>/dev/null; then
        xdg-open "$url" &>/dev/null || true
    fi
    return 0
}

# One-time notices that only matter under WSL2. Never fatal.
wsl_preflight() {
    is_wsl || return 0
    case "$REPO_ROOT" in
        /mnt/[a-zA-Z]/*)
            echo "Warning: this checkout is on the Windows drive ($REPO_ROOT)." >&2
            echo "  Reloads, file permissions and Docker mounts are unreliable there." >&2
            echo "  Clone Vigil inside the Linux home (~/vigil) instead." >&2
            ;;
    esac
    return 0
}

# Containers reach the host-native Ollama via host.docker.internal. env.example
# leaves OLLAMA_URL unset, but an operator may set a host-side localhost value,
# which load_env exports and shell env beats the compose default - so rewrite
# it here, at the single container boundary.
_container_ollama_url() {
    echo "${OLLAMA_URL:-http://localhost:11434}" \
        | sed -e 's|//localhost:|//host.docker.internal:|' \
              -e 's|//127\.0\.0\.1:|//host.docker.internal:|' \
              -e 's|//0\.0\.0\.0:|//host.docker.internal:|'
}
# Medic on Compose (V1-4): once scripts/medic/enable-compose.sh has written
# <secrets dir>/compose.env, every call also gets Medic's overlay and Medic's
# settings, so a start or restart through these scripts can't drop the agents
# off medic-net (Medic blind). Without that file nothing is added.
dc() {
    _dc_check || return 1
    # Fill it here so every caller (backup, app_up, start.sh) interpolates a
    # real password. An empty one does not open the API, but nothing in Vigil
    # could call it.
    ensure_bifrost_admin_password
    # Compose refuses to start redis without one (`${REDIS_PASSWORD:?}`), so a
    # caller that skipped start.sh still gets the install's password.
    ensure_redis_password >&2 || return 1
    # Compose refuses to start without all three (`:?`). Fill-only: dc also wraps
    # logs, backups and restores, which must not change a login.
    ensure_postgres_passwords >&2
    ensure_grafana_password >&2
    ensure_pgadmin_password >&2
    ensure_splunk_password >&2
    ensure_elastic_passwords >&2
    ensure_kafka_logins >&2
    local -a medic_files=() medic_env=()
    local sd
    sd="$(vigil_state_dir)" || return 1
    _dc_medic
    # The database passwords go to this one docker compose process (which builds
    # its secrets from them), never into the shell or anything else it starts.
    POSTGRES_PASSWORD="$(cat "$sd/postgres_password" 2>/dev/null || true)" \
    POSTGRES_APP_PASSWORD="$(cat "$sd/postgres_app_password" 2>/dev/null || true)" \
    POSTGRES_AGENT_PASSWORD="$(cat "$sd/postgres_agent_password" 2>/dev/null || true)" \
    OLLAMA_URL="$(_container_ollama_url)" \
        env ${medic_env[@]+"${medic_env[@]}"} \
        "${_DC_CMD[@]}" -f "$REPO_ROOT/infra/docker/docker-compose.yml" \
        ${medic_files[@]+"${medic_files[@]}"} "$@"
}

# Fills dc's medic_files (-f overlay, then VIGIL_MEDIC_COMPOSE_OVERRIDE's files)
# and medic_env (compose.env's VIGIL_MEDIC_* lines, as text: never sourced). As
# environment, not --env-file: load_env has exported .env, whose
# VIGIL_MEDIC_ENABLED="false" (env.example) would beat any --env-file.
_dc_medic() {
    local settings overlay line f
    local -a extra=()
    settings="${VIGIL_MEDIC_SECRETS_DIR:-${HOME:-}/.vigil-medic/secrets}/compose.env"
    overlay="$REPO_ROOT/infra/docker/medic/docker-compose.medic.yml"
    [ -f "$settings" ] && [ -f "$overlay" ] || return 0
    if [ ! -r "$settings" ]; then
        echo "Warning: can't read $settings; Compose runs without Medic's overlay." >&2
        return 0
    fi
    # The gateway's two credential files are each optional, but Compose won't
    # start a container whose secret file is missing. An empty 0600 placeholder
    # reads as absent to the gateway; an existing file is never touched.
    for f in medic_gateway_token viewer_password; do
        f="${settings%/*}/$f"
        [ -e "$f" ] || [ -L "$f" ] || (umask 077 && : > "$f") 2>/dev/null || true
    done
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in VIGIL_MEDIC_*=*) ;; *) continue ;; esac
        # Override files come from Vigil's own environment, never from compose.env.
        case "${line%%=*}" in *[!A-Z0-9_]*|VIGIL_MEDIC_COMPOSE_OVERRIDE) continue ;; esac
        medic_env+=("$line")
    done < "$settings"
    medic_files=(-f "$overlay")
    IFS=: read -r -a extra <<< "${VIGIL_MEDIC_COMPOSE_OVERRIDE:-}"
    for f in ${extra[@]+"${extra[@]}"}; do
        [ -n "$f" ] && medic_files+=(-f "$f")
    done
    return 0
}

# --- Log retention ---
# Shift FILE to FILE.1 .. FILE.4 (5 runs kept) before a new process truncates it.
# Call only where a new process is about to start. Never fails under set -e.
rotate_log() {
    local f="$1" i
    [ -s "$f" ] || return 0
    rm -f "$f.4" 2>/dev/null || true
    for i in 3 2 1; do
        [ -e "$f.$i" ] && { mv -f "$f.$i" "$f.$((i + 1))" 2>/dev/null || true; }
    done
    mv -f "$f" "$f.1" 2>/dev/null || true
    return 0
}

# Save a container's logs to logs/containers/<name>-<UTC stamp>.log before Vigil
# removes or recreates it; keeps the 5 newest per container. The read is capped
# at VIGIL_LOG_SAVE_TAIL lines (default 20000) and VIGIL_LOG_SAVE_TIMEOUT seconds
# (default 15; a watchdog, since macOS has no `timeout`). Never fails or blocks.
save_container_logs() {
    local name="$1" dir="$REPO_ROOT/logs/containers"
    command -v docker &>/dev/null || return 0
    # Anchored exact-name match, as in ensure_container.
    [ -n "$(docker ps -aq -f "name=^${name}$" 2>/dev/null)" ] || return 0
    mkdir -p "$dir" 2>/dev/null || return 0
    local out; out="$dir/${name}-$(date -u +%Y%m%dT%H%M%SZ).log"
    docker logs --timestamps --tail "${VIGIL_LOG_SAVE_TAIL:-20000}" "$name" >"$out.tmp" 2>&1 &
    local pid=$!
    { sleep "${VIGIL_LOG_SAVE_TIMEOUT:-15}"; kill "$pid"; } >/dev/null 2>&1 &
    local watchdog=$!
    if wait "$pid" 2>/dev/null; then
        mv -f "$out.tmp" "$out" 2>/dev/null || true
    fi
    pkill -P "$watchdog" 2>/dev/null || true
    kill "$watchdog" 2>/dev/null || true
    wait "$watchdog" 2>/dev/null || true
    rm -f "$out.tmp" 2>/dev/null || true
    # Timestamps sort lexically; the glob needs a digit after the name so
    # "deeptempo-postgres" does not claim "deeptempo-postgres-test" logs.
    local -a saved=("$dir/${name}"-[0-9]*T*Z.log)
    local n=$((${#saved[@]} - 5)) i
    for ((i = 0; i < n; i++)); do rm -f "${saved[$i]}" 2>/dev/null || true; done
    return 0
}

# Save logs for every container of the compose project, including one-offs.
save_project_container_logs() {
    command -v docker &>/dev/null || return 0
    local id name
    for id in $(dc ps -a -q 2>/dev/null || true); do
        name="$(docker inspect -f '{{.Name}}' "$id" 2>/dev/null || true)"
        [ -n "$name" ] && save_container_logs "${name#/}"
    done
    return 0
}

# --- Ensure the Docker daemon is reachable, launching Docker Desktop if not ---
# `command -v docker` only proves the CLI exists; every compose call still fails
# if the daemon is down. Checks the daemon, starts it, and waits.
docker_daemon_ready() { docker info &>/dev/null; }

ensure_docker() {
    if command -v docker &>/dev/null; then
        docker_daemon_ready && return 0
        echo "Docker daemon not reachable - starting Docker..."
        case "$(uname -s)" in
            Darwin) open -a Docker &>/dev/null || open -a "Docker Desktop" &>/dev/null || true ;;
            Linux)
                if is_wsl && ! systemctl cat docker.service &>/dev/null; then
                    # No docker.service in this distro: Docker is Docker Desktop on
                    # Windows, which this script cannot start. It is polled below.
                    echo "On WSL2, start Docker Desktop on Windows and enable WSL integration" >&2
                    echo "for this distro (Settings > Resources > WSL integration). Waiting..." >&2
                else
                    (systemctl start docker || sudo systemctl start docker) &>/dev/null || true
                fi
                ;;
        esac
    elif is_wsl; then
        # Docker Desktop links its docker command into the distro only while it
        # runs, so no command here may just mean it has not been started yet.
        echo "No docker command in this distro. Start Docker Desktop on Windows, with" >&2
        echo "Settings > Resources > WSL integration on for this distro. Waiting..." >&2
    else
        echo "Docker is required but not installed." >&2
        return 1
    fi
    local i=0
    while [ $i -lt 90 ]; do
        docker_daemon_ready && { echo "Docker daemon ready."; return 0; }
        sleep 2; i=$((i + 1))
    done
    if ! command -v docker &>/dev/null; then
        echo "Still no docker command after 180s. Install Docker Desktop for Windows and turn on WSL integration for this distro." >&2
    else
        echo "Docker daemon did not become ready after 180s. Start Docker and retry." >&2
    fi
    return 1
}

# --- Resolve the autostart service list (mirrors services/autostart_config.py) ---
read_autostart() {
    if [ -f "$REPO_ROOT/.vigil-autostart" ]; then
        grep -vE '^\s*(#|$)' "$REPO_ROOT/.vigil-autostart" | tr -d '\r' | tr '\n' ' '
    elif [ -n "${AUTOSTART_SERVICES:-}" ]; then
        echo "${AUTOSTART_SERVICES//,/ }"
    else
        echo "postgres redis bifrost ollama"
    fi
}

# --- Compose service + profile for an autostart name ---
# Mirrors the SERVICES registry; `ollama` is host-native and handled separately.
service_profile() {
    case "$1" in
        pgadmin) echo "dev" ;;
        splunk)  echo "splunk" ;;
        kafka)   echo "kafka" ;;
        jaeger|prometheus|grafana|otel-collector) echo "observability" ;;
        *)       echo "" ;;
    esac
}

service_container() {
    case "$1" in
        otel-collector) echo "deeptempo-otel-collector" ;;
        *) echo "deeptempo-$1" ;;
    esac
}

# --- Start the host-native Ollama (never containerized: no Metal in Docker) ---
# Delegates to scripts/ollama_supervise.py rather than reimplementing the spawn:
# macOS has no `setsid`, and a bare `nohup ... &` leaves Ollama in this script's
# process group, where Ctrl+C would kill it. Never fatal - Ollama is optional.
ensure_ollama() {
    PYTHONPATH="$REPO_ROOT${PYTHONPATH:+:$PYTHONPATH}" \
        python3 "$REPO_ROOT/scripts/ollama_supervise.py" || {
        echo "Warning: Ollama not started; see logs/ollama.log" >&2
        is_wsl && wsl_ollama_notice
    }
    return 0
}

# Under WSL2 the usual reason is that Ollama runs on Windows, whose localhost is
# not the distro's (default NAT networking). Vigil starts either way; this only
# says what is and is not reachable. Nothing here changes any address.
wsl_ollama_notice() {
    echo "  WSL2: no Ollama answered at ${OLLAMA_URL:-http://localhost:11434}. Local models are optional." >&2
    echo "  - Ollama for Windows is not on WSL's localhost in the default (NAT) networking." >&2
    echo "    Containers may still reach it through Docker Desktop (host.docker.internal);" >&2
    echo "    the host-side model list will not. networkingMode=mirrored in .wslconfig" >&2
    echo "    shares localhost with Windows (Windows 11 22H2 or later)." >&2
    echo "  - Ollama inside this distro: https://ollama.com/download/linux, then run ./start.sh again." >&2
    echo "  - Or skip local models and add a hosted provider under Settings > AI models." >&2
}

# --- Python toolchain ---
# Vigil provisions its own interpreter instead of discovering one on PATH.
# Discovery picks up whatever the user's shell happens to expose — a conda env,
# a pyenv shim, an x86_64 build running under Rosetta — and a bad match doesn't
# fail here: it fails minutes later as a missing wheel or a source build against
# a toolchain that isn't installed. uv downloads a standalone CPython matching
# .python-version and the host's real architecture, so every machine (macOS or
# Linux, arm64 or x86_64, conda or not) ends up with the same interpreter.

# The pinned version. One answer for everything that shares core/: this venv,
# both Docker images, and CI.
python_pin() {
    tr -d '[:space:]' < "$REPO_ROOT/.python-version"
}

# uv provisions interpreters matching *its own* architecture, not the host's:
# an x86_64 uv downloads an x86_64 CPython even with --python-preference
# only-managed. So a uv found on PATH is only trusted when its target triple
# agrees with uname -m. Found the hard way — a conda-installed Intel uv on an
# Apple Silicon Mac provisioned an Intel 3.12, and cryptography then failed to
# build against a Rust target that wasn't installed.
uv_arch_ok() {
    local banner; banner=$("$1" --version 2>/dev/null) || return 1
    case "$(uname -m)" in
        arm64|aarch64) [[ "$banner" == *aarch64* || "$banner" == *arm64* ]] ;;
        x86_64|amd64)  [[ "$banner" == *x86_64* || "$banner" == *amd64* ]] ;;
        *)             return 0 ;;  # unfamiliar host arch: don't second-guess it
    esac
}

# Locate uv, installing a repo-local copy if the host has no usable one. uv is a
# static binary whose installer needs no Python — that is what makes it safe to
# depend on before any interpreter exists.
ensure_uv() {
    [ -n "${UV:-}" ] && [ -x "$UV" ] && return 0
    local found
    if found=$(command -v uv 2>/dev/null) && uv_arch_ok "$found"; then
        UV="$found"; return 0
    fi
    if [ -x "$REPO_ROOT/.uv/uv" ] && uv_arch_ok "$REPO_ROOT/.uv/uv"; then
        UV="$REPO_ROOT/.uv/uv"; return 0
    fi
    [ -n "${found:-}" ] && echo "Ignoring $found: built for a different architecture than $(uname -m)." >&2

    echo "Installing uv (Python toolchain manager)..."
    local script=""
    if command -v curl &>/dev/null; then
        script=$(curl -LsSf https://astral.sh/uv/install.sh) || script=""
    elif command -v wget &>/dev/null; then
        script=$(wget -qO- https://astral.sh/uv/install.sh) || script=""
    else
        echo "Neither curl nor wget is available; cannot fetch uv." >&2
        echo "Install uv manually (https://docs.astral.sh/uv/) and re-run." >&2
        return 1
    fi
    if [ -z "$script" ]; then
        echo "Could not download the uv installer (offline or blocked?)." >&2
        echo "Install uv manually (https://docs.astral.sh/uv/) and re-run." >&2
        return 1
    fi
    # Repo-local install: no writes to the user's home, no PATH mutation.
    printf '%s' "$script" | UV_INSTALL_DIR="$REPO_ROOT/.uv" UV_NO_MODIFY_PATH=1 sh >&2 || {
        echo "uv installation failed." >&2
        return 1
    }
    UV="$REPO_ROOT/.uv/uv"
    [ -x "$UV" ] || { echo "uv installer did not produce $UV" >&2; return 1; }
}

# Ensure npm (and the node beside it) is on PATH. The desktop app spawns these
# scripts with a minimal GUI PATH, so a bare `npm` can miss installs the login
# shell would see — Homebrew, Anaconda, an unactivated conda base, or nvm. A
# no-op when npm already resolves.
ensure_npm_on_path() {
    command -v npm &>/dev/null && return 0
    local d
    for d in /opt/homebrew/bin /usr/local/bin /opt/anaconda3/bin "$HOME/.local/bin"; do
        [ -x "$d/npm" ] && { export PATH="$d:$PATH"; return 0; }
    done
    local nvm_bin
    nvm_bin=$(ls -d "$HOME"/.nvm/versions/node/*/bin 2>/dev/null | sort -V | tail -1)
    [ -n "$nvm_bin" ] && [ -x "$nvm_bin/npm" ] && { export PATH="$nvm_bin:$PATH"; return 0; }
    echo "npm not found — Node.js is required to build the UI." >&2
    return 1
}

# True (0) when the web client's installed dependencies are missing or older
# than its lockfile. npm rewrites node_modules/.package-lock.json on every
# install, so a lockfile newer than it means a pull changed the dependencies
# after the last install. A client without a lockfile only needs node_modules.
#   $1 web client dir
frontend_deps_stale() {
    local dir="$1"
    [ -d "$dir/node_modules" ] || return 0
    [ -f "$dir/package-lock.json" ] || return 1
    [ -f "$dir/node_modules/.package-lock.json" ] || return 0
    [ "$dir/package-lock.json" -nt "$dir/node_modules/.package-lock.json" ]
}

# sha256 of the given files' concatenated contents followed by stdin.
files_digest() {
    { cat "$@"; cat; } | if command -v sha256sum >/dev/null; then sha256sum; else shasum -a 256; fi | cut -d' ' -f1
}

# Install the pinned MCP connectors from infra/docker/mcp-packages under
# $VIGIL_MCP_PREFIX (default: the repo's .mcp/), as Dockerfile.mcp-runner does,
# so installed_launch runs them instead of npx/uvx resolving at runtime. Each
# half is skipped while its stamp matches its sources. Never fatal: on failure
# it sets MCP_CONNECTORS_PROBLEM, and connectors fall back to npx/uvx.
#   $1 non-empty to skip the npm half (no usable node)
install_mcp_connectors() {
    local no_node="$1" src="$REPO_ROOT/infra/docker/mcp-packages"
    export VIGIL_MCP_PREFIX="${VIGIL_MCP_PREFIX:-$REPO_ROOT/.mcp}"
    local npm_dir="$VIGIL_MCP_PREFIX/npm" uv_dir="$VIGIL_MCP_PREFIX/uv-tools"
    local log="$REPO_ROOT/logs/mcp-install.log" failed="" stamp
    mkdir -p "$REPO_ROOT/logs" "$VIGIL_MCP_PREFIX" || { MCP_CONNECTORS_PROBLEM="cannot create $VIGIL_MCP_PREFIX"; return 0; }

    local npm_files=("$src/package.json" "$src/package-lock.json" "$src/.npmrc" "$src/postinstall.mjs")
    stamp=$(files_digest "${npm_files[@]}" </dev/null)
    if [ -n "$no_node" ] || ! command -v npm >/dev/null; then
        failed="npm (no Node.js 20+)"
    elif [ "$(cat "$npm_dir/.vigil-stamp" 2>/dev/null)" != "$stamp" ]; then
        echo "Installing pinned npm MCP connectors into $npm_dir (log: $log)..."
        rm -rf "$npm_dir" && mkdir -p "$npm_dir" && cp "${npm_files[@]}" "$npm_dir/"
        if (cd "$npm_dir" && npm ci --omit=dev --no-audit --no-fund) >>"$log" 2>&1; then
            echo "$stamp" > "$npm_dir/.vigil-stamp"
        else
            # A half-done tree may hold unpatched connectors at their pins.
            rm -rf "$npm_dir"; failed="npm"
        fi
    fi

    # The tool venvs are built on the venv's interpreter, so its pin is in the stamp.
    stamp=$(python_pin | files_digest "$src/uv-tools.txt")
    if ! ensure_uv; then
        failed="${failed:+$failed, }uv (no uv)"
    elif [ "$(cat "$uv_dir/.vigil-stamp" 2>/dev/null)" != "$stamp" ]; then
        echo "Installing pinned uv MCP connectors into $uv_dir (log: $log)..."
        rm -rf "$uv_dir" && mkdir -p "$uv_dir"
        local line uv_failed=0
        while read -r line; do
            case "$line" in ''|'#'*) continue ;; esac
            # Unquoted on purpose: a line is a spec plus its flags, as xargs -L1 reads it.
            # shellcheck disable=SC2086
            UV_TOOL_DIR="$uv_dir" UV_TOOL_BIN_DIR="$uv_dir/.bin" UV_PYTHON_DOWNLOADS=never \
                "$UV" tool install --python "$REPO_ROOT/venv/bin/python" $line >>"$log" 2>&1 \
                || { uv_failed=1; echo "uv tool install failed: $line" >>"$log"; }
        done < "$src/uv-tools.txt"
        # Tools that did install stay usable; no stamp, so the next start retries.
        if [ "$uv_failed" -eq 0 ]; then echo "$stamp" > "$uv_dir/.vigil-stamp"; else failed="${failed:+$failed, }uv"; fi
    fi

    if [ -n "$failed" ]; then
        MCP_CONNECTORS_PROBLEM="not installed: $failed (see $log); those connectors fall back to npx/uvx"
        echo "Warning: MCP connectors: $MCP_CONNECTORS_PROBLEM" >&2
    fi
    return 0
}

# Where dependency versions come from. requirements.lock is fully pinned and
# resolved for every supported platform, so two people installing months apart
# get the same tree; requirements.txt (open ranges) is the fallback for a
# checkout that predates the lock. Regenerate with scripts/update_lock.sh.
deps_source() {
    if [ -f "$REPO_ROOT/requirements.lock" ]; then
        echo "$REPO_ROOT/requirements.lock"
    else
        echo "$REPO_ROOT/requirements.txt"
    fi
}

# Export every assignment in an env file. A Windows editor saves .env with CRLF,
# and bash would run each "\r" as a command and end every value with one, so the
# copy bash reads drops them. The file itself is left as written. eval, not
# `source <(...)`: macOS's /bin/bash 3.2 sources nothing from a process
# substitution.
source_env_file() {
    local _env_body
    _env_body="$(tr -d '\r' < "$1")"
    set -a
    eval "$_env_body"
    set +a
}

# --- Load .env (preserves caller-supplied vars) ---
load_env() {
    if [ -f "$REPO_ROOT/.env" ]; then
        source_env_file "$REPO_ROOT/.env"
    elif [ -f "$REPO_ROOT/env.example" ]; then
        # Owner-only: it comes to hold the agent layer's token (ensure_agent_token).
        (umask 077; cp "$REPO_ROOT/env.example" "$REPO_ROOT/.env")
        source_env_file "$REPO_ROOT/.env"
    fi
}

# --- State Directory ---
# Where Vigil's minted secrets live: VIGIL_DIR, else ~/.vigil. Every writer and
# reader of those files resolves it here. vigil-upgrade.sh and vigil-backup.sh
# use VIGIL_DIR for the checkout and don't export it; a checkout that gets here
# anyway is refused, so it never gets a set of secrets of its own.
vigil_state_dir() {
    local dir="${VIGIL_DIR:-$HOME/.vigil}"
    if [ -f "$dir/start.sh" ] && [ -f "$dir/scripts/lib.sh" ]; then
        echo "VIGIL_DIR ($dir) is a Vigil checkout, not the State Directory; unset it (the default is ~/.vigil)." >&2
        return 1
    fi
    printf '%s\n' "$dir"
}

# Write VALUE to FILE owner-only (umask 177), whole, then moved into place, so a
# concurrent reader never sees a half-file. The one writer of the State
# Directory's password files.
_write_secret_file() {
    local file="$1"
    (umask 177; printf '%s' "$2" > "$file.tmp.$$" && mv -f "$file.tmp.$$" "$file") 2>/dev/null \
        || { rm -f "$file.tmp.$$"; return 1; }
}

# A random hex value, or nothing when neither source works.
_mint_hex() {
    openssl rand -hex "$1" 2>/dev/null || od -An -tx1 -N"$1" /dev/urandom 2>/dev/null | tr -d ' \n'
}

# --- JWT signing secret ---
# Auth is on by default, and core/auth/auth_service.py fails closed at import
# without a JWT secret. Mint one once and persist it beside the encrypted secret
# store (regenerating would invalidate live sessions); a JWT_SECRET_KEY the
# caller or .env already set wins. ~/.vigil/jwt_secret is the one location —
# nothing is ever written into .env. Call after load_env.
ensure_jwt_secret() {
    [ -n "${JWT_SECRET_KEY:-}" ] && { export JWT_SECRET_KEY; return 0; }
    local dir file
    dir="$(vigil_state_dir)" || return 1
    file="$dir/jwt_secret"
    if [ ! -s "$file" ]; then
        mkdir -p "$dir" && chmod 700 "$dir" 2>/dev/null || true
        (umask 177; { openssl rand -base64 48 2>/dev/null || head -c 48 /dev/urandom | base64; } \
            | tr -d '\n' > "$file") || { echo "Could not write $file" >&2; return 1; }
        echo "Generated JWT signing secret at $file"
    fi
    JWT_SECRET_KEY="$(cat "$file")"
    export JWT_SECRET_KEY
}

# --- Redis password ---
# Redis holds the LLM queue, the agent run queue and the session store, so the
# core stack's Redis requires a password (Compose requirepass, on stdin; REDIS_URL stays
# password-free, core/redis_client.py applies REDIS_PASSWORD over it). Same rule
# as the JWT secret: a REDIS_PASSWORD the caller or .env already set wins, else
# one is minted once into ~/.vigil/redis_password and never regenerated. Never
# written into .env. Hex, so it needs no quoting in a URL, a shell or Compose.
# Call after load_env.
ensure_redis_password() {
    [ -n "${REDIS_PASSWORD:-}" ] && { export REDIS_PASSWORD; return 0; }
    local dir file v
    dir="$(vigil_state_dir)" || return 1
    file="$dir/redis_password"
    if [ ! -s "$file" ]; then
        mkdir -p "$dir" && chmod 700 "$dir" 2>/dev/null || true
        v="$(_mint_hex 24)"
        [ -n "$v" ] && _write_secret_file "$file" "$v" \
            || { echo "Could not write $file" >&2; return 1; }
        echo "Generated Redis password at $file"
    fi
    REDIS_PASSWORD="$(cat "$file")"
    export REDIS_PASSWORD
}

# --- Values in .env ---
# The value .env gives KEY, as sourcing it does: the last assignment wins, an
# `export` prefix is allowed, quotes are dropped, and so is a trailing comment or
# CR. scripts/agent_up.sh reads its token through this, so it and the backend
# (which reads .env through dotenv) agree on which line counts.
_ENV_LINE_RE='^[[:space:]]*(export[[:space:]]+)?'
env_file_value() {
    local key="$1" file="${2:-$REPO_ROOT/.env}" v
    v="$(sed -nE "s/${_ENV_LINE_RE}${key}=//p" "$file" | tail -1)"
    v="${v%$'\r'}"
    case "$v" in
        \"*) v="${v#\"}"; v="${v%%\"*}" ;;
        \'*) v="${v#\'}"; v="${v%%\'*}" ;;
        *) v="${v%%[[:space:]]*}" ;;
    esac
    printf '%s' "$v"
}

# --- Rewriting .env ---
# One rewrite of .env at a time, across processes (two `./start.sh secrets` at
# once): mkdir is atomic everywhere, and flock isn't on macOS. A lock whose
# holder died is taken over. When the lock can't be made at all (a read-only
# checkout), nothing can rewrite .env either, so it goes on without one.
_env_lock() {
    local lock="$REPO_ROOT/.env.lock" pid i=0
    until mkdir "$lock" 2>/dev/null; do
        [ -d "$lock" ] || return 0
        pid="$(cat "$lock/pid" 2>/dev/null || true)"
        # Gone from the process table (not just another user's: kill -0 says
        # EPERM for those too). If it can't be removed, wait it out like any other.
        if [ -n "$pid" ] && ! ps -p "$pid" >/dev/null 2>&1 && rm -rf "$lock" 2>/dev/null \
                && [ ! -d "$lock" ]; then
            continue
        fi
        i=$((i + 1))
        if [ "$i" -ge 300 ]; then
            echo "Warning: $lock has been held for 30s; going on without it." >&2
            return 0
        fi
        sleep 0.1
    done
    echo "$$" > "$lock/pid"
}
_env_unlock() {
    [ "$(cat "$REPO_ROOT/.env.lock/pid" 2>/dev/null || true)" = "$$" ] && rm -rf "$REPO_ROOT/.env.lock"
    return 0
}

# Set .env's KEY line to KEY="VALUE" (appended when absent), or with no VALUE
# drop it. The line keeps its `export` and its CR. Rewritten in place (cat, not
# mv) so .env keeps its owner, mode and symlink; nothing changes if it can't be
# written. Call under _env_lock. Returns 1 when the new copy can't be made, 2
# when .env can't be rewritten (a set value's copy is then left at .env.tmp.PID).
_env_write_line() {
    local key="$1" env="$REPO_ROOT/.env" re="${_ENV_LINE_RE}${1}="
    if ! (umask 077; T="${2-}" DROP="${2+keep}" awk -v re="$re" -v key="$key" '
        !done && $0 ~ re {
            done = 1
            if (ENVIRON["DROP"] == "") next
            print substr($0, 1, index($0, key "=") - 1) \
                key "=\"" ENVIRON["T"] "\"" (/\r$/ ? "\r" : "")
            next
        }
        { print }
        END { if (!done && ENVIRON["DROP"] != "") print key "=\"" ENVIRON["T"] "\"" }
    ' "$env" > "$env.tmp.$$") 2>/dev/null; then
        rm -f "$env.tmp.$$"
        return 1
    fi
    if ! { cat "$env.tmp.$$" > "$env"; } 2>/dev/null; then
        [ -n "${2+x}" ] || rm -f "$env.tmp.$$"
        return 2
    fi
    rm -f "$env.tmp.$$"
}

# --- Minted secrets in .env ---
# Fill an empty KEY once (a value the caller exported, else a new one) and
# never replace a set one, unless it is one of the space-separated values in
# the optional third argument (published ones). Two lines are left alone: which
# one to fill is a guess, and a wrong guess splits two processes onto different
# values. Never fails: start.sh runs under set -e, and the caller that needs the
# value says what is missing.
_fill_env_secret() {
    [ -f "$REPO_ROOT/.env" ] || return 0
    _env_lock
    _fill_env_secret_locked "$@" || true
    _env_unlock
}
_fill_env_secret_locked() {
    local key="$1" blurb="$2" replace="${3:-}"
    # A later ${key} on the same `local` line is still unset under `set -u`.
    local env="$REPO_ROOT/.env" re="${_ENV_LINE_RE}${key}=" lines token cur
    lines="$(grep -cE "$re" "$env" || true)"
    if [ "$lines" -gt 1 ]; then
        echo "Warning: .env sets ${key} $lines times; left as is (the last one counts)." >&2
        return 0
    fi
    cur="$(env_file_value "$key" "$env")"
    if [ -n "$cur" ]; then
        case " $replace " in *" $cur "*) ;; *) return 0 ;; esac
    fi
    # printenv, not ${!key}: an unset name under set -u is a fatal unbound
    # variable, and an empty one must still fall through to a new value.
    token="$(printenv "$key" 2>/dev/null || true)"
    # load_env exported the value being replaced; it must not come back.
    if [ -n "$token" ]; then
        case " $replace " in *" $token "*) token="" ;; esac
    fi
    [ -n "$token" ] || token="$(_mint_hex 32)" || token=""
    if [ -z "$token" ]; then
        echo "Warning: could not generate ${key}; set it in .env." >&2
        return 0
    fi
    local rc=0
    _env_write_line "$key" "$token" || rc=$?
    case "$rc" in
        0) ;;
        2) echo "Warning: could not rewrite .env; the filled copy is $env.tmp.$$" >&2; return 0 ;;
        *) echo "Warning: could not write ${key} to .env" >&2; return 0 ;;
    esac
    export "${key}=${token}"
    if [ -n "$cur" ]; then
        echo "Replaced the published ${key} in .env (${blurb})"
    else
        echo "Set ${key} in .env (${blurb})"
    fi
}

# The backend and the agent layer share AGENT_INTERNAL_TOKEN. env.example ships
# it empty, and empty means scripts/agent_up.sh refuses to start, so no chat turn
# or workflow run gets through. Unlike the JWT secret it goes in .env: agent_up.sh
# and compose (via the environment start.sh exported) read it there.
ensure_agent_token() {
    _fill_env_secret AGENT_INTERNAL_TOKEN "the agent layer's key to the API"
}

# Bifrost's management API password. An empty value is not "auth off": the
# gateway stores it as enabled and then answers 401, and compose refuses to
# start that service while the variable is empty. Same mint as the agent token.
ensure_bifrost_admin_password() {
    _fill_env_secret BIFROST_ADMIN_PASSWORD "Bifrost's management API password"
}

# Database passwords anyone can read: env.example's and Compose's old values,
# and Helm's. Same list as _SHIPPED_DEFAULT_PASSWORDS in
# core/storage/connection.py and infra/docker/initdb/00_apply.sh.
PUBLISHED_POSTGRES_PASSWORDS="deeptempo_secure_password_change_me vigil_app_password_change_me vigil_agent_password_change_me change-me-before-production"

# The three database passwords and their files in the State Directory.
_PG_SECRETS="POSTGRES_PASSWORD:postgres_password POSTGRES_APP_PASSWORD:postgres_app_password POSTGRES_AGENT_PASSWORD:postgres_agent_password"
# Warnings already given in this shell: dc calls this many times per start.
_PG_REPORTED=""
_pg_report() {
    case " $_PG_REPORTED " in *" $1 "*) return 0 ;; esac
    _PG_REPORTED="$_PG_REPORTED $1"
    echo "Warning: $2" >&2
}

# Set the caller's exported database passwords aside, before load_env can
# replace them with .env's: ensure_postgres_passwords --replace-published moves
# them into their files; note_exported_postgres_passwords names them.
stash_exported_postgres_passwords() {
    local pair key
    for pair in $_PG_SECRETS; do
        key="${pair%%:*}"
        printf -v "_PG_EXPORTED_$key" '%s' "$(printenv "$key" 2>/dev/null || true)"
        unset "$key"
    done
}

# For a launcher that doesn't set the database to match (app_up.sh, agent_up.sh):
# the stashed values it ignores, by name, never by value. Its files win.
#   $1 "differing" to name only values that differ from their files
note_exported_postgres_passwords() {
    local pair key v dir names=""
    dir="$(vigil_state_dir)" || return 0
    for pair in $_PG_SECRETS; do
        key="${pair%%:*}"
        v="$(eval "printf '%s' \"\${_PG_EXPORTED_$key:-}\"")"
        [ -n "$v" ] || continue
        [ "${1:-}" = differing ] && [ "$v" = "$(cat "$dir/${pair#*:}" 2>/dev/null || true)" ] && continue
        names="${names:+$names, }$key"
    done
    [ -z "$names" ] || echo "Ignoring the exported $names: the password files in $dir are used. ./start.sh moves an exported value into its file and sets the database to match." >&2
}

# Stashed export for KEY, or empty. Call after stash_exported_postgres_passwords.
_pg_exported() {
    eval "printf '%s' \"\${_PG_EXPORTED_$1:-}\""
}

# enable-compose.sh's full run: files win, an export is never saved, and a
# missing password is never minted here. A usable repo .env value still moves
# into its file. $1 is VIGIL_MEDIC_DOTENV when that is not the repo .env.
# Returns 1 when the run must stop before changing anything.
prepare_compose_enable_postgres_passwords() {
    local dotenv="${1:-}" env="$REPO_ROOT/.env" dir pair key file n raw cur fv
    local missing="" unread="" names="" generate=0 moved=""
    dir="$(vigil_state_dir)" || return 1
    # Inspect first: a refuse path must not move .env or write a file.
    for pair in $_PG_SECRETS; do
        key="${pair%%:*}" file="$dir/${pair#*:}" cur=""
        fv="$(cat "$file" 2>/dev/null || true)"
        if [ -f "$env" ]; then
            n="$(grep -cE "${_ENV_LINE_RE}${key}=" "$env" || true)"
            raw="$(sed -nE "s/${_ENV_LINE_RE}${key}=//p" "$env" | tail -1)"
            if [ "$n" -gt 1 ]; then
                [ -n "$fv" ] || unread="${unread:+$unread }$key:dup:$n"
            elif case "$raw" in *'$'*|*'`'*) true ;; *) false ;; esac; then
                [ -n "$fv" ] || unread="${unread:+$unread }$key:exp"
            else
                cur="$(env_file_value "$key" "$env")"
            fi
        fi
        [ -n "$fv" ] || [ -n "$cur" ] || missing="${missing:+$missing }$key"
    done

    # Name an export this run will not use, before anything else changes.
    # A missing file is covered by the refusal; only a set file that differs.
    for pair in $_PG_SECRETS; do
        key="${pair%%:*}"
        cur="$(_pg_exported "$key")"
        [ -n "$cur" ] || continue
        fv="$(cat "$dir/${pair#*:}" 2>/dev/null || true)"
        [ -n "$fv" ] || continue
        [ "$cur" = "$fv" ] && continue
        names="${names:+$names, }$key"
    done

    if [ -n "$missing" ] || [ -n "$unread" ]; then
        # An unread .env line may hold the value: say that, not "file missing".
        if [ -n "$unread" ]; then
            [ -z "$names" ] || _note_compose_enable_exported_postgres_passwords "$dir" "$names" files
            for pair in $unread; do
                key="${pair%%:*}"
                file=""
                for n in $_PG_SECRETS; do
                    [ "${n%%:*}" = "$key" ] && file="$dir/${n#*:}"
                done
                case "$pair" in
                    *:dup:*)
                        echo "error: $env sets $key ${pair##*:} times, so it is not moved to $file; put the value in the file and delete the line." >&2
                        ;;
                    *:exp)
                        echo "error: $env's $key uses an expansion, so it is not moved to $file; put the value in the file and delete the line." >&2
                        ;;
                esac
            done
            return 1
        fi
        if [ -n "$dotenv" ] && [ "$dotenv" != "$env" ] && [ -f "$dotenv" ]; then
            for pair in $_PG_SECRETS; do
                key="${pair%%:*}"
                case " $missing " in *" $key "*) ;; *) continue ;; esac
                if [ -n "$(env_file_value "$key" "$dotenv")" ]; then
                    [ -z "$names" ] || _note_compose_enable_exported_postgres_passwords "$dir" "$names" files
                    echo "error: database passwords aren't read from $dotenv." >&2
                    return 1
                fi
            done
        fi
        if ! docker info >/dev/null 2>&1; then
            [ -z "$names" ] || _note_compose_enable_exported_postgres_passwords "$dir" "$names" files
            echo "error: Docker can't be reached, so this script can't tell whether a database already exists. Start Docker and run this script again." >&2
            return 1
        fi
        if docker inspect deeptempo-postgres >/dev/null 2>&1 \
            || docker volume inspect "${COMPOSE_PROJECT_NAME:-docker}_postgres_db" >/dev/null 2>&1 \
            || docker volume inspect "${COMPOSE_PROJECT_NAME:-docker}_postgres_data" >/dev/null 2>&1; then
            [ -z "$names" ] || _note_compose_enable_exported_postgres_passwords "$dir" "$names" files
            echo "error: a database already exists, and a database password file is missing." >&2
            echo "The files may belong to another user or folder: run this script as the user, and with the VIGIL_DIR, that Vigil was set up with (sudo uses root's home)." >&2
            echo "An exported database password isn't used. Missing:" >&2
            for pair in $_PG_SECRETS; do
                key="${pair%%:*}"
                case " $missing " in *" $key "*) echo "  $dir/${pair#*:}" >&2 ;; esac
            done
            echo "Make all three files hold the passwords the running stack was started with, readable by the owner only, and run this script again. Check the files that already exist too: Vigil may have generated them." >&2
            echo "If you no longer have the passwords, follow Change a database password in the README, which sets new ones in the database and recreates the services that use them, then run this script again." >&2
            return 1
        fi
        generate=1
        names=""
        for pair in $_PG_SECRETS; do
            key="${pair%%:*}"
            cur="$(_pg_exported "$key")"
            [ -n "$cur" ] || continue
            fv="$(cat "$dir/${pair#*:}" 2>/dev/null || true)"
            [ "$cur" = "$fv" ] && continue
            names="${names:+$names, }$key"
        done
    fi
    if [ -n "$names" ]; then
        if [ "$generate" = 1 ]; then
            _note_compose_enable_exported_postgres_passwords "$dir" "$names" generate
        else
            _note_compose_enable_exported_postgres_passwords "$dir" "$names" files
        fi
    fi
    # Usable repo .env values move into their files, as every other launcher does.
    _env_lock
    for pair in $_PG_SECRETS; do
        key="${pair%%:*}" file="$dir/${pair#*:}" cur=""
        [ -f "$env" ] || continue
        n="$(grep -cE "${_ENV_LINE_RE}${key}=" "$env" || true)"
        raw="$(sed -nE "s/${_ENV_LINE_RE}${key}=//p" "$env" | tail -1)"
        [ "$n" -gt 1 ] && continue
        case "$raw" in *'$'*|*'`'*) continue ;; esac
        cur="$(env_file_value "$key" "$env")"
        [ -n "$cur" ] || continue
        fv="$(cat "$file" 2>/dev/null || true)"
        if [ "$cur" != "$fv" ]; then
            mkdir -p "$dir" && chmod 700 "$dir" 2>/dev/null || true
            if ! _write_secret_file "$file" "$cur" || [ "$(cat "$file" 2>/dev/null)" != "$cur" ]; then
                echo "error: could not write $file" >&2
                _env_unlock
                return 1
            fi
            [ -z "$fv" ] || echo "$key in .env differs from $file; .env's value won and replaces it."
        fi
        if _env_write_line "$key"; then
            moved="${moved:+$moved, }$key"
        else
            echo "Warning: $key is still in .env, which could not be rewritten; $file holds it and is used. Delete that line from .env." >&2
        fi
    done
    _env_unlock
    [ -z "$moved" ] || echo "Moved $moved to the owner-only files in $dir."
    return 0
}

# Compose enable's ignored-export line: never points at ./start.sh.
_note_compose_enable_exported_postgres_passwords() {
    local dir="$1" names="$2"
    if [ "${3:-}" = generate ]; then
        echo "Ignoring the exported $names: new passwords will be generated in the files in $dir." >&2
    else
        echo "Ignoring the exported $names: the password files in $dir are used. If the exported value is the right one, save it in its file, follow Change a database password in the README if the database or running services don't have it, then run this script again." >&2
    fi
}

# The database owner's, vigil_app's and vigil_agent's passwords, per install,
# kept in postgres_password, postgres_app_password and postgres_agent_password in
# the State Directory and nowhere else. Never exported: dc hands them to Compose
# alone, and host processes get POSTGRES_PASSWORD_FILE.
#
# On every call a non-empty .env value wins over its file: it is written to the
# file, read back, and only then is its .env line dropped (one line says so).
# That moves an install from before the files, and again after a rollback or a
# restore of an older snapshot. A line it can't read one way (set twice, or an
# expansion) or can't drop (read-only .env) stays and is named, never "moved".
#
# Fills a missing file and keeps a set one. --replace-published (start.sh, which
# then runs sync_postgres_passwords) also replaces a published value and moves a
# value the caller exported (stash_exported_postgres_passwords). Without it the
# owner password is never minted while a Postgres volume may exist: that volume
# has one already, and Compose then stops with a message naming the fix.
ensure_postgres_passwords() {
    local replace="" env="$REPO_ROOT/.env" dir pair key file n raw cur src fv new moved=""
    [ "${1:-}" = "--replace-published" ] && replace="$PUBLISHED_POSTGRES_PASSWORDS"
    dir="$(vigil_state_dir)" || return 1
    mkdir -p "$dir" && chmod 700 "$dir" 2>/dev/null || true
    _env_lock
    for pair in $_PG_SECRETS; do
        key="${pair%%:*}" file="$dir/${pair#*:}" cur="" src="" unread=""
        if [ -f "$env" ]; then
            n="$(grep -cE "${_ENV_LINE_RE}${key}=" "$env" || true)"
            raw="$(sed -nE "s/${_ENV_LINE_RE}${key}=//p" "$env" | tail -1)"
            if [ "$n" -gt 1 ]; then
                _pg_report "$key:dup" ".env sets $key $n times, so it is not moved to $file; delete those lines."
                unread=1
            elif case "$raw" in *'$'*|*'`'*) true ;; *) false ;; esac; then
                _pg_report "$key:exp" ".env's $key uses an expansion, so it is not moved to $file; delete that line."
                unread=1
            else
                cur="$(env_file_value "$key" "$env")"
                [ -z "$cur" ] || src=".env"
            fi
        fi
        if [ -n "$replace" ]; then
            new="$(eval "printf '%s' \"\${_PG_EXPORTED_$key:-}\"")"
            unset "_PG_EXPORTED_$key"
            if [ -z "$cur" ]; then
                cur="$new"; [ -z "$cur" ] || src="the exported"
            elif [ -n "$new" ] && [ "$new" != "$cur" ]; then
                echo "The exported $key differs from .env's; .env's is used." >&2
            fi
        fi
        fv="$(cat "$file" 2>/dev/null || true)"
        new="$cur"
        case " $replace " in *" $new "*) [ -z "$new" ] || { new="" src="${src:+$src published}"; } ;; esac
        if [ -z "$new" ]; then
            new="$fv"
            case " $replace " in *" $new "*) [ -z "$new" ] || { new=""; echo "Replacing the published $key in $file"; } ;; esac
            # A line left unread may hold the database's value: only a caller
            # that then syncs the database (--replace-published) mints past it.
            if [ -z "$new" ] && { [ -z "$unread" ] || [ -n "$replace" ]; } \
                    && { [ "$key" != POSTGRES_PASSWORD ] || [ -n "$replace" ] \
                    || ! _postgres_volume_may_exist; }; then
                new="$(_mint_hex 32)"
                [ -z "$new" ] || echo "Generated $key at $file"
            fi
        elif [ -n "$fv" ] && [ "$fv" != "$new" ]; then
            echo "$key in $src differs from $file; $src value won and replaces it."
        fi
        if [ -n "$new" ] && [ "$new" != "$fv" ]; then
            if ! _write_secret_file "$file" "$new" || [ "$(cat "$file" 2>/dev/null)" != "$new" ]; then
                echo "Warning: could not write $file; $key is unchanged." >&2
                continue
            fi
        fi
        case "$src" in
            "the exported") [ "$new" = "$fv" ] || moved="${moved:+$moved, }$key (exported)"; continue ;;
            ".env published") echo "Dropped the published $key from .env; $file is used." ;;
            ".env") ;;
            *) continue ;;
        esac
        # The file holds .env's value (or its replacement): now drop the line.
        if _env_write_line "$key"; then
            [ "$src" = ".env" ] && moved="${moved:+$moved, }$key"
        else
            _pg_report "$key:keep" "$key is still in .env, which could not be rewritten; $file holds it and is used. Delete that line from .env."
        fi
    done
    _env_unlock
    [ -z "$moved" ] || echo "Moved $moved to the owner-only files in $dir."
    # Whatever load_env exported must not reach Compose's containers or a host process.
    unset POSTGRES_PASSWORD POSTGRES_APP_PASSWORD POSTGRES_AGENT_PASSWORD
    return 0
}

# The bundled Elasticsearch's passwords (elastic profile), per install.
# Fill-only: Elasticsearch stores ELASTIC_PASSWORD on first start; elastic-setup
# re-applies KIBANA_SYSTEM_PASSWORD on every start.
ensure_elastic_passwords() {
    _fill_env_secret ELASTIC_PASSWORD "the bundled Elasticsearch's elastic password"
    _fill_env_secret KIBANA_SYSTEM_PASSWORD "the bundled Kibana's kibana_system password"
}
# Comment out KEY's line in .env, in place (same way _fill_env_secret rewrites
# it). Only a single, uncommented line; the shell's copy of KEY goes with it.
_comment_out_env_line() {
    local key="$1" env="$REPO_ROOT/.env" re="${_ENV_LINE_RE}${1}="
    [ "$(grep -cE "$re" "$env" || true)" = 1 ] || return 0
    (umask 077; awk -v re="$re" '$0 ~ re { print "# " $0; next } { print }' "$env" > "$env.tmp.$$") \
        && cat "$env.tmp.$$" > "$env" || { rm -f "$env.tmp.$$"; return 0; }
    rm -f "$env.tmp.$$"
    unset "$key"
}

# The bundled Kafka broker's logins (kafka profile), per install: Vigil's
# (KAFKA_SASL_PASSWORD, user vigil), a producer's, and the broker's own
# super user. Fill-only. Vigil's is left alone when .env names another login.
# An .env copied from an older env.example still carries the old open-broker
# lines (PLAINTEXT, no mechanism, no login, a bundled address): they are
# commented out, so each install shape's default (the bundled broker's login)
# applies. Any other value is the operator's and stays.
ensure_kafka_logins() {
    [ -f "$REPO_ROOT/.env" ] || return 0
    local user key v addr
    user="$(env_file_value KAFKA_SASL_USERNAME)"
    if [ -z "$user" ] || [ "$user" = vigil ]; then
        _fill_env_secret KAFKA_SASL_PASSWORD "Vigil's login to the bundled Kafka broker"
    fi
    _fill_env_secret KAFKA_PRODUCER_PASSWORD "the bundled Kafka broker's producer login"
    _fill_env_secret KAFKA_BROKER_ADMIN_PASSWORD "the bundled Kafka broker's own admin credential"
    for key in KAFKA_SASL_PASSWORD KAFKA_PRODUCER_PASSWORD KAFKA_BROKER_ADMIN_PASSWORD; do
        [ -n "$(printenv "$key" 2>/dev/null || true)" ] && continue
        v="$(env_file_value "$key")"
        [ -z "$v" ] || export "$key=$v"
    done
    addr="$(env_file_value KAFKA_BOOTSTRAP_SERVERS)"
    if [ -z "$user" ] && [ "$(env_file_value KAFKA_SECURITY_PROTOCOL)" = PLAINTEXT ] \
            && [ -z "$(env_file_value KAFKA_SASL_MECHANISM)" ]; then
        case "$addr" in ""|localhost:9092|kafka:29092|kafka:9092)
            _comment_out_env_line KAFKA_SECURITY_PROTOCOL
            _comment_out_env_line KAFKA_SASL_MECHANISM
            [ -z "$addr" ] || _comment_out_env_line KAFKA_BOOTSTRAP_SERVERS
            echo "Kafka: .env's old open-broker lines are commented out; Vigil now signs in to the bundled broker" >&2 ;;
        esac
    fi
}

# Host-run daemon and backend: sign in to the bundled broker unless .env points
# elsewhere. core/config.py keeps PLAINTEXT as its default, so an operator's own
# plain broker still works. Call after load_env and ensure_kafka_logins.
export_kafka_defaults() {
    case "${KAFKA_BOOTSTRAP_SERVERS:-}" in ""|localhost:9092|kafka:*) ;; *) return 0 ;; esac
    export KAFKA_SECURITY_PROTOCOL="${KAFKA_SECURITY_PROTOCOL:-SASL_PLAINTEXT}"
    export KAFKA_SASL_MECHANISM="${KAFKA_SASL_MECHANISM:-PLAIN}"
    export KAFKA_SASL_USERNAME="${KAFKA_SASL_USERNAME:-vigil}"
}

# True when Grafana has (or may have) stored its admin password: its container
# or grafana_data volume exists, or Docker can't say.
_grafana_may_have_stored() {
    ! docker info >/dev/null 2>&1 || docker inspect deeptempo-grafana >/dev/null 2>&1 \
        || docker volume inspect "${COMPOSE_PROJECT_NAME:-docker}_grafana_data" >/dev/null 2>&1
}

# Grafana's admin password, per install. Grafana stores it on first start, so
# env.example's old "admin" is replaced only before then; after, change it with
# `grafana cli admin reset-admin-password` (note_stored_grafana_admin says so).
# Compose's grafana service refuses to start on an empty value, so a caller that
# never ran load_env still gets .env's.
ensure_grafana_password() {
    local replace="admin" cur
    cur="$(env_file_value GRAFANA_PASSWORD)"
    if [ -z "$cur" ] || [ "$cur" = "admin" ]; then
        _grafana_may_have_stored && replace=""
        _fill_env_secret GRAFANA_PASSWORD "Grafana's admin password" "$replace"
    fi
    [ -n "$(printenv GRAFANA_PASSWORD 2>/dev/null || true)" ] && return 0
    cur="$(env_file_value GRAFANA_PASSWORD)"
    [ -z "$cur" ] || export "GRAFANA_PASSWORD=$cur"
}

# One line for an install whose .env still holds the old "admin" that Grafana
# has already stored. Called once by start.sh, not from dc (many calls, some in
# subshells). Changes nothing.
note_stored_grafana_admin() {
    [ "$(env_file_value GRAFANA_PASSWORD)" = "admin" ] || return 0
    docker info >/dev/null 2>&1 || return 0
    _grafana_may_have_stored || return 0
    echo "Note: Grafana's admin login is still admin/admin (it stores the password on first start). Set a new one with: docker exec deeptempo-grafana grafana cli admin reset-admin-password <new value>, then put the same value in GRAFANA_PASSWORD in .env." >&2
}

# True when the named container or Compose volume exists (the service may have
# stored its first password), or Docker can't say.
_service_may_have_stored() {
    ! docker info >/dev/null 2>&1 || docker inspect "$1" >/dev/null 2>&1 \
        || docker volume inspect "${COMPOSE_PROJECT_NAME:-docker}_$2" >/dev/null 2>&1
}

# pgAdmin's admin password (dev profile), as for Grafana: the published "admin"
# is replaced only before pgAdmin stores it on first start.
ensure_pgadmin_password() {
    local replace="admin" cur
    cur="$(env_file_value PGADMIN_PASSWORD)"
    if [ -z "$cur" ] || [ "$cur" = "admin" ]; then
        _service_may_have_stored deeptempo-pgadmin pgadmin_data && replace=""
        _fill_env_secret PGADMIN_PASSWORD "pgAdmin's admin password" "$replace"
    fi
    [ -n "$(printenv PGADMIN_PASSWORD 2>/dev/null || true)" ] && return 0
    cur="$(env_file_value PGADMIN_PASSWORD)"
    [ -z "$cur" ] || export "PGADMIN_PASSWORD=$cur"
}

_SPLUNK_PUBLISHED="your_splunk_password changeme123"
_splunk_is_published() { case " $_SPLUNK_PUBLISHED " in *" $1 "*) return 0 ;; esac; return 1; }

# True when SPLUNK_URL is empty or names the bundled container. Otherwise
# SPLUNK_PASSWORD is the integration's login to the operator's own Splunk.
_splunk_url_is_local() {
    local url host
    url="$(printenv SPLUNK_URL 2>/dev/null || true)"
    [ -n "$url" ] || url="$(env_file_value SPLUNK_URL)"
    host="${url#*://}"; host="${host%%/*}"; host="${host%:*}"
    case "$host" in ""|splunk|localhost|127.0.0.1) return 0 ;; *) return 1 ;; esac
}

# The bundled Splunk's admin password (splunk profile). A published value is
# replaced only before Splunk stores it on first start; another Splunk's
# password is never touched.
ensure_splunk_password() {
    _splunk_url_is_local || return 0
    local replace="$_SPLUNK_PUBLISHED" cur
    cur="$(env_file_value SPLUNK_PASSWORD)"
    if [ -z "$cur" ] || _splunk_is_published "$cur"; then
        _service_may_have_stored deeptempo-splunk splunk_etc && replace=""
        _fill_env_secret SPLUNK_PASSWORD "the bundled Splunk's admin password" "$replace"
    fi
    [ -n "$(printenv SPLUNK_PASSWORD 2>/dev/null || true)" ] && return 0
    cur="$(env_file_value SPLUNK_PASSWORD)"
    [ -z "$cur" ] || export "SPLUNK_PASSWORD=$cur"
}

# One line per bundled service whose .env still holds a published password the
# service has already stored. Called once by start.sh, not from dc. Changes nothing.
note_stored_published_logins() {
    docker info >/dev/null 2>&1 || return 0
    local cur
    if [ "$(env_file_value PGADMIN_PASSWORD)" = "admin" ] \
        && _service_may_have_stored deeptempo-pgadmin pgadmin_data; then
        echo "Note: pgAdmin's stored login still uses the published password \"admin\". Change it in pgAdmin (user menu > Change Password), then put the same value in PGADMIN_PASSWORD in .env." >&2
    fi
    cur="$(env_file_value SPLUNK_PASSWORD)"
    if [ -n "$cur" ] && _splunk_url_is_local \
        && _splunk_is_published "$cur" \
        && _service_may_have_stored deeptempo-splunk splunk_etc; then
        echo "Note: the bundled Splunk's stored admin login still uses the published password in SPLUNK_PASSWORD. Change it in Splunk (Settings > Users > admin), then put the same value in SPLUNK_PASSWORD in .env." >&2
    fi
    return 0
}

# True when Compose's postgres_db or postgres_data volume (or its container) exists, or
# Docker can't say.
_postgres_volume_may_exist() {
    docker info >/dev/null 2>&1 || return 0
    docker inspect deeptempo-postgres >/dev/null 2>&1 && return 0
    docker volume inspect "${COMPOSE_PROJECT_NAME:-docker}_postgres_db" >/dev/null 2>&1 && return 0
    docker volume inspect "${COMPOSE_PROJECT_NAME:-docker}_postgres_data" >/dev/null 2>&1
}

# Set the passwords in the State Directory's files inside deeptempo-postgres, as
# the owner over the container's local socket, which the stock image trusts
# without a password. The files are the source of truth and this can always run
# again, so a change cut off between writing a file and here finishes on the
# next ./start.sh. vigil_app and vigil_agent are set once the upgrade one-shot
# has created them (which sets them too).
sync_postgres_passwords() {
    local owner app agent dir i=0
    dir="$(vigil_state_dir)" || return 1
    owner="$(cat "$dir/postgres_password" 2>/dev/null || true)"
    app="$(cat "$dir/postgres_app_password" 2>/dev/null || true)"
    agent="$(cat "$dir/postgres_agent_password" 2>/dev/null || true)"
    if [ -z "$owner" ] || [ -z "$app" ] || [ -z "$agent" ]; then
        echo "postgres_password, postgres_app_password and postgres_agent_password must all be set in $dir" >&2
        return 1
    fi
    # Over TCP: the first boot's init server listens on the socket only, and
    # restarts once it is done.
    until docker exec deeptempo-postgres pg_isready -q -h 127.0.0.1 -U deeptempo -d deeptempo_soc 2>/dev/null; do
        i=$((i + 1))
        [ "$i" -lt 60 ] || { echo "PostgreSQL did not become ready" >&2; return 1; }
        sleep 1
    done
    # \getenv, so neither value is on a command line.
    printf '%s\n' \
        '\getenv owner_pw VIGIL_OWNER_PW' \
        '\getenv app_pw VIGIL_APP_PW' \
        '\getenv agent_pw VIGIL_AGENT_PW' \
        "ALTER ROLE deeptempo PASSWORD :'owner_pw';" \
        "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vigil_app') AS has_app \\gset" \
        '\if :has_app' \
        "ALTER ROLE vigil_app PASSWORD :'app_pw';" \
        '\endif' \
        "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vigil_agent') AS has_agent \\gset" \
        '\if :has_agent' \
        "ALTER ROLE vigil_agent PASSWORD :'agent_pw';" \
        '\endif' \
        | VIGIL_OWNER_PW="$owner" VIGIL_APP_PW="$app" VIGIL_AGENT_PW="$agent" docker exec -i \
            -e VIGIL_OWNER_PW -e VIGIL_APP_PW -e VIGIL_AGENT_PW deeptempo-postgres \
            psql -X -q -v ON_ERROR_STOP=1 -U deeptempo -d deeptempo_soc >/dev/null \
        || { echo "Could not set the database passwords from $dir" >&2; return 1; }
}

# The password .env or the environment holds, for host scripts that call
# /api/* themselves. Empty when neither has one.
bifrost_admin_password() {
    if [ -n "${BIFROST_ADMIN_PASSWORD:-}" ]; then
        printf '%s' "$BIFROST_ADMIN_PASSWORD"
        return 0
    fi
    env_file_value BIFROST_ADMIN_PASSWORD
}

# Is this venv the one .python-version asks for, on this machine's architecture?
# Guards against a venv left behind by an earlier setup — a different pin, or an
# interpreter that has since been upgraded or uninstalled out from under it.
venv_is_healthy() {
    local venv="$1"
    [ -x "$venv/bin/python" ] || return 1
    "$venv/bin/python" - "$(python_pin)" "$(uname -m)" <<'PY' 2>/dev/null
import platform, sys
want, arch = sys.argv[1], sys.argv[2]
have = ".".join(str(n) for n in sys.version_info[:2])
sys.exit(0 if have == want and platform.machine() == arch else 1)
PY
}

# --- Ensure venv exists, matches the pin, and is activated ---
# The venv is disposable, not precious: a warm rebuild takes under a second, so
# anything that doesn't match the pin is discarded rather than reused. Repairing
# in place is what let a mismatched venv survive run after run.
ensure_venv() {
    ensure_uv || return 1
    local venv="$REPO_ROOT/venv" pin; pin=$(python_pin)

    if [ -d "$venv" ] && ! venv_is_healthy "$venv"; then
        echo "Existing venv does not match Python $pin on $(uname -m); rebuilding..." >&2
        rm -rf "$venv"
    fi

    if [ ! -d "$venv" ]; then
        echo "Provisioning Python $pin..."
        "$UV" python install "$pin" >&2 || {
            echo "Could not provision Python $pin." >&2
            return 1
        }
        # --python-preference as a FLAG, not the UV_PYTHON_PREFERENCE env var:
        # the flag cannot be overridden by the user's environment, and without
        # it uv reuses any same-version interpreter it finds on PATH — which is
        # exactly the conda/Rosetta interpreter this design exists to avoid.
        "$UV" venv --python "$pin" --python-preference only-managed "$venv" >&2 || {
            echo "Failed to create the virtual environment." >&2
            return 1
        }
        # Assert what we just built, rather than assuming the toolchain got it
        # right. Without this, a wrong interpreter is not noticed until a
        # native package fails to build, minutes and many lines later.
        venv_is_healthy "$venv" || {
            echo "Provisioned interpreter is not Python $pin/$(uname -m):" >&2
            "$venv/bin/python" -c 'import platform,sys; print(" ", sys.version, platform.machine())' >&2 || true
            rm -rf "$venv"
            return 1
        }
    fi
    source "$venv/bin/activate"
}

# --- Install Python deps ---
# A failed install is fatal, not a warning: the installer applies dependencies
# as a single transaction, so one package that won't build leaves *nothing*
# installed, and carrying on defers the failure to whatever imports first.
install_python_deps() {
    ensure_uv || return 1
    local venv="$REPO_ROOT/venv"
    local src; src=$(deps_source)
    local log="$REPO_ROOT/logs/pip-install.log"
    mkdir -p "$REPO_ROOT/logs"

    echo "Installing Python dependencies from $(basename "$src") (log: $log)..."
    rotate_log "$log"
    if ! "$UV" pip install --python "$venv/bin/python" -r "$src" >"$log" 2>&1; then
        echo "" >&2
        echo "Failed to install Python dependencies. Last 30 lines:" >&2
        tail -30 "$log" >&2
        echo "" >&2
        echo "Full log: $log" >&2
        return 1
    fi
    verify_python_env
}

# setup_dev.sh only. start.sh and the desktop path share install_python_deps and
# have no use for linters. Non-fatal: a missing linter should not block a dev env.
install_dev_deps() {
    ensure_uv || return 0
    local venv="$REPO_ROOT/venv"
    local log="$REPO_ROOT/logs/pip-install.log"
    mkdir -p "$REPO_ROOT/logs"

    echo "Installing lint toolchain from requirements-dev.txt..."
    if ! "$UV" pip install --python "$venv/bin/python" \
            -r "$REPO_ROOT/requirements-dev.txt" >>"$log" 2>&1; then
        echo "Warning: lint toolchain install failed (see $log) - continuing." >&2
        return 0
    fi
    # Announced, not silent: the next commit reformatting itself is otherwise
    # unexplained.
    if "$venv/bin/pre-commit" install >/dev/null 2>&1; then
        echo "Installed the pre-commit hook (black, isort, flake8 on services/ and core/)."
    else
        echo "Warning: could not install the pre-commit hook - continuing." >&2
    fi
}

# Prove the venv can import what the services actually need. Cause-agnostic by
# design: this catches a wrong-architecture interpreter, a half-finished
# install, a failed native build, or a venv orphaned by an OS upgrade — all of
# which otherwise surface far downstream as a bare ModuleNotFoundError from
# whichever module happened to import first.
verify_python_env() {
    local venv="$REPO_ROOT/venv"
    local probe='import sqlalchemy, fastapi, uvicorn, arq, redis, anthropic'
    "$venv/bin/python" -c "$probe" 2>/dev/null && return 0
    echo "" >&2
    echo "The venv is missing packages Vigil needs:" >&2
    "$venv/bin/python" -c "$probe" >&2 || true
    echo "" >&2
    echo "Install log: $REPO_ROOT/logs/pip-install.log" >&2
    echo "Delete venv/ and re-run to rebuild from scratch." >&2
    return 1
}

# --- Wait for URL to return 2xx ---
wait_for_url() {
    local url="$1" timeout="${2:-60}" i=0
    while [ $i -lt "$timeout" ]; do
        curl -sf --max-time 2 "$url" >/dev/null 2>&1 && return 0
        sleep 1; i=$((i + 1))
    done
    return 1
}

# --- Whole seconds on a clock that wall-clock corrections cannot step ---
# A WSL2 guest's clock can jump by hours, and $SECONDS follows it. macOS has no
# /proc/uptime.
monotonic_seconds() {
    local up
    if [ -r /proc/uptime ]; then
        read -r up _ </proc/uptime
        echo "${up%%.*}"
    else
        echo "$SECONDS"
    fi
}

# --- Wait for the daemon-mode backend to serve health ---
# /api/health only answers once the lifespan has connected every enabled MCP
# server, so a healthy start can take minutes (#2910). Polls URL while PID is
# alive, saying so every 15s; fails as soon as PID exits, or after TIMEOUT.
wait_for_backend() {
    # Elapsed time, not a loop count: curl can block 2s on a socket uvicorn accepted.
    local url="$1" pid="$2" timeout="${3:-300}" start elapsed next=15
    start=$(monotonic_seconds)
    while [ $(($(monotonic_seconds) - start)) -lt "$timeout" ]; do
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "Backend exited during startup." >&2
            return 1
        fi
        curl -sf --max-time 2 "$url" >/dev/null 2>&1 && return 0
        elapsed=$(($(monotonic_seconds) - start))
        if [ "$elapsed" -ge "$next" ]; then
            echo "Backend startup still in progress (${elapsed}s, connecting MCP servers)..."
            next=$((next + 15))
        fi
        sleep 1
    done
    echo "Backend did not serve health within ${timeout}s." >&2
    return 1
}

# Stop a backend that failed wait_for_backend, so the next ./start.sh -d is not
# refused with "Backend already running". PIDFILE holds the --reload reloader;
# its child holds the port, hence the pkill (as in shutdown_all.sh).
abort_backend_start() {
    local pidfile="$1" log="$2" match="${3:-uvicorn services.api.main:app}" i=0
    [ -f "$pidfile" ] && kill "$(cat "$pidfile")" 2>/dev/null || true
    pkill -f "$match" 2>/dev/null || true
    while pgrep -f "$match" >/dev/null 2>&1 && [ $i -lt 10 ]; do
        sleep 1; i=$((i + 1))
    done
    pkill -9 -f "$match" 2>/dev/null || true
    rm -f "$pidfile"
    echo "Backend failed to start and was stopped; the SOC daemon, LLM worker and agent layer were not started. See $log:" >&2
    tail -n 20 "$log" >&2 2>/dev/null || true
    return 0
}

# --- Wait for a background process to log that it is ready ---
# Succeeds once LOG contains LINE while PID is still alive; fails as soon as PID
# exits, or after TIMEOUT seconds. On failure prints NAME and the log's tail.
wait_for_log_line() {
    local name="$1" pid="$2" log="$3" line="$4" timeout="${5:-60}" i=0
    while [ $i -lt "$timeout" ]; do
        kill -0 "$pid" 2>/dev/null || break
        grep -qF "$line" "$log" 2>/dev/null && return 0
        sleep 1; i=$((i + 1))
    done
    if kill -0 "$pid" 2>/dev/null; then
        echo "$name did not report ready within ${timeout}s. See $log:" >&2
    else
        echo "$name exited during startup. See $log:" >&2
    fi
    tail -n 20 "$log" >&2 2>/dev/null || true
    return 1
}

# --- Ensure a docker service is running ---
# Profiled services (splunk, kafka, observability...) need COMPOSE_PROFILES set
# or `up` silently no-ops on them.
ensure_container() {
    local name="$1" service="$2" profile="${3:-}"
    # Anchored exact-name match so e.g. deeptempo-postgres-test doesn't
    # mask a missing deeptempo-postgres.
    # Redis and Postgres are the exceptions: an install that predates Redis's
    # password has a running, open Redis, and one that predates the owner
    # password's secret file has a postgres with it in its environment.
    # Returning here would leave them that way. `up -d` is a no-op when nothing
    # changed and recreates the container when its config did.
    if [ -n "$(docker ps -q -f "name=^${name}$")" ]; then
        case "$service" in redis|postgres) ;; *) return 0 ;; esac
        # Logs are saved first: a recreate discards them.
        save_container_logs "$name"
        dc up -d "$service"
        return
    fi
    # `up -d` on a stopped container may recreate it, which discards its logs.
    save_container_logs "$name"
    if [ -n "$profile" ]; then
        COMPOSE_PROFILES="$profile" dc up -d "$service"
    else
        dc up -d "$service"
    fi
}

# --- Start every service in the resolved autostart list ---
# postgres/redis/bifrost are prepended unconditionally: the app can't boot
# without them (schema init hard-fails if postgres is down), so a saved list
# that omits them — via a Settings toggle or a hand-edit — must not brick
# startup. Mirrors REQUIRED_SERVICES in core/platform/service_manager.py.
start_autostart_services() {
    local svc profile container seen=" "
    for svc in postgres redis bifrost $(read_autostart); do
        case "$seen" in *" $svc "*) continue ;; esac  # dedupe
        seen="$seen$svc "
        if [ "$svc" = "ollama" ]; then
            ensure_ollama
            continue
        fi
        profile="$(service_profile "$svc")"
        container="$(service_container "$svc")"
        ensure_container "$container" "$svc" "$profile"
        [ "$svc" = "postgres" ] && wait_for_postgres || true
    done
}

# --- Wait for postgres readiness ---
# Its healthcheck is over TCP: a first start after a major upgrade loads the
# migrated database on a socket-only server first, which can take minutes.
wait_for_postgres() {
    local s
    while s="$(docker inspect -f '{{.State.Status}}/{{if .State.Health}}{{.State.Health.Status}}{{end}}' deeptempo-postgres 2>/dev/null)"; do
        case "$s" in
            running/healthy) return 0 ;;
            running/starting) sleep 2 ;;
            *) break ;;
        esac
    done
    echo "Warning: PostgreSQL may not be ready" >&2
    return 1
}

# Host State Directory, the path `backups.json` is read from.
host_state_dir() {
    local state
    state="$(vigil_state_dir)" || return 1
    mkdir -p "$state"
    (cd "$state" && pwd)
}

# The user the backup and upgrade one-shots run as: the host's uid:gid, so what
# they write in the bind mounts is the host user's. On macOS the host uid (501)
# cannot enter the image's /home/vigil, owned by its vigil user (1000), and
# Docker Desktop writes bind mounts as the host user whatever the container's
# uid, so there they run as the image's user. VIGIL_BACKUP_RUN_USER overrides both.
backup_run_user() {
    if [ -n "${VIGIL_BACKUP_RUN_USER:-}" ]; then
        echo "$VIGIL_BACKUP_RUN_USER"
    elif [ "$(uname -s)" = Darwin ]; then
        echo "1000:1000"
    else
        echo "$(id -u):$(id -g)"
    fi
}

# Host paths and `docker compose run` flags every backup container shares.
# Exports the State Directory and investigation workdir the compose `backup`
# service mounts and sets BACKUP_RUN_ARGS (backup_run_user, plus the repo-root .env
# when present, mounted $1: ro by default).
prepare_backup_mounts() {
    local env_mode="${1:-ro}"
    local investigations="${ORCHESTRATOR_WORKDIR:-$REPO_ROOT/data/investigations}"
    local upgrade="${VIGIL_UPGRADE_HOST_DIR:-$HOME/.vigil-upgrade}"
    case "$investigations" in
        /*) ;;
        *) investigations="$REPO_ROOT/$investigations" ;;
    esac
    mkdir -p "$investigations"
    export VIGIL_BACKUP_STATE_DIR="$(host_state_dir)"
    export VIGIL_BACKUP_INVESTIGATIONS_DIR="$(cd "$investigations" && pwd)"
    mkdir -p "$upgrade"
    export VIGIL_UPGRADE_HOST_DIR="$(cd "$upgrade" && pwd)"
    # Exported too: compose reads it for the backup services it starts as
    # dependencies of a one-shot (backup-pre-upgrade), which --user does not reach.
    export VIGIL_BACKUP_RUN_USER="$(backup_run_user)"
    BACKUP_RUN_ARGS=(--user "$VIGIL_BACKUP_RUN_USER")
    if [ -f "$REPO_ROOT/.env" ]; then
        BACKUP_RUN_ARGS+=(-v "$REPO_ROOT/.env:/app/.env:$env_mode")
    fi
    # The erasure list the host API keeps (core/audit/retention.outside_path):
    # mounted at a fixed path, or every snapshot would carry an empty list and a
    # restore would bring erased people back. The env var outranks the .env above.
    local erasure="${VIGIL_ERASURE_DIR:-${VIGIL_UPGRADE_DIR:-}}"
    if [ -n "$erasure" ]; then
        case "$erasure" in
            /*) ;;
            *) erasure="$REPO_ROOT/$erasure" ;;
        esac
        mkdir -p "$erasure"
        BACKUP_RUN_ARGS+=(-v "$(cd "$erasure" && pwd):/var/lib/vigil-erasure"
            -e VIGIL_ERASURE_DIR=/var/lib/vigil-erasure)
    fi
}

# Before the schema is touched: take a restore point when this image would
# migrate or the recorded version changed. The snapshot id is written under
# the upgrade directory for the upgrade one-shot. Runs even with no backups.json.
backup_pre_upgrade() {
    local loop="${BACKUP_LOOP_CONTAINER:-vigil-backup-loop}"
    prepare_backup_mounts
    # An old loop would hold the backup lock, and could snapshot mid-upgrade.
    save_container_logs "$loop"
    docker rm -f "$loop" >/dev/null 2>&1 || true
    # Build first: an image from before this command existed would exit 2.
    # Kept apart from the run so the message below means the snapshot itself
    # failed; the desktop app offers its acknowledgement only on that line.
    dc build backup-pre-upgrade || return 1
    dc run --rm "${BACKUP_RUN_ARGS[@]}" backup-pre-upgrade || {
        echo "Pre-upgrade backup failed. Set VIGIL_UPGRADE_ACK_VERSION to this" \
            "release and a non-empty VIGIL_UPGRADE_ACK_REASON to start without" \
            "a restore point." >&2
        return 1
    }
}

# The upgrade one-shot, after backup_pre_upgrade. --no-deps: compose run would
# start backup-pre-upgrade again and take a second snapshot.
run_schema_upgrade() {
    backup_pre_upgrade || return 1
    dc run --rm --no-deps "${BACKUP_RUN_ARGS[@]}" upgrade || {
        echo "Upgrade failed. This install stays down until the cause is fixed" \
            "or the previous release is reinstalled. Set VIGIL_UPGRADE_ACK_VERSION" \
            "to this release and a non-empty VIGIL_UPGRADE_ACK_REASON to start" \
            "without a restore point." >&2
        return 1
    }
}
