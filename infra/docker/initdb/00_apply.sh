#!/bin/sh
# Set vigil_app's and vigil_agent's passwords after python -m core.upgrade has
# created the roles. The three passwords are Compose secrets: the owner's,
# vigil_app's and vigil_agent's, each distinct. App processes log in as
# vigil_app and the agent processes as vigil_agent; the owner password stays on
# the database server and this step. The values are set only in this shell, and
# psql reads them with \getenv, so none is on a command line
# (/proc/<pid>/cmdline is world-readable) or in the container's configuration.
# With --check, only the checks run: upgrade-oneshot.sh calls that before
# core.upgrade logs in.
secrets=/run/secrets
fix="run ./start.sh (or, on Compose, ./start.sh secrets and the export lines it prints), then recreate the upgrade service"

# The secret's value trimmed at both ends, as Python's str.strip() reads it;
# missing or empty is fatal.
read_secret() {
    v=""
    [ -r "$secrets/$1" ] && v=$(cat "$secrets/$1")
    lead=${v%%[![:space:]]*}; v=${v#"$lead"}
    trail=${v##*[![:space:]]}; v=${v%"$trail"}
    if [ -z "$v" ]; then
        echo "ERROR: $secrets/$1 is missing or empty; $fix." >&2
        exit 1
    fi
    printf '%s' "$v"
}
owner_pw=$(read_secret postgres_owner_password) || exit 1
app_pw=$(read_secret postgres_app_password) || exit 1
agent_pw=$(read_secret postgres_agent_password) || exit 1

if [ "$app_pw" = "$owner_pw" ]; then
    echo "ERROR: POSTGRES_APP_PASSWORD must differ from the database owner password; $fix." >&2
    exit 1
fi
if [ "$agent_pw" = "$app_pw" ] || [ "$agent_pw" = "$owner_pw" ]; then
    echo "ERROR: POSTGRES_AGENT_PASSWORD must differ from the vigil_app and owner passwords; $fix." >&2
    exit 1
fi
# Published values (core/storage/connection.py _SHIPPED_DEFAULT_PASSWORDS).
# DEV_MODE=true is the opt-in local mode that still accepts them.
if [ "${DEV_MODE:-false}" != "true" ]; then
    for pw in "$owner_pw" "$app_pw" "$agent_pw"; do
        case "$pw" in
            deeptempo_secure_password_change_me|vigil_app_password_change_me|vigil_agent_password_change_me|change-me-before-production)
                echo "ERROR: a database password is a published default; run ./start.sh once to replace it (or set DEV_MODE=true)." >&2
                exit 1 ;;
        esac
    done
fi
[ "${1:-}" = "--check" ] && exit 0

: "${PGUSER:=${POSTGRES_USER}}"
: "${PGDATABASE:=${POSTGRES_DB}}"
PGPASSWORD="$owner_pw" POSTGRES_APP_PASSWORD="$app_pw" POSTGRES_AGENT_PASSWORD="$agent_pw"
export PGUSER PGDATABASE PGPASSWORD POSTGRES_APP_PASSWORD POSTGRES_AGENT_PASSWORD
echo "setting vigil_app and vigil_agent passwords"
printf '%s\n' \
    '\getenv pw POSTGRES_APP_PASSWORD' \
    '\getenv agent_pw POSTGRES_AGENT_PASSWORD' \
    "ALTER ROLE vigil_app PASSWORD :'pw';" \
    "ALTER ROLE vigil_agent PASSWORD :'agent_pw';" \
    "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.alembic_version FROM vigil_app;" \
    "GRANT SELECT ON TABLE public.alembic_version TO vigil_app;" \
    | psql -X -v ON_ERROR_STOP=1
echo "apply complete"
