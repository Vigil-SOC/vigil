#!/bin/sh
# Collect a support bundle for Vigil: one redacted tar.gz in the current
# directory. Portable POSIX sh, baseline tools only. Format: README.md.
#
#   vigil-support.sh [--mode native|compose|desktop|helm] [--state-dir DIR] [--since DAYS]
#                    [--release NAME] [--namespace NS]   (the last two: --mode helm only)
#                    [--medic]
#   vigil-support.sh survey [--mode native|compose|helm] [--release NAME --namespace NS]
#                    [--release-list FILE]      (a deployment survey, no bundle)
#
# Exit 0: a bundle (survey: a survey file) was written. Exit 1: none was.

set -u
umask 077
LC_ALL=C
export LC_ALL
unset ENABLE_KEYRING # nothing here may reach for the OS keychain
exec </dev/null      # never waits for input

HERE=$(cd "$(dirname "$0")" 2>/dev/null && pwd -P)
REDACT="$HERE/redact.awk"
NAMES="$HERE/secret-names.txt"
VERSION=unknown
[ -r "$HERE/VERSION" ] && read -r VERSION _ <"$HERE/VERSION"
case $VERSION in '' | *[!0-9A-Za-z.+_-]*) VERSION=unknown ;; esac # it is part of a file name

# Limits. The VIGIL_SUPPORT_* overrides exist for tests.
SRC_SECS=${VIGIL_SUPPORT_SOURCE_SECS:-60}
LOG_SECS=${VIGIL_SUPPORT_LOG_SECS:-90}
TOTAL_SECS=${VIGIL_SUPPORT_TOTAL_SECS:-300}
SRC_MAX=${VIGIL_SUPPORT_SOURCE_MAX:-52428800} # 50 MiB raw per source, newest kept
MEDIC_MAX=1048576 # 1 MiB; a larger Medic section is malformed, never cut
BUNDLE_MAX=1073741824 # 1 GiB raw per bundle
MIN_FREE_KB=$((BUNDLE_MAX / 1024))
FS_ROOT=${VIGIL_SUPPORT_FS_ROOT:-} # prefix for system paths, for tests
API_URL=${VIGIL_API_URL:-http://localhost:6987}

NOTICE="DATA NOTICE: this bundle holds information from this machine: its hostname,
the full process list with command lines, system logs and disk usage. Known
credential formats and secret names are redacted, but credentials in free log
text that match no known format cannot be guaranteed caught. Nothing is
uploaded. Review the bundle before you share it."

WORK=
RESERVED=
MEDIC_SIDE=
MEDIC_BYTES=
KEEP=0
# The database passwords' files in the State Directory (beside jwt_secret and
# redis_password).
DB_PASSWORD_FILES="postgres_password postgres_app_password postgres_agent_password"

die() {
    printf 'vigil-support: %s\n' "$*" >&2
    exit 1
}

has() { command -v "$1" >/dev/null 2>&1; }

# --- processes ---------------------------------------------------------------

kids() { ps -A -o pid= -o ppid= 2>/dev/null | awk -v p="$1" '$2 == p { print $1 }'; }

kill_tree() { # pid signal
    for _c in $(kids "$1"); do kill_tree "$_c" "$2"; done
    kill -"$2" "$1" 2>/dev/null
}

cleanup() {
    trap '' INT TERM HUP PIPE
    for _c in $(kids $$); do kill_tree "$_c" KILL; done
    if [ "$KEEP" != 1 ]; then
        [ -n "$RESERVED" ] && rm -f "$RESERVED"
        [ -n "$MEDIC_SIDE" ] && rm -f "$MEDIC_SIDE"
    fi
    [ -n "$WORK" ] && rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
trap 'exit 141' PIPE

# --- arguments ---------------------------------------------------------------

MODE_ARG=
STATE_ARG=
REL_ARG=
NS_ARG=
RL_ARG=
SINCE=7
SINCE_SET=0
MEDIC=0
SURVEY=0
while [ $# -gt 0 ]; do
    case $1 in
    survey)
        SURVEY=1
        shift
        continue
        ;;
    -h | --help)
        sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'
        exit 0
        ;;
    --medic)
        MEDIC=1
        shift
        continue
        ;;
    --mode | --state-dir | --since | --release | --namespace | --release-list)
        [ $# -ge 2 ] || die "$1 needs a value"
        _opt=$1
        _val=$2
        shift 2
        ;;
    --mode=* | --state-dir=* | --since=* | --release=* | --namespace=* | --release-list=*)
        _opt=${1%%=*}
        _val=${1#*=}
        shift
        ;;
    *) die "unknown option: $1 (try --help)" ;;
    esac
    case $_opt in
    --mode)
        case $_val in
        native | compose | desktop | helm) MODE_ARG=$_val ;;
        *) die "--mode must be native, compose, desktop or helm" ;;
        esac
        ;;
    --state-dir) STATE_ARG=$_val ;;
    --release-list)
        [ -n "$_val" ] || die "--release-list takes a file"
        RL_ARG=$_val
        ;;
    --release | --namespace)
        case $_val in '' | *[!A-Za-z0-9._-]*) die "$_opt takes a Kubernetes name" ;; esac
        if [ "$_opt" = --release ]; then REL_ARG=$_val; else NS_ARG=$_val; fi
        ;;
    --since)
        case $_val in
        '' | *[!0-9]* | 0) die "--since takes a whole number of days" ;;
        esac
        SINCE=$_val
        SINCE_SET=1
        ;;
    esac
done

HELM_REQ=0
[ "$MODE_ARG" = helm ] && HELM_REQ=1
if [ "$HELM_REQ" = 0 ] && { [ -n "$REL_ARG" ] || [ -n "$NS_ARG" ]; }; then
    die "--release and --namespace need --mode helm"
fi
[ "$HELM_REQ" = 1 ] && [ -n "$STATE_ARG" ] && die "--state-dir does not apply to --mode helm"
[ "$SURVEY" = 0 ] && [ -n "$RL_ARG" ] && die "--release-list needs survey"
if [ "$SURVEY" = 1 ]; then
    { [ -n "$STATE_ARG" ] || [ "$SINCE_SET" = 1 ] || [ "$MEDIC" = 1 ]; } && die "survey takes --mode and --release-list only (--release and --namespace with --mode helm)"
    case $MODE_ARG in '' | native | compose | helm) ;; *) die "survey does not cover --mode $MODE_ARG yet (start.sh, Compose and Helm only)" ;; esac
fi

OUTDIR=$(pwd -P)
[ -w "$OUTDIR" ] || die "cannot write to $OUTDIR"
[ "$SURVEY" = 1 ] || { [ -r "$REDACT" ] && [ -r "$NAMES" ]; } || die "redact.awk or secret-names.txt missing beside the script; refusing to collect without the redaction filter"
for _t in awk mkfifo mktemp tar tee tail wc tr; do
    [ "$SURVEY" = 1 ] && [ "$_t" = tar ] && continue
    has "$_t" || die "$_t not found; refusing to collect"
done

[ "$SURVEY" = 1 ] || printf '%s\n\n' "$NOTICE"

# --- free space, before anything is created ----------------------------------

TMP_PARENT=${TMPDIR:-/tmp}
for _d in "$TMP_PARENT" "$OUTDIR"; do
    [ "$SURVEY" = 1 ] && continue # a survey is a few KiB
    _kb=$(df -Pk "$_d" 2>/dev/null | awk 'NR == 2 { print $4 }')
    case $_kb in '' | *[!0-9]*) continue ;; esac
    [ "$_kb" -ge "$MIN_FREE_KB" ] ||
        die "not enough free space on $_d: ${_kb} KiB free, ${MIN_FREE_KB} KiB needed. Nothing written."
done

WORK=$(mktemp -d "$TMP_PARENT/vigil-support.XXXXXX") || die "cannot create a work directory in $TMP_PARENT"
RAW=$WORK/raw
ITEMS=$WORK/items.tsv
mkdir "$RAW"
: >"$ITEMS"
VALUES=$WORK/values.txt
: >"$VALUES"
T0=$(date +%s)
STAMP=${VIGIL_SUPPORT_NOW:-$(date -u +%Y%m%dT%H%M%SZ)}
CREATED=$(date -u +%Y-%m-%dT%H:%M:%SZ)
HOST_OS=$(uname -sr 2>/dev/null || echo unknown)
OS_KIND=$(uname -s 2>/dev/null || echo unknown)
ITEM=0
BUNDLE_RAW=0
EXTRA_CUT=0

# --- running things with a time limit ----------------------------------------

# Portable timeout (macOS has none): wait for background job PID while a
# watchdog beside it kills the job's tree when SECS pass. The job reports its
# status in STEM.st. Sets RC (124 on timeout).
supervise() { # secs stem pid
    (sleep "$1"; : >"$2.to"; kill_tree "$3" KILL) &
    _wd=$!
    { wait "$3"; } 2>/dev/null
    kill_tree "$_wd" KILL
    { wait "$_wd"; } 2>/dev/null
    if [ -s "$2.st" ]; then
        read -r RC <"$2.st"
    elif [ -e "$2.to" ]; then
        RC=124
    else
        RC=1
    fi
}

# Run a command under supervise. Its output is capped at SRC_MAX keeping the
# newest bytes; the true size comes through a fifo.
run_limited() { # secs stem cmd...
    _secs=$1
    _stem=$2
    shift 2
    {
        mkfifo "$_stem.fifo" || exit 1
        wc -c <"$_stem.fifo" >"$_stem.cnt" &
        ("$@" 2>"$_stem.err" </dev/null; echo $? >"$_stem.st") | tee "$_stem.fifo" | tail -c "$SRC_MAX" >"$_stem.out"
        wait
    } &
    supervise "$_secs" "$_stem" $!
}

clean() { printf '%s' "$1" | tr -d '\000-\037'; }

record() { # path state reason source bytes bytes_cut redactions
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$(clean "$3")" "$(clean "$4")" \
        "${5:-0}" "${6:-0}" "${7:-0}" >>"$ITEMS"
}

skip() { record "$1" "not collected" "$2" "${3:-}"; } # path reason [source]

# A cut can land inside a private-key block whose BEGIN line is gone, which the
# filter would not recognise. Drop the partial first line and any such body.
trim_cut() { # file
    _e=$(grep -n -m1 -e '-----END [A-Z ]*PRIVATE KEY' "$1" | cut -d: -f1)
    _b=$(grep -n -m1 -e '-----BEGIN [A-Z ]*PRIVATE KEY' "$1" | cut -d: -f1)
    _k=1
    if [ -n "$_e" ] && { [ -z "$_b" ] || [ "$_e" -lt "$_b" ]; }; then _k=$_e; fi
    tail -n +$((_k + 1)) "$1" >"$1.t" && mv "$1.t" "$1"
}

# Redact a captured file into the bundle. A filter failure drops the item: the
# unredacted input is never copied.
store() { # dest stem source
    mkdir -p "$STAGE/$(dirname "$1")"
    _cf=$WORK/counts.$ITEM
    _seen=0
    [ -r "$2.cnt" ] && read -r _seen <"$2.cnt"
    _cut=$EXTRA_CUT
    [ "${_seen:-0}" -gt "$SRC_MAX" ] && _cut=$((_cut + _seen - SRC_MAX))
    [ "$_cut" -gt 0 ] && trim_cut "$2.out"
    rm -f "$2.r.st" "$2.r.to"
    (
        tr -d '\000' <"$2.out" |
            awk -f "$REDACT" -v names="$NAMES" -v values="$VALUES" -v counts="$_cf" -v name="$1" >"$STAGE/$1"
        echo $? >"$2.r.st"
    ) &
    supervise "$SRC_SECS" "$2.r" $!
    if [ "$RC" = 0 ]; then
        _n=0
        [ -r "$_cf" ] && IFS='	' read -r _ _n <"$_cf"
        BUNDLE_RAW=$((BUNDLE_RAW + $(wc -c <"$2.out")))
        _why=ok
        [ "$_cut" -gt 0 ] && _why="cut to the per-source size limit, newest kept"
        record "$1" collected "$_why" "$3" "$(wc -c <"$STAGE/$1" | tr -d ' ')" "$_cut" "$_n"
    else
        rm -f "$STAGE/$1"
        if [ "$RC" = 124 ]; then
            skip "$1" "redaction timed out after ${SRC_SECS} s; not copied unredacted" "$3"
        else
            skip "$1" "redaction failed (exit $RC); not copied unredacted" "$3"
        fi
    fi
}

# Exact secret values, for the filter's -v values=. The filter itself says which
# values to learn (credential-class fields and URL passwords, not comments or
# usernames), so the same value is also caught where it shows up in free text
# (container logs, the process list).
LEARN=0
learn() { # file
    [ -s "$1" ] || return 0
    _lr=$WORK/learn
    tr -d '\000' <"$1" >"$_lr.in"
    if awk -f "$REDACT" -v names="$NAMES" -v learn=1 <"$_lr.in" >"$_lr.out" 2>/dev/null; then
        cat "$_lr.out" >>"$VALUES"
    fi
    rm -f "$_lr.in" "$_lr.out"
}

# First line of a failed command's stderr (else stdout, for the ones that merge
# the two), through the filter: it goes into the manifest.
err_line() { # stem
    _el=$1.err
    [ -s "$_el" ] || _el=$1.out
    [ -s "$_el" ] || return 0
    sed -n 1p "$_el" | cut -c1-200 | tr -d '\000-\037' |
        awk -f "$REDACT" -v names="$NAMES" -v values="$VALUES" 2>/dev/null
}

ELEV_RE='permission denied|not permitted|insufficient permissions|must be root|access denied|administrator'

# What went wrong with the run_limited run just finished (STEM, RC); nothing when
# it went well. ELEV 1: a refusal means "needs elevation"; 2: so does kubectl's
# or helm's "forbidden", with the cluster's message naming the missing permission.
# ABSENT_RE / ABSENT_WHY: a failure matching this is an expected absence.
failure_reason() { # stem elev limit
    if [ "$RC" = 124 ]; then
        printf '%s\n' "timed out after ${3} s"
        return
    fi
    case $2 in
    1)
        # journalctl says so with exit 0, so a clean exit only counts for its message
        _re=$ELEV_RE
        [ "$RC" = 0 ] && _re='insufficient permissions'
        if { cat "$1.err"; [ "$(wc -c <"$1.out")" -lt 2048 ] && cat "$1.out"; } 2>/dev/null | grep -qiE "$_re"; then
            printf '%s\n' "needs elevation"
            return
        fi
        ;;
    2)
        if [ "$RC" != 0 ] && grep -qi forbidden "$1.err" 2>/dev/null; then
            _e=$(err_line "$1")
            printf '%s\n' "needs elevation${_e:+: $_e}"
            return
        fi
        ;;
    esac
    [ "$RC" = 0 ] && return
    if [ -n "$ABSENT_RE" ] && grep -qiE "$ABSENT_RE" "$1.err" 2>/dev/null; then
        printf '%s\n' "$ABSENT_WHY"
        return
    fi
    _e=$(err_line "$1")
    printf '%s\n' "exit status $RC${_e:+: $_e}"
}

ABSENT_RE=
ABSENT_WHY=

# collect_cmd DEST SECS SOURCE ELEV cmd args...   (ELEV: see failure_reason)
collect_cmd() {
    _dest=$1
    _lim=$2
    _src=$3
    _elev=$4
    shift 4
    ITEM=$((ITEM + 1))
    if ! has "$1"; then
        skip "$_dest" "$1 not found" "$_src"
        return
    fi
    _left=$((TOTAL_SECS - ($(date +%s) - T0)))
    if [ "$_left" -le 0 ]; then
        skip "$_dest" "overall time limit of ${TOTAL_SECS} s reached" "$_src"
        return
    fi
    if [ "$BUNDLE_RAW" -ge "$BUNDLE_MAX" ]; then
        skip "$_dest" "bundle size limit of 1 GiB reached" "$_src"
        return
    fi
    [ "$_lim" -gt "$_left" ] && _lim=$_left
    _stem=$RAW/$ITEM
    run_limited "$_lim" "$_stem" "$@"
    _why=$(failure_reason "$_stem" "$_elev" "$_lim")
    if [ -n "$_why" ]; then
        skip "$_dest" "$_why" "$_src"
    else
        [ "$LEARN" = 1 ] && learn "$_stem.out"
        store "$_dest" "$_stem" "$_src"
    fi
    EXTRA_CUT=0
    ABSENT_RE=
    ABSENT_WHY=
}

# collect_file DEST SRC ELEV ROOT...   A symlink is followed only to a regular
# file that is itself inside a ROOT; otherwise it is recorded, not followed.
collect_file() {
    _dest=$1
    _path=$2
    _elev=$3
    shift 3
    if [ ! -e "$_path" ] && [ ! -L "$_path" ]; then
        skip "$_dest" "$_path not found" "$_path"
        return
    fi
    if [ -L "$_path" ]; then
        _t=$(ls -ld "$_path" | sed 's/.* -> //')
        case $_t in /*) ;; *) _t=$(dirname "$_path")/$_t ;; esac
        _td=$(cd "$(dirname "$_t")" 2>/dev/null && pwd -P)
        _t=$_td/$(basename "$_t")
        _in=0
        for _r in "$@"; do
            _rp=$(cd "$_r" 2>/dev/null && pwd -P) || continue
            case $_t in "$_rp"/*) _in=1 ;; esac
        done
        if [ "$_in" = 0 ] || [ -L "$_t" ]; then
            skip "$_dest" "symlink to $_t leaves $*; recorded, not followed" "$_path"
            return
        fi
        _path=$_t
    fi
    case ${_path##*/} in
    vigil-support-*.tar.gz)
        skip "$_dest" "an earlier support bundle is never nested" "$_path"
        return
        ;;
    esac
    if [ ! -f "$_path" ]; then
        skip "$_dest" "not a regular file" "$_path"
        return
    fi
    if [ ! -r "$_path" ]; then
        if [ "$_elev" = 1 ]; then skip "$_dest" "needs elevation" "$_path"; else skip "$_dest" "not readable" "$_path"; fi
        return
    fi
    _size=$(wc -c <"$_path" | tr -d ' ')
    [ "$_size" -gt "$SRC_MAX" ] && EXTRA_CUT=$((_size - SRC_MAX))
    collect_cmd "$_dest" "$SRC_SECS" "$_path" 0 tail -c "$SRC_MAX" "$_path"
}

section() { printf '[%s] %s\n' "$1" "$2"; }

# --- detection ---------------------------------------------------------------

LOOKED=$WORK/looked.txt
INSTALLS=$WORK/installs.txt
: >"$LOOKED"
: >"$INSTALLS"

# Run with sudo, HOME is the elevated account's, so every default derived
# from it would probe the wrong install (on a Native install, root's
# ~/.vigil instead of the operator's) and the bundle would belong to root.
# Resolve the invoking user's home once and derive defaults from EFF_HOME
# instead; HOME itself is left alone for the tools the script runs.
# --state-dir and $VIGIL_DIR keep their precedence over the derived default.
EFF_HOME=${HOME:-}
SUDO_FIRED=0
if has id && [ "$(id -u 2>/dev/null)" = 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
    SUDO_FIRED=1
    case $SUDO_USER in
    '' | -* | *[!A-Za-z0-9._-]*)
        # SUDO_USER reaches an eval below; only a plain account name may.
        printf 'sudo: SUDO_USER %s is not a usable name; home paths unchanged (the elevated account)\n' "$SUDO_USER" >>"$LOOKED"
        ;;
    *)
        eval "_h=~$SUDO_USER"
        case $_h in
        '' | '~'*)
            printf 'sudo: no home resolved for %s; home paths unchanged (the elevated account)\n' "$SUDO_USER" >>"$LOOKED"
            ;;
        *)
            EFF_HOME=$_h
            printf 'sudo: elevated for %s; home paths are theirs\n' "$SUDO_USER" >>"$LOOKED"
            ;;
        esac
        ;;
    esac
fi

CHECKOUT=
find_checkout() {
    for _c in "${VIGIL_REPO_ROOT:-}" "$HERE/../.." "$(pwd -P)"; do
        [ -n "$_c" ] || continue
        if [ -f "$_c/infra/docker/docker-compose.yml" ]; then
            CHECKOUT=$(cd "$_c" && pwd -P)
            printf "checkout: found at %s\n" "$CHECKOUT" >>"$LOOKED"
            return
        fi
        printf "checkout: none at %s\n" "$_c" >>"$LOOKED"
    done
}

# Helm is chosen with --mode helm only, never probed: a stray kubeconfig on a
# Docker host would otherwise be contacted. HELM_RELS lists the Vigil releases as
# name, namespace, chart and app version, tab separated.
HELM_LAB='pgadmin|splunk' # the lab components: named, never read for privileges
HELM_RELS=$WORK/helm-releases.txt
HELM_WHY=
HELM_TOOL_WHY=
detect_helm() {
    : >"$HELM_RELS"
    for _t in helm kubectl; do
        if ! has "$_t"; then
            HELM_WHY="$_t not found"
            HELM_TOOL_WHY=$HELM_WHY
            echo "$_t: not found; no release looked for" >>"$LOOKED"
            return
        fi
    done
    if [ -n "$NS_ARG" ]; then _scope="-n $NS_ARG"; else _scope=-A; fi
    ITEM=$((ITEM + 1))
    # shellcheck disable=SC2086
    run_limited 30 "$RAW/$ITEM" helm list -o json $_scope
    if [ "$RC" != 0 ]; then
        _e=$(err_line "$RAW/$ITEM")
        HELM_WHY="helm list failed (exit $RC)"
        if grep -qi forbidden "$RAW/$ITEM.err" 2>/dev/null; then
            HELM_WHY="needs elevation${_e:+: $_e} (try --namespace NS)"
        fi
        printf 'helm list %s: failed (exit %s)%s\n' "$_scope" "$RC" "${_e:+: $_e}" >>"$LOOKED"
        return
    fi
    # One JSON object per line; only names that are safe in a command line and a path.
    tr '{}' '\n\n' <"$RAW/$ITEM.out" | awk -F '\t' '
        function f(k,   m) {
            if (!match($0, "\"" k "\" *: *\"[^\"]*\"")) return ""
            m = substr($0, RSTART, RLENGTH)
            sub(/^"[^"]*" *: *"/, "", m); sub(/"$/, "", m)
            return m
        }
        f("name") ~ /^[A-Za-z0-9._-]+$/ && f("namespace") ~ /^[A-Za-z0-9._-]+$/ {
            print f("name") "\t" f("namespace") "\t" f("chart") "\t" f("app_version")
        }' >"$WORK/helm-all.txt"
    awk -F '\t' -v rel="$REL_ARG" '$3 ~ /^vigil-/ && (rel == "" || $1 == rel)' "$WORK/helm-all.txt" >"$HELM_RELS"
    _all=$(wc -l <"$WORK/helm-all.txt" | tr -d ' ')
    _v=$(wc -l <"$HELM_RELS" | tr -d ' ')
    printf 'helm list %s: %s releases returned, %s matching a vigil-* chart%s\n' "$_scope" "$_all" "$_v" \
        "${REL_ARG:+ named $REL_ARG}" >>"$LOOKED"
    while IFS='	' read -r _n _ns _ch _av; do
        printf 'helm\tHelm release %s, namespace %s, chart %s, app version %s\n' "$_n" "$_ns" "$_ch" "${_av:-unknown}" >>"$INSTALLS"
    done <"$HELM_RELS"
}

detect() {
    echo "helm: not probed, use --mode helm" >>"$LOOKED"
    find_checkout
    SRC_NAMES=
    DESK_NAMES=
    SRC_PROJECT=
    SRC_CFG=
    DESK_CFG=
    PS_WHY= # why docker ps failed (a survey tells a refusal from "no install")
    if ! has docker; then
        echo "docker: not installed" >>"$LOOKED"
    else
        ITEM=$((ITEM + 1))
        run_limited 20 "$RAW/$ITEM" docker ps --format '{{.Names}}|{{.Label "com.docker.compose.project"}}|{{.Label "com.docker.compose.project.config_files"}}'
        if [ "$RC" != 0 ]; then
            PS_WHY=$(failure_reason "$RAW/$ITEM" 1 20)
            printf "docker ps: failed (exit %s); containers not seen\n" "$RC" >>"$LOOKED"
        else
            while IFS='|' read -r _name _proj _cfg; do
                case $_name in
                deeptempo-*)
                    SRC_NAMES="$SRC_NAMES $_name"
                    [ -z "$SRC_PROJECT" ] && SRC_PROJECT=$_proj
                    [ -z "$SRC_CFG" ] && SRC_CFG=$_cfg
                    ;;
                esac
                if [ "$_proj" = vigil ]; then
                    DESK_NAMES="$DESK_NAMES $_name"
                    [ -z "$DESK_CFG" ] && DESK_CFG=$_cfg
                fi
            done <"$RAW/$ITEM.out"
            printf "docker ps: deeptempo-* containers:%s; Compose project vigil:%s\n" "${SRC_NAMES:- none}" "${DESK_NAMES:- none}" >>"$LOOKED"
        fi
    fi
    _want_src=1
    _want_desk=1
    case $MODE_ARG in
    native | compose) _want_desk=0 ;;
    desktop) _want_src=0 ;;
    esac
    if [ "$_want_src" = 1 ] && [ -n "$CHECKOUT" ] && [ -n "$SRC_NAMES" ]; then
        _m=${MODE_ARG:-native}
        [ -z "$MODE_ARG" ] && case $SRC_NAMES in *" deeptempo-backend"*) _m=compose ;; esac
        printf '%s\tfrom source, checkout %s, containers:%s\n' "$_m" "$CHECKOUT" "$SRC_NAMES" >>"$INSTALLS"
    fi
    if [ "$_want_desk" = 1 ] && [ -n "$DESK_NAMES" ]; then
        printf 'desktop\tDesktop standalone, Compose project vigil, containers:%s\n' "$DESK_NAMES" >>"$INSTALLS"
    fi
}

# Compose project and files of this install, from the container labels read by
# detect(), else the checkout's or the Desktop's own compose file.
COMPOSE_PROJECT=
COMPOSE_FILES=$WORK/compose-files.txt
find_compose_files() {
    : >"$COMPOSE_FILES"
    if [ "$MODE" = desktop ]; then
        COMPOSE_PROJECT=vigil
        _cfg=$DESK_CFG
        _def=$STATE_DIR/standalone/docker-compose.yml
    else
        COMPOSE_PROJECT=$SRC_PROJECT
        _cfg=$SRC_CFG
        _def=$CHECKOUT/infra/docker/docker-compose.yml
    fi
    _oifs=$IFS
    IFS=,
    for _f in $_cfg; do
        case $_f in *.yml | *.yaml) [ -f "$_f" ] && echo "$_f" >>"$COMPOSE_FILES" ;; esac
    done
    IFS=$_oifs
    [ -s "$COMPOSE_FILES" ] || { [ -f "$_def" ] && echo "$_def" >>"$COMPOSE_FILES"; }
}

# --- deployment survey -------------------------------------------------------

# Read-only facts about how this Compose install's containers are declared and
# which ports are bound, as one JSON file (README.md, "Deployment survey"). Never
# an environment value, secret or file content: the declared settings are read
# from `docker compose config` by key, the rest with `docker inspect --format`.
# Self-contained: the other modes add their own collectors beside this one.

# Why a docker run failed, as a survey reason.
survey_reason() { # failure_reason text
    case $1 in
    "needs elevation"*) echo needs_elevation ;;
    "timed out"*) echo timed_out ;;
    *) echo refused ;;
    esac
}

# --release-list FILE: the release's list.json, compacted to one line in
# $WORK/release-list and embedded unparsed (no jq here; reading it is the
# scorer's job). RL_STATE: none (no flag), ok, or refused (unreadable, empty,
# control characters, too big for the upload cap, or not an object with a
# non-empty "images" array).
RL_MAX=786432 # of the 1 MiB upload cap; the rest is the survey's own
release_list() {
    RL_STATE=none
    RL_FILE=$WORK/release-list
    [ -n "$RL_ARG" ] || return 0
    RL_STATE=refused
    if [ ! -f "$RL_ARG" ] || [ ! -r "$RL_ARG" ]; then
        _w="not a readable file"
    elif [ "$(wc -c <"$RL_ARG" | tr -d ' ')" -gt $((RL_MAX * 4)) ]; then
        _w="too large"
    else
        # Newlines and indentation only: a JSON string holds no raw newline.
        sed 's/^[[:space:]]*//;s/[[:space:]]*$//' "$RL_ARG" | tr -d '\n' >"$RL_FILE"
        _n=$(wc -c <"$RL_FILE" | tr -d ' ')
        if [ "$_n" = 0 ]; then _w="empty"
        elif [ "$_n" -gt "$RL_MAX" ]; then _w="too large for the upload"
        elif grep -q '[[:cntrl:]]' "$RL_FILE"; then _w="holds control characters"
        elif ! grep -Eq '^\{.*"images"[ ]*:[ ]*\[[ ]*[^] ].*\}$' "$RL_FILE"; then _w="not a list (an object with an images array)"
        else _w=
        fi
    fi
    if [ -z "$_w" ]; then RL_STATE=ok; else echo "survey: --release-list $RL_ARG: $_w; release_list is not_collected" >&2; fi
}

# docker compose config, reduced to rows: svc, key, values... (tab separated).
# Only the keys listed here are read; environment and secrets never are.
SURVEY_ROWS='
function unq(s) { gsub("^[\"" sq "]|[\"" sq "]$", "", s); return s }
function val(s) { sub(/^[^:]*: */, "", s); return unq(s) }
function flush() { if (vt != "") print svc "\tmount\t" vs "\t" vtg "\t" (vro == "true" ? "true" : "false") "\t" vt; vt = vs = vtg = vro = ""; flushl() }
function flushl() { if (lk != "") print svc "\t" lk "\t" unq(lv); lk = lv = "" }
function prop(l) {
    if (l ~ /^ +type:/) vt = val(l); else if (l ~ /^ +source:/) vs = val(l)
    else if (l ~ /^ +target:/) vtg = val(l); else if (l ~ /^ +read_only:/) vro = val(l)
    else return
    cur = l; sub(/^ +/, "", cur); sub(/:.*/, "", cur)
}
BEGIN { sq = sprintf("%c", 39) }
/^[A-Za-z]/ { flush(); top = $1; sub(/:.*/, "", top); svc = key = ""; if (top == "name") print "-\tname\t" val($0); next }
top == "networks" && /^  [^ ]/ { net = $1; sub(/:$/, "", net); next }
top == "networks" && /^    name:/ { print "-\tnetdef\t" net "\t" val($0); next }
top != "services" { next }
/^  [^ ]/ { flush(); svc = $1; sub(/:$/, "", svc); key = ""; print svc "\tservice"; next }
/^    [^ ]/ {
    flush(); key = $1; sub(/:$/, "", key)
    if (key ~ /^(container_name|image|user|privileged|read_only|network_mode|pid|ipc)$/) print svc "\t" key "\t" val($0)
    next
}
# Compose folds a long plain value onto deeper-indented lines: join them back
key == "volumes" && /^          [^ ]/ { l = $0; sub(/^ +/, "", l); if (cur == "source") vs = vs " " l; else if (cur == "target") vtg = vtg " " l; next }
key ~ /^(cap_add|cap_drop|security_opt)$/ && /^        [^ ]/ { l = $0; sub(/^ +/, "", l); lv = lv " " l; next }
key == "volumes" && /^      - / { flush(); l = $0; sub(/^      - /, "        ", l); prop(l); next }
key == "volumes" && /^        [^ ]/ { prop($0); next }
key ~ /^(cap_add|cap_drop|security_opt)$/ && /^      - / { flushl(); l = $0; sub(/^      - /, "", l); lk = key; lv = l; next }
key == "networks" && /^      [^ -]/ { n = $1; sub(/:$/, "", n); print svc "\tnetwork\t" n; next }
END { flush() }'

# The survey file from the rows and the runtime facts. Env: S_ROWS S_IMG S_NAMES
# S_NETS S_PORTS S_EXCL (files), S_CSTATE S_PSTATE S_XSTATE (ok, or a reason).
# awk helpers both survey builders share: JSON strings, booleans, an unread list.
SURVEY_FNS='
function q(s) { gsub(/[^ -~]/, "?", s); gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s); return "\"" s "\"" }
function qn(s) { return s == "" ? "null" : q(s) }
function tf(x) { return x ? "true" : "false" }
function absent(st) { return "{\"state\": \"not_collected\", \"reason\": " q(st) "}" }
# the release list, embedded as the shell checked it; the commit of a start.sh checkout
function rlist(   l) { if (ENVIRON["S_RLSTATE"] == "ok") { getline l < ENVIRON["S_RLIST"]; return l } return ENVIRON["S_RLSTATE"] == "refused" ? absent("refused") : "null" }
function checkout() { return ENVIRON["S_MODE"] == "native" ? sprintf("  \"checkout\": %s,\n", ENVIRON["S_CKOUT"]) : "" }
'

SURVEY_JSON='
function lst(s, k,   i, r) { r = ""; for (i = 1; i <= cnt[s, k]; i++) r = r (i > 1 ? ", " : "") q(it[s, k, i]); return "[" r "]" }
function nonroot(u, img,   x) {
    x = u
    if (x == "") { if (!(img in have)) return "null"; x = iu[img] } # the image own USER
    sub(/:.*/, "", x)
    if (x ~ /^[0-9]+$/) return tf(x + 0 > 0)
    if (x == "" || x == "root") return "false"
    return "null" # a name: not resolved here
}
BEGIN {
    FS = "\t"
    while ((getline l < ENVIRON["S_IMG"]) > 0) { split(l, p, "\t"); have[p[1]] = 1; dg[p[1]] = p[2]; iu[p[1]] = p[3] }
    while ((getline l < ENVIRON["S_NAMES"]) > 0) { split(l, p, "\t"); nm[p[1]] = p[2] }
    while ((getline l < ENVIRON["S_NETS"]) > 0) { split(l, p, "\t"); ni[p[1]] = p[2] }
    while ((getline l < ENVIRON["S_ROWS"]) > 0) {
        n = split(l, f, "\t"); s = f[1]; k = f[2]
        if (k == "service") { order[++ns] = s; continue }
        if (k == "netdef") { real[f[3]] = f[4]; continue }
        if (k ~ /^(cap_add|cap_drop|security_opt|network|mount)$/) {
            i = ++cnt[s, k]; it[s, k, i] = f[3]
            if (k == "mount") { mt[s, i] = f[4]; mro[s, i] = f[5]; mty[s, i] = f[6] }
        } else sc[s, k] = f[3]
    }
    printf "{\n  \"format\": \"vigil-deployment-survey\",\n  \"format_version\": 1,\n  \"vigil_version\": %s,\n", q(ENVIRON["S_VERSION"])
    printf "  \"mode\": %s,\n", q(ENVIRON["S_MODE"])
    printf "  \"collected_utc\": %s,\n  \"elevated\": %s,\n  \"host\": %s,\n  \"wsl2\": %s,\n", q(ENVIRON["S_UTC"]), ENVIRON["S_ELEV"], q(ENVIRON["S_HOST"]), ENVIRON["S_WSL"]
    printf "  \"release_list\": %s,\n%s", rlist(), checkout()
    printf "  \"containers\": "
    if (ENVIRON["S_CSTATE"] != "ok") printf "%s", absent(ENVIRON["S_CSTATE"])
    else {
        sep = "[\n    "
        for (j = 1; j <= ns; j++) {
            s = order[j]; img = sc[s, "image"]
            ape = "true"; sec = "default"
            for (i = 1; i <= cnt[s, "security_opt"]; i++) {
                o = it[s, "security_opt", i]
                if (o ~ /^no-new-privileges([=:]true)?$/) ape = "false"
                if (o ~ /^seccomp[=:]/) { sec = o; sub(/^seccomp[=:]/, "", sec) }
            }
            mounts = ""; sock = 0
            for (i = 1; i <= cnt[s, "mount"]; i++) {
                if (mty[s, i] != "bind") continue
                src = it[s, "mount", i]
                mounts = mounts (mounts == "" ? "" : ", ") "{\"source\": " q(src) ", \"read_only\": " mro[s, i] "}"
                if (src ~ /(docker|podman)\.sock$/ || mt[s, i] ~ /(docker|podman)\.sock$/) sock = 1
            }
            nets = ""
            for (i = 1; i <= cnt[s, "network"]; i++) {
                k = it[s, "network", i]; nn = (k in real) ? real[k] : k
                iv = (nn in ni) ? ni[nn] : "null"
                nets = nets (nets == "" ? "" : ", ") "{\"name\": " q(nn) ", \"internal\": " iv "}"
            }
            nmode = sc[s, "network_mode"]
            ik = img # a pinned ref (repo:tag@sha256:...) is listed by docker as repo@sha256:...
            if (ik ~ /@/) sub(/:[^:@\/]*@/, "@", ik)
            if (!(img in have) && (ik in have)) { have[img] = 1; dg[img] = dg[ik]; iu[img] = iu[ik] }
            dg1 = dg[img]
            if (dg1 == "" && img ~ /@sha256:/) { dg1 = img; sub(/^[^@]*@/, "", dg1) }
            dig = dg1 != "" ? q(dg1) : "null"
            printf "%s{\"workload\": %s, \"container\": %s, \"image\": %s, \"image_digest\": %s, \"user\": %s, \"run_as_non_root\": %s, ", sep, q(s), \
                qn(sc[s, "container_name"] != "" ? sc[s, "container_name"] : nm[s]), qn(img), dig, q(sc[s, "user"]), nonroot(sc[s, "user"], img)
            printf "\"privileged\": %s, \"allow_privilege_escalation\": %s, \"caps_add\": %s, \"caps_drop\": %s, \"seccomp\": %s, \"read_only_root\": %s, ", \
                tf(sc[s, "privileged"] == "true"), ape, lst(s, "cap_add"), lst(s, "cap_drop"), q(sec), tf(sc[s, "read_only"] == "true")
            printf "\"host_network\": %s, \"host_pid\": %s, \"host_ipc\": %s, \"host_mounts\": [%s], \"docker_socket_mount\": %s, \"networks\": [%s]}", \
                tf(nmode == "host"), tf(sc[s, "pid"] == "host"), tf(sc[s, "ipc"] == "host"), mounts, tf(sock), nets
            sep = ",\n    "
        }
        printf "%s", (ns ? "\n  ]" : "[]")
    }
    printf ",\n  \"ports\": "
    if (ENVIRON["S_PSTATE"] != "ok") printf "%s", absent(ENVIRON["S_PSTATE"])
    else {
        sep = "[\n    "; c = 0
        while ((getline l < ENVIRON["S_PORTS"]) > 0) {
            split(l, p, "\t")
            printf "%s{\"owner\": %s, \"port\": %d, \"proto\": %s, \"bind\": %s}", sep, q(p[1]), p[2], q(p[3]), q(p[4]); sep = ",\n    "; c++
        }
        printf "%s", (c ? "\n  ]" : "[]")
    }
    printf ",\n  \"excluded_containers\": "
    if (ENVIRON["S_XSTATE"] != "ok") printf "%s", absent(ENVIRON["S_XSTATE"])
    else {
        sep = "[\n    "; c = 0
        while ((getline l < ENVIRON["S_EXCL"]) > 0) { split(l, p, "\t"); printf "%s{\"container\": %s, \"state\": %s}", sep, q(p[1]), q(p[2]); sep = ",\n    "; c++ }
        printf "%s", (c ? "\n  ]" : "[]")
    }
    printf ",\n  \"files\": ["; sep = "\n    "; c = 0
    while ((getline l < ENVIRON["S_FILES"]) > 0) {
        split(l, p, "\t")
        if (p[2] == "-") printf "%s{\"name\": %s, \"state\": \"not_collected\", \"reason\": %s}", sep, q(p[1]), q(p[3])
        else printf "%s{\"name\": %s, \"mode\": %s, \"owner_only\": %s}", sep, q(p[1]), q(p[2]), tf(p[2] ~ /00$/)
        sep = ",\n    "; c++
    }
    printf "%s", (c ? "\n  ]" : "]")
    printf ",\n  \"env_credentials\": ["; sep = "\n    "; c = 0
    while ((getline l < ENVIRON["S_ENVC"]) > 0) {
        split(l, p, "\t")
        if (p[2] == "-") printf "%s{\"file\": %s, \"state\": \"not_collected\", \"reason\": %s}", sep, q(p[1]), q(p[3])
        else {
            r = ""; n = split(p[3], w, " ")
            for (i = 1; i <= n; i++) r = r (r == "" ? "" : ", ") q(w[i])
            printf "%s{\"file\": %s, \"names\": [%s]}", sep, q(p[1]), r
        }
        sep = ",\n    "; c++
    }
    printf "%s", (c ? "\n  ]" : "]")
    printf ",\n  \"host_facts\": {"; sep = "\n    "
    while ((getline l < ENVIRON["S_HOSTF"]) > 0) {
        split(l, p, "\t"); fa = p[1]
        printf "%s%s: {", sep, q(fa); sep = ",\n    "
        if (p[3] != "ok") { printf "\"state\": \"not_collected\", \"reason\": %s, \"collected_utc\": %s}", q(p[3]), q(p[2]); continue }
        if (fa == "disk_encryption") printf "\"covered\": %s, \"method\": %s", p[4], q(p[5])
        else if (fa == "time_sync") printf "\"synchronized\": %s, \"source\": %s", p[4], qn(p[5])
        else printf "\"tcp\": %s, \"tlsverify\": %s", p[4], p[5]
        printf ", \"collected_utc\": %s}", q(p[2])
    }
    printf "\n  }\n}\n"
}'

# --- host side of the Compose survey -----------------------------------------

# Secret file modes, the credential names set in a .env, and three host facts
# (README.md, "Host items"). Never a file's content or a value: `stat` gives a
# mode, a .env gives the names of keys whose value is non-empty. The State
# Directory is read on the vigil_home volume's host mountpoint, never through a
# container. Each item a read fails on is a reason; needs_elevation only when the
# read failed for want of root. Writes $S/files, $S/envc and $S/hostf.

# Run one read under the limit: RC and $_stem.{out,err} are set.
hrun() { # secs cmd...
    _hs=$1
    shift
    ITEM=$((ITEM + 1))
    _stem=$RAW/$ITEM
    run_limited "$_hs" "$_stem" "$@"
}

# The reason the read just run failed with, "ok" when it did not.
hwhy() { # limit
    _w=$(failure_reason "$_stem" 1 "$1")
    if [ -z "$_w" ]; then echo ok; else survey_reason "$_w"; fi
}

hnow() { date -u +%Y-%m-%dT%H:%M:%SZ; }

fmode() { # path: its permission bits in octal
    if [ "$H_OS" = Darwin ]; then stat -f '%Lp' "$1"; else stat -c '%a' "$1"; fi
}

file_row() { # name path
    hrun 10 fmode "$2"
    if [ "$RC" = 0 ] && grep -qE '^[0-7]{3,4}$' "$_stem.out"; then
        printf '%s\t%s\n' "$1" "$(cat "$_stem.out")" >>"$S/files"
    else
        printf '%s\t-\t%s\n' "$1" "$(hwhy 10 | sed 's/^ok$/refused/')" >>"$S/files"
    fi
}

# Names from secret-names.txt whose value in a .env is non-empty; the last
# assignment wins, as in Compose. Values are compared with "" and dropped.
ENV_NAMES='
BEGIN { while ((getline l < names) > 0) want[l] = 1; sq = sprintf("%c", 39) }
{
    sub(/\r$/, ""); l = $0; sub(/^[ \t]*(export[ \t]+)?/, "", l)
    if (!match(l, /^[A-Za-z_][A-Za-z0-9_]*[ \t]*=/)) next
    k = substr(l, 1, RLENGTH); sub(/[ \t]*=$/, "", k); v = substr(l, RLENGTH + 1)
    sub(/^[ \t]+/, "", v); sub(/(^|[ \t]+)#.*$/, "", v); sub(/[ \t]+$/, "", v)
    if (v == "\"\"" || v == sq sq) v = ""
    if (k in want) set[k] = (v != "")
    v = ""
}
END { for (k in set) if (set[k]) printf "%s ", k }'

envc_row() { # name path
    hrun 10 awk -v names="$NAMES" "$ENV_NAMES" "$2"
    _w=$(hwhy 10)
    if [ "$_w" = ok ]; then
        printf '%s\tok\t%s\n' "$1" "$(tr ' ' '\n' <"$_stem.out" | sort | tr '\n' ' ')" >>"$S/envc"
    else
        printf '%s\t-\t%s\n' "$1" "$_w" >>"$S/envc"
    fi
}

host_row() { # fact state a b
    printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$(hnow)" "$2" "$3" "$4" >>"$S/hostf"
}

survey_host() {
    : >"$S/files" && : >"$S/envc" && : >"$S/hostf"
    H_OS=$(uname -s 2>/dev/null)
    # The checkout's .env, and Medic's secret files where they exist.
    if [ -z "$CHECKOUT" ]; then # its .env was not looked at: say so, not "none"
        printf 'checkout/.env\t-\trefused\n' | tee -a "$S/files" >>"$S/envc"
    elif [ -f "$CHECKOUT/.env" ]; then
        file_row checkout/.env "$CHECKOUT/.env"
        envc_row checkout/.env "$CHECKOUT/.env"
    fi
    _md=${VIGIL_MEDIC_SECRETS_DIR:-$EFF_HOME/.vigil-medic/secrets}
    if [ -d "$_md" ]; then
        for _f in "$_md"/*; do
            [ -f "$_f" ] || continue
            _b=${_f##*/}
            case $_b in [!A-Za-z0-9]* | *[!A-Za-z0-9._-]*) continue ;; esac
            [ ${#_b} -le 64 ] || continue
            file_row "medic/$_b" "$_f"
        done
    fi

    # The State Directory: the host side of the backend's /home/vigil/.vigil mount
    # (the project prefix varies), else the project's vigil_home volume. On a
    # native install it is the host directory the bundle resolves, read directly.
    _sw= _mp=
    if [ "$MODE" = native ]; then
        _mp=${VIGIL_DIR:-$EFF_HOME/.vigil}
    elif [ "$H_OS" = Darwin ]; then
        _sw=in_docker_vm # the mountpoint is inside Docker Desktop's VM
    elif [ "$REFUSED" = 1 ]; then
        _sw=$P_STATE # why Docker said no
    else
        _be=$(awk -F '\t' '$1 == "backend" { print $2; exit }' "$S/names")
        if [ -n "$_be" ]; then
            hrun 20 docker inspect --format '{{range .Mounts}}{{if eq .Destination "/home/vigil/.vigil"}}{{.Source}}{{end}}{{end}}' "$_be"
            [ "$RC" = 0 ] && _mp=$(sed -n 1p "$_stem.out")
        fi
        if [ -z "$_mp" ] && [ -n "${_proj:-}" ]; then
            hrun 20 docker volume ls -q --filter "label=com.docker.compose.project=$_proj" --filter label=com.docker.compose.volume=vigil_home
            _v=$(sed -n 1p "$_stem.out")
            if [ -n "$_v" ]; then
                hrun 20 docker volume inspect --format '{{.Mountpoint}}' "$_v"
                [ "$RC" = 0 ] && _mp=$(sed -n 1p "$_stem.out")
            fi
        fi
        [ -n "$_mp" ] || _sw=refused
    fi
    if [ -n "$_mp" ]; then
        hrun 10 ls -d "$_mp/."
        _sw=$(hwhy 10)
    fi
    if [ "$_sw" = ok ]; then
        # On Compose the volume holds only these; the host scripts write the
        # others to the host's State Directory (read below).
        _vf="secrets.enc master.key .env"
        [ "$MODE" = native ] && _vf="secrets.enc master.key jwt_secret redis_password $DB_PASSWORD_FILES .env"
        for _b in $_vf; do
            [ -f "$_mp/$_b" ] && file_row "state/$_b" "$_mp/$_b"
        done
        [ -f "$_mp/.env" ] && envc_row state/.env "$_mp/.env"
    else
        printf 'state\t-\t%s\n' "$_sw" >>"$S/files"
        printf 'state/.env\t-\t%s\n' "$_sw" >>"$S/envc"
    fi

    # Compose: jwt_secret, redis_password and the database passwords live in the
    # host's State Directory ($VIGIL_DIR, else ~/.vigil), not in the volume. Only
    # their mode is read, and a macOS host reads it directly too.
    if [ "$MODE" != native ]; then
        _hd=${VIGIL_DIR:-$EFF_HOME/.vigil}
        hrun 10 ls -d "$_hd/."
        _hw=$(hwhy 10)
        for _b in jwt_secret redis_password $DB_PASSWORD_FILES; do
            if [ "$_hw" != ok ]; then
                printf 'state/%s\t-\t%s\n' "$_b" "$_hw" >>"$S/files"
            elif [ -f "$_hd/$_b" ]; then
                file_row "state/$_b" "$_hd/$_b"
            fi
        done
    fi

    # disk_encryption: FileVault on macOS; on Linux, whether a crypt device is
    # under the filesystem that holds Docker's data root.
    if [ "$H_OS" = Darwin ]; then
        hrun 20 fdesetup status
        _w=$(hwhy 20)
        if [ "$_w" != ok ]; then host_row disk_encryption "$_w" null filevault
        elif grep -q 'FileVault is On' "$_stem.out"; then host_row disk_encryption ok true filevault
        elif grep -q 'FileVault is Off' "$_stem.out"; then host_row disk_encryption ok false filevault
        else host_row disk_encryption ok null filevault; fi
    elif ! has findmnt || ! has lsblk; then
        host_row disk_encryption refused null dm-crypt
    else
        _root=
        if [ "$REFUSED" = 0 ]; then
            hrun 20 docker info --format '{{.DockerRootDir}}'
            [ "$RC" = 0 ] && _root=$(sed -n 1p "$_stem.out")
        fi
        hrun 10 findmnt -n -o SOURCE --target "${_root:-/var/lib/docker}"
        _w=$(hwhy 10)
        _dev=$(sed -n 1p "$_stem.out" | sed 's/\[.*//')
        if [ "$_w" != ok ]; then host_row disk_encryption "$_w" null dm-crypt
        else
            case $_dev in
            /dev/*)
                hrun 10 lsblk -s -n -o TYPE "$_dev"
                _w=$(hwhy 10)
                if [ "$_w" != ok ]; then host_row disk_encryption "$_w" null dm-crypt
                elif grep -qw crypt "$_stem.out"; then host_row disk_encryption ok true dm-crypt
                else host_row disk_encryption ok false dm-crypt; fi
                ;;
            *) host_row disk_encryption ok null dm-crypt ;; # not a block device (ZFS, a network share): not told here
            esac
        fi
    fi

    # time_sync: synchronised or not, and the source it names.
    _sync=null _src= _w=refused
    if [ "$H_OS" = Darwin ]; then
        hrun 20 systemsetup -getusingnetworktime
        _w=$(hwhy 20)
        if [ "$_w" = ok ]; then
            grep -qi 'Network Time: On' "$_stem.out" && _sync=true
            grep -qi 'Network Time: Off' "$_stem.out" && _sync=false
        fi
        [ -r /etc/ntp.conf ] && _src=$(awk '$1 == "server" { print $2; exit }' /etc/ntp.conf)
    else
        if has timedatectl; then
            hrun 10 timedatectl show -p NTPSynchronized --value
            _w=$(hwhy 10)
            case $(sed -n 1p "$_stem.out") in yes) _sync=true ;; no) _sync=false ;; esac
        fi
        if has chronyc; then
            hrun 10 chronyc tracking
            if [ "$RC" = 0 ]; then
                _w=ok
                _src=$(sed -n 's/^Reference ID *: *[0-9A-Fa-f]* *(\(.*\))$/\1/p' "$_stem.out")
                # chrony's own answer wins over timedatectl's (chrony without rtcsync)
                if grep -q '^Leap status *: *Normal' "$_stem.out"; then _sync=true
                elif grep -q '^Leap status *: *Not synchronised' "$_stem.out"; then _sync=false; fi
            fi
        fi
        if [ -z "$_src" ] && has timedatectl; then
            hrun 10 timedatectl show-timesync -p ServerName --value
            [ "$RC" = 0 ] && _src=$(sed -n 1p "$_stem.out")
        fi
    fi
    _src=$(printf '%s' "$_src" | tr -cd 'A-Za-z0-9._:-' | cut -c1-253)
    if [ "$_sync" = null ] && [ "$_w" != ok ]; then host_row time_sync "$_w" null ""
    else host_row time_sync ok "$_sync" "$_src"; fi

    # runtime_api: dockerd's command line, and only the hosts and tlsverify keys of
    # /etc/docker/daemon.json. On macOS dockerd runs inside Docker Desktop's VM.
    if [ "$H_OS" = Darwin ]; then
        host_row runtime_api in_docker_vm null null
    else
        _pid=$(ps -A -o pid= -o comm= 2>/dev/null | awk '$2 == "dockerd" { print $1; exit }')
        if [ -z "$_pid" ]; then
            host_row runtime_api refused null null # no dockerd on this host (Podman, a remote daemon)
        else
            hrun 10 cat "/proc/$_pid/cmdline"
            _w=$(hwhy 10)
            [ "$_w" = ok ] && [ ! -s "$_stem.out" ] && _w=needs_elevation # hidepid
            _args=$(tr '\000' '\n' <"$_stem.out")
            # Only the listen addresses (-H/--host) and --config-file are taken from it.
            _hosts=$(printf '%s\n' "$_args" | awk 'h { print; h = 0; next } /^(-H|--host)$/ { h = 1; next } /^(-H|--host)=/ { sub(/^[^=]*=/, ""); print }')
            _dj=$(printf '%s\n' "$_args" | awk 'c { print; exit } /^--config-file$/ { c = 1; next } /^--config-file=/ { sub(/^[^=]*=/, ""); print; exit }')
            _dj=$FS_ROOT${_dj:-/etc/docker/daemon.json}
            _json=
            if [ "$_w" = ok ] && [ -e "$_dj" ]; then
                hrun 10 cat "$_dj"
                _w=$(hwhy 10)
                _json=$(tr -d '\n\r' <"$_stem.out")
            fi
            if [ "$_w" != ok ]; then
                host_row runtime_api "$_w" null null
            else
                _tcp=false _tls=false
                printf '%s\n' "$_hosts" | grep -q '^tcp://' && _tcp=true
                printf '%s' "$_json" | grep -o '"hosts"[[:space:]]*:[[:space:]]*\[[^]]*\]' | grep -q 'tcp://' && _tcp=true
                printf '%s\n' "$_args" | grep -qE '^--tlsverify(=true)?$' && _tls=true
                printf '%s' "$_json" | grep -qE '"tlsverify"[[:space:]]*:[[:space:]]*true' && _tls=true
                host_row runtime_api ok "$_tcp" "$_tls"
            fi
        fi
    fi
}

# Host listeners of a native install, on Vigil's own ports only: ss on Linux,
# lsof on macOS (it lists this user's sockets). Rows as $S/ports; RC and _stem set.
VIGIL_PORTS=' 6987:backend 6988:frontend 8081:daemon 9090:daemon 9091:daemon 6989:agent 6990:agent '
host_listeners() {
    _lt=ss
    [ "$OS_KIND" = Darwin ] && _lt=lsof
    if ! has "$_lt"; then
        echo "survey: $_lt not found; the host's listeners are not read" >&2
        RC=127 _stem=$WORK/no-$_lt
        : >"$_stem.err"
        return
    fi
    if [ "$OS_KIND" = Darwin ]; then
        hrun 20 lsof -nP -iTCP -sTCP:LISTEN
        [ "$RC" = 1 ] && [ ! -s "$_stem.err" ] && RC=0 # lsof: nothing listening
    else
        hrun 10 ss -ltn
    fi
    [ "$RC" = 0 ] || return
    awk -v want="$VIGIL_PORTS" -v mac="$([ "$OS_KIND" = Darwin ] && echo 1)" '
        mac ? $NF != "(LISTEN)" : $1 != "LISTEN" { next }
        {
            a = mac ? $(NF - 1) : $4; p = a; sub(/.*:/, "", p)
            if (!match(want, " " p ":[a-z]+ ")) next
            o = substr(want, RSTART + length(p) + 2, RLENGTH - length(p) - 3)
            h = substr(a, 1, length(a) - length(p) - 1); gsub(/\[|\]/, "", h); sub(/%.*/, "", h)
            if (h == "*" || h == "") h = (mac && $5 == "IPv6") ? "::" : "0.0.0.0"
            print o "\t" p "\ttcp\t" h
        }' "$_stem.out" | sort -u
}

# Native: the commit of the start.sh checkout and whether a tracked file differs
# from it, as CK_JSON ({"commit", "dirty"}, or null). Untracked files do not count:
# the survey file itself lands in the current directory, often the checkout root.
# No safe.directory override: a checkout another user owns (under sudo) gives null.
survey_checkout() {
    CK_JSON=null
    [ -n "$CHECKOUT" ] || return 0
    has git || { echo "survey: git not found; checkout is null" >&2; return 0; }
    # --show-toplevel: a tree unpacked inside some other repository is no checkout
    hrun 10 env GIT_OPTIONAL_LOCKS=0 git -C "$CHECKOUT" rev-parse --show-toplevel HEAD
    _top=$(sed -n 1p "$_stem.out")
    _sha=$(sed -n 2p "$_stem.out")
    if [ "$RC" != 0 ]; then
        echo "survey: git could not read $CHECKOUT ($(err_line "$_stem")); checkout is null" >&2
        return 0
    fi
    [ "$_top" = "$CHECKOUT" ] || { echo "survey: $CHECKOUT is not the top of a git checkout; checkout is null" >&2; return 0; }
    case $_sha in
    *[!0-9a-f]* | '') return 0 ;;
    esac
    [ "${#_sha}" = 40 ] || [ "${#_sha}" = 64 ] || return 0
    hrun 20 env GIT_OPTIONAL_LOCKS=0 git -C "$CHECKOUT" status --porcelain --untracked-files=no
    if [ "$RC" != 0 ]; then
        echo "survey: git status failed in $CHECKOUT ($(err_line "$_stem")); checkout is null" >&2
        return 0
    fi
    _dirty=false
    [ -s "$_stem.out" ] && _dirty=true
    CK_JSON="{\"commit\": \"$_sha\", \"dirty\": $_dirty}"
}

survey() {
    has docker || die "docker is not installed; the survey reads Compose through it"
    S=$WORK/survey
    mkdir "$S"
    : >"$S/img" && : >"$S/names" && : >"$S/nets" && : >"$S/ports" && : >"$S/excl" && : >"$S/rows" && : >"$S/running"
    C_STATE=ok
    P_STATE=ok
    X_STATE=ok
    REFUSED=0
    N_RUNNING=0 # native: whether the declared services were narrowed to the running ones
    if [ -n "$PS_WHY" ]; then # docker is there and said no: nothing below asks it again
        REFUSED=1
        P_STATE=$(survey_reason "$PS_WHY")
        X_STATE=$P_STATE
    fi

    # Declared settings. Compose resolves the files from the project's labels, else the checkout.
    find_compose_files
    if [ ! -s "$COMPOSE_FILES" ]; then
        if [ "$P_STATE" != ok ]; then C_STATE=$P_STATE
        elif [ -n "$SRC_CFG" ]; then C_STATE=needs_elevation # the labels name files this user cannot reach
        else C_STATE=refused; fi
    else
        _main=$(sed -n 1p "$COMPOSE_FILES")
        _med=$(dirname "$_main")/medic/docker-compose.medic.yml
        [ -f "$_med" ] && ! grep -qxF "$_med" "$COMPOSE_FILES" && echo "$_med" >>"$COMPOSE_FILES"
        set --
        [ -n "$COMPOSE_PROJECT" ] && set -- "$@" -p "$COMPOSE_PROJECT"
        [ -n "$CHECKOUT" ] && [ -r "$CHECKOUT/.env" ] && set -- "$@" --env-file "$CHECKOUT/.env"
        while IFS= read -r _f; do set -- "$@" -f "$_f"; done <"$COMPOSE_FILES"
        # The release's image set: default plus daemon and medic. Required variables
        # get a placeholder (as release-image-list.sh does) when unset: the survey
        # reads settings, never values.
        ITEM=$((ITEM + 1))
        _stem=$RAW/$ITEM
        run_limited "$SRC_SECS" "$_stem" env "POSTGRES_PASSWORD=${POSTGRES_PASSWORD:-survey}" \
            "POSTGRES_APP_PASSWORD=${POSTGRES_APP_PASSWORD:-survey}" \
            "POSTGRES_AGENT_PASSWORD=${POSTGRES_AGENT_PASSWORD:-survey}" "REDIS_PASSWORD=${REDIS_PASSWORD:-survey}" \
            docker compose "$@" --profile daemon --profile medic config
        _why=$(failure_reason "$_stem" 1 "$SRC_SECS")
        if [ -n "$_why" ]; then
            C_STATE=$(survey_reason "$_why")
            echo "survey: docker compose config failed: $_why" >&2
        else
            awk "$SURVEY_ROWS" "$_stem.out" >"$S/rows"
            [ -s "$S/rows" ] || C_STATE=refused
        fi
    fi

    # The runtime side: skipped as a whole when docker refused this user.
    if [ "$REFUSED" = 0 ]; then
        _proj=$COMPOSE_PROJECT
        [ -n "$_proj" ] || _proj=$(awk -F '\t' '$2 == "name" { print $3; exit }' "$S/rows")
        ITEM=$((ITEM + 1))
        _stem=$RAW/$ITEM
        run_limited 20 "$_stem" docker ps -a --format '{{.Names}}|{{.Label "com.docker.compose.project"}}|{{.State}}|{{.Label "com.docker.compose.service"}}'
        _why=$(failure_reason "$_stem" 1 20)
        if [ -n "$_why" ]; then
            P_STATE=$(survey_reason "$_why")
            X_STATE=$P_STATE
        else
            # Lab and demo containers are named, as in the bundle; they still count for ports.
            : >"$S/pnames"
            while IFS='|' read -r _name _p _state _svc; do
                case $_name in '' | -* | *[!A-Za-z0-9_.-]*) continue ;; esac
                case $_name in
                deeptempo-splunk | deeptempo-kafka | deeptempo-elasticsearch | deeptempo-kibana | deeptempo-misp-* | deeptempo-pgadmin | *ollama*)
                    printf '%s\t%s\n' "$_name" "${_state:-unknown}" >>"$S/excl"
                    ;;
                esac
                [ -n "$_proj" ] && [ "$_p" = "$_proj" ] || continue
                echo "$_name" >>"$S/pnames"
                [ -n "$_svc" ] && printf '%s\t%s\n' "$_svc" "$_name" >>"$S/names"
                [ "$_state" = running ] && [ -n "$_svc" ] && echo "$_svc" >>"$S/running"
            done <"$_stem.out"
            # Native: only the dependency containers start.sh runs, not the app services it runs on the host.
            if [ "$MODE" = native ]; then
                awk -F '\t' 'FILENAME == ARGV[1] { up[$1] = 1; next } $1 == "-" || $1 in up' "$S/running" "$S/rows" >"$S/rows.n"
                mv "$S/rows.n" "$S/rows"
                N_RUNNING=1
            fi
            if [ -s "$S/pnames" ]; then
                # What is bound, from the runtime: a stopped container binds nothing.
                ITEM=$((ITEM + 1))
                _stem=$RAW/$ITEM
                # shellcheck disable=SC2046
                run_limited 30 "$_stem" docker inspect --format '{{$s := index .Config.Labels "com.docker.compose.service"}}{{$n := .Name}}{{range $p, $bs := .NetworkSettings.Ports}}{{range $bs}}{{if $s}}{{$s}}{{else}}{{$n}}{{end}}{{"\t"}}{{$p}}{{"\t"}}{{.HostIp}}{{"\t"}}{{.HostPort}}{{"\n"}}{{end}}{{end}}' $(cat "$S/pnames")
                _why=$(failure_reason "$_stem" 1 30)
                if [ -n "$_why" ]; then
                    P_STATE=$(survey_reason "$_why")
                else
                    awk -F '\t' '{ o = $1; sub(/^\//, "", o); pr = $2; sub(/^[^\/]*\//, "", pr) }
                        $4 ~ /^[0-9]+$/ { print o "\t" $4 "\t" pr "\t" $3 }' "$_stem.out" >"$S/ports"
                fi
            fi
            if [ "$MODE" = native ] && [ "$P_STATE" = ok ]; then
                host_listeners >>"$S/ports"
                [ "$RC" = 0 ] || P_STATE=$(hwhy 20)
            fi
        fi
        # Image digests and USERs, and which declared networks are internal.
        if [ "$C_STATE" = ok ]; then
            _imgs=$(awk -F '\t' '$2 == "image" && $3 !~ /^-/ { print $3 }' "$S/rows" | sort -u)
            if [ -n "$_imgs" ]; then
                ITEM=$((ITEM + 1))
                _stem=$RAW/$ITEM
                # shellcheck disable=SC2086
                run_limited 30 "$_stem" docker image inspect --format '{{$d := ""}}{{range .RepoDigests}}{{if not $d}}{{$d = .}}{{end}}{{end}}{{range .RepoTags}}{{.}}{{"\t"}}{{$d}}{{"\t"}}{{$.Config.User}}{{"\n"}}{{end}}{{range .RepoDigests}}{{.}}{{"\t"}}{{$d}}{{"\t"}}{{$.Config.User}}{{"\n"}}{{end}}' $_imgs
                [ "$RC" = 124 ] || awk -F '\t' '{ d = $2; sub(/^[^@]*@/, "", d); print $1 "\t" d "\t" $3 }' "$_stem.out" >"$S/img"
            fi
            _nets=$(awk -F '\t' '$2 == "netdef" && $4 !~ /^-/ { print $4 }' "$S/rows" | sort -u)
            if [ -n "$_nets" ]; then
                ITEM=$((ITEM + 1))
                _stem=$RAW/$ITEM
                # shellcheck disable=SC2086
                run_limited 20 "$_stem" docker network inspect --format '{{.Name}}{{"\t"}}{{.Internal}}' $_nets
                [ "$RC" = 124 ] || cp "$_stem.out" "$S/nets"
            fi
        fi
    fi

    # Native without the running set: the declared list is not what runs.
    [ "$MODE" = native ] && [ "$C_STATE" = ok ] && [ "$N_RUNNING" = 0 ] && C_STATE=$P_STATE

    survey_host
    CK_JSON=null
    [ "$MODE" = native ] && survey_checkout

    _host=$(uname -n 2>/dev/null)
    case $_host in '' | *[!A-Za-z0-9._-]*) _host=unknown ;; esac
    _elev=false
    has id && [ "$(id -u 2>/dev/null)" = 0 ] && _elev=true
    _wsl=false # the same two probes as is_wsl in scripts/lib.sh
    { [ -n "${WSL_DISTRO_NAME:-}" ] || grep -qi microsoft /proc/version 2>/dev/null; } && _wsl=true
    OUT=$OUTDIR/vigil-survey-$STAMP.json
    [ -e "$OUT" ] && die "$OUT exists; nothing written"
    S_VERSION=$VERSION S_MODE=$MODE S_UTC=$CREATED S_ELEV=$_elev S_HOST=$_host S_WSL=$_wsl \
        S_ROWS=$S/rows S_IMG=$S/img S_NAMES=$S/names S_NETS=$S/nets S_PORTS=$S/ports S_EXCL=$S/excl \
        S_CSTATE=$C_STATE S_PSTATE=$P_STATE S_XSTATE=$X_STATE S_FILES=$S/files S_ENVC=$S/envc S_HOSTF=$S/hostf \
        S_RLSTATE=$RL_STATE S_RLIST=$RL_FILE S_CKOUT=$CK_JSON \
        awk "$SURVEY_FNS$SURVEY_JSON" </dev/null >"$S/out.json" || die "cannot build the survey"
    cp "$S/out.json" "$OUT" || die "cannot write $OUT"
    # under sudo the file goes to the invoking user, as the bundle does
    [ -n "${SUDO_UID:-}" ] && [ -n "${SUDO_GID:-}" ] && { chown "$SUDO_UID:$SUDO_GID" "$OUT" 2>/dev/null || echo "survey: the file is root-owned; read it with sudo"; }

    echo "Survey written: $OUT"
    echo "It lists how this install's containers are declared, which ports are bound, secret file modes, credential names set in .env files and host facts, an attack-surface map: keep it as private as a credential. No environment value, secret or file content is in it. Nothing is uploaded."
    case "$C_STATE $P_STATE $X_STATE" in
    *needs_elevation*) echo "Docker refused this user: some lists are marked not_collected. Re-run with sudo: sudo sh $0 survey" ;;
    *) grep -q needs_elevation "$S/files" "$S/envc" "$S/hostf" &&
        echo "Some host items need root (the State Directory, for one) and are marked not_collected. Re-run with sudo: sudo sh $0 survey" ;;
    esac
    return 0
}

# --- deployment survey, Helm -------------------------------------------------

# The same file for a Helm release (README.md, "Deployment survey"), read from the
# cluster by name: workloads, Services, NetworkPolicies, RoleBindings, the
# namespace's labels, Ingresses, ServiceAccounts, PVCs and StorageClasses. Only the fields the go-templates below name are ever
# printed, so no env value, Secret or ConfigMap name reaches this script. Never
# run here: `kubectl get secrets`, `helm get values`, `helm get manifest`.

# Pod, container and volume facts of one workload list: P (workload and pod
# level, then its pod-level automountServiceAccountToken), V (a hostPath volume),
# Q (a PVC a pod volume names), Z (a StatefulSet volumeClaimTemplate), C/I
# (container, init container). "~~" is a tab.
HELM_TPL_WORKLOADS='
{{define "c"}}{{.name}}~~{{.image}}~~
{{with .securityContext}}{{.runAsUser}}{{end}}~~{{with .securityContext}}{{.runAsNonRoot}}{{end}}~~
{{with .securityContext}}{{.privileged}}{{end}}~~{{with .securityContext}}{{.allowPrivilegeEscalation}}{{end}}~~
{{with .securityContext}}{{.readOnlyRootFilesystem}}{{end}}~~
{{with .securityContext}}{{with .capabilities}}{{range $i, $c := .add}}{{if $i}},{{end}}{{$c}}{{end}}{{end}}{{end}}~~
{{with .securityContext}}{{with .capabilities}}{{range $i, $c := .drop}}{{if $i}},{{end}}{{$c}}{{end}}{{end}}{{end}}~~
{{with .securityContext}}{{with .seccompProfile}}{{.type}}{{end}}{{end}}~~
{{with .securityContext}}{{with .seccompProfile}}{{.localhostProfile}}{{end}}{{end}}~~
{{range $i, $m := .volumeMounts}}{{if $i}},{{end}}{{$m.name}}={{$m.readOnly}}{{end}}{{"\n"}}{{end}}
{{range .items}}{{$t := .spec.template}}{{if .spec.jobTemplate}}{{$t = .spec.jobTemplate.spec.template}}{{end}}{{$p := $t.spec}}
P~~{{.metadata.name}}~~{{$p.serviceAccountName}}~~{{$p.hostNetwork}}~~{{$p.hostPID}}~~{{$p.hostIPC}}~~
{{with $p.securityContext}}{{.runAsUser}}{{end}}~~{{with $p.securityContext}}{{.runAsNonRoot}}{{end}}~~
{{with $p.securityContext}}{{with .seccompProfile}}{{.type}}{{end}}{{end}}~~
{{with $p.securityContext}}{{with .seccompProfile}}{{.localhostProfile}}{{end}}{{end}}~~
{{with $t.metadata}}{{range $k, $v := .labels}}{{$k}}={{$v}} {{end}}{{end}}~~{{$p.automountServiceAccountToken}}{{"\n"}}
{{range $p.volumes}}{{$vn := .name}}{{with .hostPath}}V~~{{$vn}}~~{{.path}}{{"\n"}}{{end}}{{end}}
{{range $p.volumes}}{{with .persistentVolumeClaim}}Q~~{{.claimName}}{{"\n"}}{{end}}{{end}}
{{range .spec.volumeClaimTemplates}}Z~~{{.metadata.name}}{{"\n"}}{{end}}
{{range $p.initContainers}}I~~{{template "c" .}}{{end}}{{range $p.containers}}C~~{{template "c" .}}{{end}}{{end}}'

# T a Service, S one of its ports.
HELM_TPL_SERVICES='
{{range .items}}{{$n := .metadata.name}}{{$ty := .spec.type}}T~~{{$n}}~~{{$ty}}{{"\n"}}
{{range .spec.ports}}S~~{{$n}}~~{{$ty}}~~{{.port}}~~{{.nodePort}}~~{{.protocol}}{{"\n"}}{{end}}{{end}}'

# N a policy, L a matchLabels pair, E a matchExpressions entry: the selector as data.
HELM_TPL_NETPOLS='
{{range .items}}{{$n := .metadata.name}}N~~{{$n}}~~{{range $i, $t := .spec.policyTypes}}{{if $i}},{{end}}{{$t}}{{end}}{{"\n"}}
{{with .spec.podSelector}}{{range $k, $v := .matchLabels}}L~~{{$n}}~~{{$k}}~~{{$v}}{{"\n"}}{{end}}
{{range .matchExpressions}}E~~{{$n}}~~{{.key}}~~{{.operator}}~~{{range $i, $v := .values}}{{if $i}},{{end}}{{$v}}{{end}}{{"\n"}}{{end}}{{end}}{{end}}'

# B a binding's ServiceAccount subject.
HELM_TPL_BINDINGS='
{{range .items}}{{$b := .metadata.name}}{{$bn := .metadata.namespace}}{{$rk := .roleRef.kind}}{{$rn := .roleRef.name}}
{{range .subjects}}{{if eq .kind "ServiceAccount"}}B~~{{$b}}~~{{$rk}}~~{{$rn}}~~{{.name}}~~{{.namespace}}~~{{$bn}}{{"\n"}}{{end}}{{end}}{{end}}'

# G an Ingress and whether spec.tls is non-empty.
HELM_TPL_INGRESS='{{range .items}}G~~{{.metadata.name}}~~{{if .spec.tls}}true{{else}}false{{end}}{{"\n"}}{{end}}'
# A a ServiceAccount's own automountServiceAccountToken (empty: the default, true).
HELM_TPL_SAS='{{range .items}}A~~{{.metadata.name}}~~{{.automountServiceAccountToken}}{{"\n"}}{{end}}'
# U a claim, its class and its release label. A StatefulSet claim carries its
# selector labels; it is also matched by name in the awk below. The class is
# quoted: "" is no class (a static volume), unset (%!q(<nil>)) is the default.
HELM_TPL_PVCS='{{range .items}}U~~{{.metadata.name}}~~{{printf "%q" .spec.storageClassName}}~~{{with .metadata.labels}}{{index . "app.kubernetes.io/instance"}}{{end}}{{"\n"}}{{end}}'
# K a StorageClass: its provisioner, the default-class annotation and only the
# allow-listed encryption parameters (README.md, "Helm survey"). Never every
# parameter: some name Secrets.
HELM_TPL_SCS='{{range .items}}K~~{{.metadata.name}}~~{{.provisioner}}~~
{{with .metadata.annotations}}{{index . "storageclass.kubernetes.io/is-default-class"}}{{index . "storageclass.beta.kubernetes.io/is-default-class"}}{{end}}~~
{{with .parameters}}{{index . "encrypted"}}~~{{index . "kmsKeyId"}}~~{{index . "disk-encryption-kms-key"}}~~{{index . "diskEncryptionSetID"}}~~{{index . "diskEncryptionType"}}{{else}}~~~~~~~~{{end}}{{"\n"}}{{end}}'
HELM_TPL_PODS='{{range .items}}O~~{{index .metadata.labels "app.kubernetes.io/component"}}~~{{.status.phase}}{{"\n"}}{{end}}'
# D a container status of a pod: its controller (a Deployment's pod names its
# ReplicaSet, which ends in the pod-template-hash), the hash, the phase, the
# container name and the imageID. Status only, init containers included.
HELM_TPL_RUNNING='{{range .items}}{{$o := ""}}{{range .metadata.ownerReferences}}{{if .controller}}{{$o = .name}}{{end}}{{end}}
{{$h := index .metadata.labels "pod-template-hash"}}{{$ph := .status.phase}}
{{range .status.containerStatuses}}D~~{{$o}}~~{{$h}}~~{{$ph}}~~{{.name}}~~{{.imageID}}{{"\n"}}{{end}}
{{range .status.initContainerStatuses}}D~~{{$o}}~~{{$h}}~~{{$ph}}~~{{.name}}~~{{.imageID}}{{"\n"}}{{end}}{{end}}'
HELM_TPL_NS='{{range $k, $v := .metadata.labels}}{{$k}}~~{{$v}}{{"\n"}}{{end}}'

# kget NAME TEMPLATE kubectl-args...   Runs `kubectl get ... -o go-template-file` into
# $S/NAME. K_STATE: ok, or why not (timed_out is 124 only; a forbidden answer is
# refused, as sudo would not help).
kget() {
    _kn=$1
    _kt=$2
    shift 2
    printf '%s' "$_kt" | tr -d '\n' | sed "s/~~/$(printf '\t')/g" >"$S/$_kn.tpl"
    ITEM=$((ITEM + 1))
    run_limited 30 "$RAW/$ITEM" kubectl "$@" -o "go-template-file=$S/$_kn.tpl"
    if [ "$RC" = 0 ]; then
        K_STATE=ok
        sed 's/<no value>//g' "$RAW/$ITEM.out" >"$S/$_kn"
    else
        K_STATE=refused
        [ "$RC" = 124 ] && K_STATE=timed_out
        _e=$(err_line "$RAW/$ITEM")
        echo "survey: kubectl get ($_kn) failed: ${_e:-exit $RC}" >&2
    fi
}

SURVEY_HELM_JSON='
function gl(s,   n, a, i, r) { n = split(s, a, ","); r = ""; for (i = 1; i <= n; i++) if (a[i] != "") r = r (r == "" ? "" : ", ") q(a[i]); return "[" r "]" }
function lmap(s,   n, a, i, r, k, v) { n = split(s, a, " "); r = ""; for (i = 1; i <= n; i++) { k = a[i]; v = k; sub(/=.*/, "", k); sub(/^[^=]*=/, "", v); r = r (r == "" ? "" : ", ") q(k) ": " q(v) } return "{" r "}" }
function list(st, c, body) { if (st != "ok") return absent(st); return c ? "[\n    " body "\n  ]" : "[]" }
function seccomp(t, l) { return t == "RuntimeDefault" ? "default" : t == "Unconfined" ? "unconfined" : t == "Localhost" ? (l != "" ? l : "localhost") : "unset" }
BEGIN {
    FS = "\t"; sep = ",\n    "
    ns = ENVIRON["S_NS"]
    # containers: P sets the workload, V its hostPath volumes, C/I follow it
    while ((getline l < ENVIRON["S_WORK"]) > 0) {
        n = split(l, f, "\t")
        if (f[1] == "P") {
            w = f[2]; worder[++nw] = w; sa[w] = f[3] != "" ? f[3] : "default"; hn[w] = f[4]; hp[w] = f[5]; hi[w] = f[6]
            pu[w] = f[7]; pn[w] = f[8]; ps[w] = f[9]; pl[w] = f[10]; lab[w] = f[11]; sub(/ +$/, "", lab[w]); sas[sa[w]] = 1
            pa[w] = f[12]; comp[w] = ""; m = split(lab[w], la, " ")
            for (i = 1; i <= m; i++) if (la[i] ~ /^app\.kubernetes\.io\/component=/) { comp[w] = la[i]; sub(/^[^=]*=/, "", comp[w]) }
        } else if (f[1] == "V") hv[w, f[2]] = f[3]
        else if (f[1] == "Q") { if (!(f[2] in qc)) qc[f[2]] = w }
        else if (f[1] == "Z") zt[w, ++nz[w]] = f[2]
        else if (f[1] == "C" || f[1] == "I") {
            k = ++nc[w]; cf[w, k] = l
        }
    }
    # service accounts: their own token setting; empty is the Kubernetes default, true
    while ((getline l < ENVIRON["S_SA"]) > 0) { split(l, f, "\t"); if (f[1] == "A") sam[f[2]] = f[3] == "false" ? "false" : "true" }
    nlab = split(ENVIRON["S_LAB"], lab_ex, "|")
    for (i = 1; i <= nlab; i++) lab_ok[lab_ex[i]] = 1
    # pod phases of the lab components
    while ((getline l < ENVIRON["S_PODS"]) > 0) { split(l, f, "\t"); if (f[1] == "O") { if (!(f[2] in ph) || f[3] == "Running") ph[f[2]] = f[3] } }
    # digests of running pods: each pod goes to the workload that owns it, by container name
    for (j = 1; j <= nw; j++) isw[worder[j]] = 1
    while ((getline l < ENVIRON["S_RUNDIG"]) > 0) {
        split(l, f, "\t")
        if (f[1] != "D" || f[4] == "Succeeded" || f[4] == "Failed") continue
        o = f[2]; d = f[6]
        if (sub(/^[^@]*@/, "", d) == 0 || d !~ /^sha256:[0-9a-f]+$/ || length(d) != 71) continue # a bare sha256: is the config digest
        # the owner itself, a Deployment behind its ReplicaSet, a CronJob behind its Job
        np = 0; po[++np] = o
        if (f[3] != "" && index(o, "-" f[3]) == length(o) - length(f[3])) po[++np] = substr(o, 1, length(o) - length(f[3]) - 1)
        cn = o; if (sub(/-[0-9]+$/, "", cn)) po[++np] = cn
        for (i = 1; i <= np; i++) {
            w = po[i]
            if (!(w in isw) || ((w, f[5], d) in rseen)) continue
            rseen[w, f[5], d] = 1; rd[w, f[5]] = rd[w, f[5]] (rd[w, f[5]] == "" ? "" : ", ") q(d)
        }
    }
    printf "{\n  \"format\": \"vigil-deployment-survey\",\n  \"format_version\": 1,\n  \"vigil_version\": %s,\n", q(ENVIRON["S_VERSION"])
    printf "  \"mode\": \"helm\",\n  \"collected_utc\": %s,\n  \"elevated\": false,\n  \"cluster\": %s,\n  \"namespace\": %s,\n", q(ENVIRON["S_UTC"]), q(ENVIRON["S_CLUSTER"]), q(ns)
    printf "  \"release_list\": %s,\n", rlist()
    body = ""; c = 0; xb = ""; xc = 0
    for (j = 1; j <= nw; j++) {
        w = worder[j]
        if (comp[w] in lab_ok) {
            st = ENVIRON["S_PSTATE"] != "ok" ? "unknown" : (comp[w] in ph) ? tolower(ph[comp[w]]) : "no pods"
            xb = xb (xc++ ? sep : "") "{\"container\": " q(w) ", \"state\": " q(st) "}"
            continue
        }
        # the effective token: the pod setting, else its account setting; null when the account is unread
        at = pa[w] == "true" || pa[w] == "false" ? pa[w] : (ENVIRON["S_ASTATE"] == "ok" && (sa[w] in sam)) ? sam[sa[w]] : "null"
        for (k = 1; k <= nc[w]; k++) {
            split(cf[w, k], f, "\t")
            # f: kind name image user nonroot priv ape ro add drop sectype seclocal mounts
            u = f[4] != "" ? f[4] : pu[w]; nr = f[5] != "" ? f[5] : pn[w]
            if (u ~ /^[0-9]+$/) rn = tf(u + 0 > 0); else if (nr == "true") rn = "true"; else rn = "null"
            stp = f[11] != "" ? f[11] : ps[w]; stl = f[11] != "" ? f[12] : pl[w]
            mounts = ""; sock = 0; m = split(f[13], mo, ",")
            for (i = 1; i <= m; i++) {
                vn = mo[i]; sub(/=.*/, "", vn)
                if (!((w, vn) in hv)) continue
                src = hv[w, vn]; ro = mo[i] ~ /=true$/
                mounts = mounts (mounts == "" ? "" : ", ") "{\"source\": " q(src) ", \"read_only\": " tf(ro) "}"
                if (src ~ /(docker|podman)\.sock$/) sock = 1
            }
            dg = f[3] ~ /@sha256:[0-9a-f]+/ ? f[3] : ""; if (dg != "") { sub(/^[^@]*@/, "", dg); sub(/[^0-9a-f:].*$/, "", dg) }
            body = body (c++ ? sep : "") "{\"workload\": " q(w) ", \"container\": " q(f[2]) ", \"image\": " qn(f[3]) ", \"image_digest\": " qn(dg) ", \"running_digests\": " (ENVIRON["S_DSTATE"] == "ok" ? "[" rd[w, f[2]] "]" : "null") ", \"user\": " q(u) ", \"run_as_non_root\": " rn ", "
            body = body "\"privileged\": " tf(f[6] == "true") ", \"allow_privilege_escalation\": " tf(f[7] != "false") ", \"caps_add\": " gl(f[9]) ", \"caps_drop\": " gl(f[10]) ", \"seccomp\": " q(seccomp(stp, stl)) ", \"read_only_root\": " tf(f[8] == "true") ", "
            body = body "\"host_network\": " tf(hn[w] == "true") ", \"host_pid\": " tf(hp[w] == "true") ", \"host_ipc\": " tf(hi[w] == "true") ", \"host_mounts\": [" mounts "], \"docker_socket_mount\": " tf(sock) ", \"networks\": null, \"labels\": " lmap(lab[w]) ", \"automount_token\": " at "}"
        }
    }
    printf "  \"containers\": %s", list(ENVIRON["S_CSTATE"], c, body)
    sb = ""; sc = 0; pb = ""; pc = 0
    while ((getline l < ENVIRON["S_SVC"]) > 0) {
        split(l, f, "\t")
        if (f[1] == "T") { sb = sb (sc++ ? sep : "") "{\"name\": " q(f[2]) ", \"type\": " q(f[3]) "}"; continue }
        if (f[1] != "S" || (f[3] != "NodePort" && f[3] != "LoadBalancer")) continue
        p = f[3] == "NodePort" ? f[5] : f[4]
        if (p !~ /^[0-9]+$/) continue
        pb = pb (pc++ ? sep : "") "{\"owner\": " q(f[2]) ", \"port\": " (p + 0) ", \"proto\": " q(tolower(f[6])) ", \"bind\": \"0.0.0.0\"}"
    }
    printf ",\n  \"services\": %s,\n  \"ports\": %s", list(ENVIRON["S_SSTATE"], sc, sb), list(ENVIRON["S_SSTATE"], pc, pb)
    printf ",\n  \"excluded_containers\": %s", list(ENVIRON["S_CSTATE"], xc, xb)
    # netpols: one entry per policy, its selector as recorded
    while ((getline l < ENVIRON["S_NP"]) > 0) {
        split(l, f, "\t"); t = f[1]; nm = f[2]
        if (t == "N") { norder[++nn] = nm; npt[nm] = f[3] }
        else if (t == "L") { nl[nm] = nl[nm] (nl[nm] == "" ? "" : ", ") q(f[3]) ": " q(f[4]) }
        else if (t == "E") { ne[nm] = ne[nm] (ne[nm] == "" ? "" : ", ") "{\"key\": " q(f[3]) ", \"operator\": " q(f[4]) ", \"values\": " gl(f[5]) "}" }
    }
    body = ""
    for (j = 1; j <= nn; j++) {
        nm = norder[j]
        body = body (j > 1 ? sep : "") "{\"name\": " q(nm) ", \"policy_types\": " gl(npt[nm]) ", \"pod_selector\": {\"match_labels\": {" nl[nm] "}, \"match_expressions\": [" ne[nm] "]}}"
    }
    printf ",\n  \"netpols\": %s", list(ENVIRON["S_NSTATE"], nn, body)
    # roles: bindings of a ServiceAccount some pod of the release runs as
    body = ""; c = 0
    for (kk = 1; kk <= 2; kk++) {
        bk = kk == 1 ? "RoleBinding" : "ClusterRoleBinding"
        while ((getline l < ENVIRON[kk == 1 ? "S_RB" : "S_CRB"]) > 0) {
            split(l, f, "\t")
            if (f[1] != "B") continue
            sn = f[6] != "" ? f[6] : f[8]
            if (sn != ns || !(f[5] in sas)) continue
            body = body (c++ ? sep : "") "{\"binding\": " q(f[2]) ", \"binding_kind\": " q(bk) ", \"role\": " q(f[4]) ", \"role_kind\": " q(f[3]) ", \"service_account\": " q(f[5]) ", \"scope\": " q(kk == 2 ? "cluster" : "namespace") "}"
        }
    }
    printf ",\n  \"roles\": %s", list(ENVIRON["S_RSTATE"], c, body)
    # ingress: whether each Ingress of the release has spec.tls
    body = ""; c = 0
    while ((getline l < ENVIRON["S_ING"]) > 0) { split(l, f, "\t"); if (f[1] == "G") body = body (c++ ? sep : "") "{\"name\": " q(f[2]) ", \"tls\": " tf(f[3] == "true") "}" }
    printf ",\n  \"ingress\": %s", list(ENVIRON["S_ISTATE"], c, body)
    # volumes: claims of the release (labelled, a StatefulSet claim by name, or one a pod names)
    dflt = ""
    while ((getline l < ENVIRON["S_SC"]) > 0) {
        split(l, f, "\t"); if (f[1] != "K") continue
        scp[f[2]] = f[3]; if (f[4] ~ /^true/) dflt = f[2]
        e = ""
        if (f[5] != "") e = q("encrypted") ": " q(tolower(f[5]))
        for (i = 6; i <= 8; i++) if (f[i] != "") e = e (e == "" ? "" : ", ") q(i == 6 ? "kmsKeyId" : i == 7 ? "disk-encryption-kms-key" : "diskEncryptionSetID") ": \"set\""
        if (f[9] != "") e = e (e == "" ? "" : ", ") q("diskEncryptionType") ": " q(f[9])
        sce[f[2]] = "{" e "}"
    }
    body = ""; c = 0
    while ((getline l < ENVIRON["S_PVC"]) > 0) {
        split(l, f, "\t"); if (f[1] != "U") continue
        cl = f[2]; wl = (cl in qc) ? qc[cl] : ""
        for (j = 1; j <= nw; j++) for (k = 1; k <= nz[worder[j]]; k++) {
            pre = zt[worder[j], k] "-" worder[j] "-"
            if (index(cl, pre) == 1 && substr(cl, length(pre) + 1) ~ /^[0-9]+$/) wl = worder[j]
        }
        if (wl == "" && f[4] != ENVIRON["S_REL"]) continue
        sc = f[3]; if (sc ~ /^"/) { sub(/^"/, "", sc); sub(/"$/, "", sc) } else sc = dflt
        body = body (c++ ? sep : "") "{\"claim\": " q(cl) ", \"workload\": " qn(wl) ", \"storage_class\": " qn(sc) ", \"provisioner\": " qn(scp[sc]) ", \"encryption\": " ((sc in sce) ? sce[sc] : "null") "}"
    }
    printf ",\n  \"volumes\": %s", list(ENVIRON["S_VSTATE"], c, body)
    if (ENVIRON["S_LSTATE"] != "ok") printf ",\n  \"ns_labels\": %s", absent(ENVIRON["S_LSTATE"])
    else {
        body = ""
        while ((getline l < ENVIRON["S_NSL"]) > 0) {
            split(l, f, "\t")
            if (f[1] ~ /^pod-security\.kubernetes\.io\//) body = body (body == "" ? "" : ", ") q(f[1]) ": " q(f[2])
        }
        printf ",\n  \"ns_labels\": {%s}", body
    }
    printf "\n}\n"
}'

survey_helm() {
    S=$WORK/survey
    mkdir "$S"
    # The release: helm list found it, else (list forbidden) the names the user gave.
    FALLBACK=0
    if [ "$N_INSTALLS" = 1 ]; then
        IFS='	' read -r HELM_REL HELM_NS _ <"$HELM_RELS"
    elif [ -n "$REL_ARG" ] && [ -n "$NS_ARG" ] && [ "${HELM_WHY#needs elevation}" != "$HELM_WHY" ]; then
        HELM_REL=$REL_ARG
        HELM_NS=$NS_ARG
        FALLBACK=1
        echo "survey: helm list is forbidden; reading release $HELM_REL in namespace $HELM_NS by its labels" >&2
    else
        die "no Vigil release found (${HELM_WHY:-no vigil-* chart among the releases listed}; --release NAME --namespace NS name one by hand)"
    fi
    [ "${#HELM_NS}" -le 253 ] || die "namespace name longer than 253 characters"
    # The kube context names the cluster; EKS and GKE contexts hold : / @ and _.
    _ctx=$(kubectl config current-context 2>/dev/null)
    case $_ctx in
    '' | *[!A-Za-z0-9._:/@-]*) die "the kubectl context name must be letters, digits and . - _ : / @ (and set); rename it with: kubectl config rename-context OLD NEW" ;;
    esac
    [ "${#_ctx}" -le 253 ] || die "the kubectl context name is longer than 253 characters; rename it with: kubectl config rename-context OLD NEW"

    _sel="app.kubernetes.io/instance=$HELM_REL"
    _lab=$(echo "$HELM_LAB" | tr '|' ',')
    : >"$S/work" && : >"$S/svc" && : >"$S/np" && : >"$S/pods" && : >"$S/rb" && : >"$S/crb" && : >"$S/nsl"
    : >"$S/ing" && : >"$S/sa" && : >"$S/pvc" && : >"$S/sc"
    # Declared settings: a failed kind marks the whole list, never a partial one.
    C_STATE=ok
    for _k in deployments statefulsets jobs cronjobs; do
        kget "w-$_k" "$HELM_TPL_WORKLOADS" -n "$HELM_NS" get "$_k" -l "$_sel"
        if [ "$K_STATE" = ok ]; then cat "$S/w-$_k" >>"$S/work"; elif [ "$C_STATE" = ok ]; then C_STATE=$K_STATE; fi
    done
    kget svc "$HELM_TPL_SERVICES" -n "$HELM_NS" get services -l "$_sel"
    S_STATE=$K_STATE
    kget np "$HELM_TPL_NETPOLS" -n "$HELM_NS" get networkpolicies
    N_STATE=$K_STATE
    # Lab pods only name the state of the excluded workloads.
    kget pods "$HELM_TPL_PODS" -n "$HELM_NS" get pods -l "$_sel,app.kubernetes.io/component in ($_lab)"
    P_STATE=$K_STATE
    # The digests the release's pods run, by their imageID; null when unread.
    kget rundig "$HELM_TPL_RUNNING" -n "$HELM_NS" get pods -l "$_sel"
    D_STATE=$K_STATE
    # Bindings: both kinds or neither.
    R_STATE=ok
    kget rb "$HELM_TPL_BINDINGS" -n "$HELM_NS" get rolebindings
    [ "$K_STATE" = ok ] || R_STATE=$K_STATE
    kget crb "$HELM_TPL_BINDINGS" get clusterrolebindings
    [ "$K_STATE" = ok ] || R_STATE=$K_STATE
    [ "$C_STATE" = ok ] || R_STATE=$C_STATE # no pods read, no service accounts to match
    [ "$R_STATE" = ok ] || R_STATE=$([ "$R_STATE" = timed_out ] && echo timed_out || echo refused)
    kget nsl "$HELM_TPL_NS" get namespace "$HELM_NS"
    L_STATE=$K_STATE
    kget ing "$HELM_TPL_INGRESS" -n "$HELM_NS" get ingresses -l "$_sel"
    I_STATE=$K_STATE
    kget sa "$HELM_TPL_SAS" -n "$HELM_NS" get serviceaccounts
    A_STATE=$K_STATE
    # Volumes: the claims, their classes, and the workloads that name them; any
    # one refused marks the whole list (StorageClasses are cluster-scoped).
    kget pvc "$HELM_TPL_PVCS" -n "$HELM_NS" get persistentvolumeclaims
    V_STATE=$K_STATE
    kget sc "$HELM_TPL_SCS" get storageclasses
    [ "$V_STATE" = ok ] && V_STATE=$K_STATE
    [ "$V_STATE" = ok ] && V_STATE=$C_STATE

    if [ "$FALLBACK" = 1 ] && ! grep -q '^[PT]' "$S/work" "$S/svc" 2>/dev/null; then
        die "nothing of release $HELM_REL found in namespace $HELM_NS (check the names, and that this user may read them)"
    fi

    OUT=$OUTDIR/vigil-survey-$STAMP.json
    [ -e "$OUT" ] && die "$OUT exists; nothing written"
    S_VERSION=$VERSION S_UTC=$CREATED S_CLUSTER=$_ctx S_NS=$HELM_NS S_REL=$HELM_REL S_LAB=$HELM_LAB \
        S_WORK=$S/work S_SVC=$S/svc S_NP=$S/np S_PODS=$S/pods S_RB=$S/rb S_CRB=$S/crb S_NSL=$S/nsl \
        S_ING=$S/ing S_SA=$S/sa S_PVC=$S/pvc S_SC=$S/sc \
        S_CSTATE=$C_STATE S_SSTATE=$S_STATE S_NSTATE=$N_STATE S_PSTATE=$P_STATE S_RSTATE=$R_STATE S_LSTATE=$L_STATE \
        S_ISTATE=$I_STATE S_ASTATE=$A_STATE S_VSTATE=$V_STATE S_RUNDIG=$S/rundig S_DSTATE=$D_STATE \
        S_RLSTATE=$RL_STATE S_RLIST=$RL_FILE \
        awk "$SURVEY_FNS$SURVEY_HELM_JSON" </dev/null >"$S/out.json" || die "cannot build the survey"
    cp "$S/out.json" "$OUT" || die "cannot write $OUT"
    [ -n "${SUDO_UID:-}" ] && [ -n "${SUDO_GID:-}" ] && { chown "$SUDO_UID:$SUDO_GID" "$OUT" 2>/dev/null || echo "survey: the file is root-owned; read it with sudo"; }

    echo "Survey written: $OUT"
    echo "It lists how this release's pods are declared and which Services are reachable, an attack-surface map: keep it as private as a credential. No environment value, secret or ConfigMap content is in it. Nothing is uploaded."
    case "$C_STATE $S_STATE $N_STATE $R_STATE $L_STATE $I_STATE $A_STATE $V_STATE $D_STATE" in
    *refused* | *timed_out*) echo "The cluster refused this user some reads: those lists are marked not_collected. Sudo does not help; a cluster role that can read them does." ;;
    esac
    return 0
}

[ "$SURVEY" = 1 ] || section 1/6 "detecting the install"
if [ "$HELM_REQ" = 1 ]; then detect_helm; else detect; fi
N_INSTALLS=$(wc -l <"$INSTALLS" | tr -d ' ')
if [ "$N_INSTALLS" -gt 1 ]; then
    echo
    echo "More than one Vigil install was found, so nothing was written:"
    sed 's/^[^	]*	/  - /' "$INSTALLS"
    if [ "$HELM_REQ" = 1 ]; then
        echo "Pick one with --release NAME --namespace NS and run again."
    else
        echo "Pick one with --mode native|compose|desktop and run again."
    fi
    exit 1
fi
if [ "$SURVEY" = 1 ]; then
    release_list
    if [ "$HELM_REQ" = 1 ]; then
        survey_helm
        exit 0
    fi
    if [ "$N_INSTALLS" = 1 ]; then
        IFS='	' read -r MODE _ <"$INSTALLS"
        case $MODE in native | compose) ;; *) die "survey does not cover a $MODE install yet (start.sh and Compose are found by themselves; --mode native or compose forces one, --mode helm reads a release)" ;; esac
    elif [ -z "$PS_WHY" ] && { [ -z "$MODE_ARG" ] || [ -z "$CHECKOUT" ]; }; then
        die "no Vigil install found (docker is not installed, or no deeptempo-* containers and no --mode native or compose in a checkout)"
    else
        MODE=$MODE_ARG
        # Docker refused this user, so detection saw no container: a host-run backend means start.sh.
        [ -z "$MODE" ] && ps -A -o args= 2>/dev/null | grep -q '[u]vicorn services.api.main:app' && MODE=native
        MODE=${MODE:-compose}
    fi
    survey
    exit 0
fi
MODE=host
INSTALL_NOTE="no Vigil install found"
if [ "$N_INSTALLS" = 1 ]; then
    IFS='	' read -r MODE INSTALL_NOTE <"$INSTALLS"
    KIND=install
else
    KIND=host
fi

HELM_REL=
HELM_NS=
[ "$MODE" = helm ] && IFS='	' read -r HELM_REL HELM_NS _ <"$HELM_RELS"

if [ "$HELM_REQ" = 1 ]; then
    STATE_DIR=
elif [ -n "$STATE_ARG" ]; then
    STATE_DIR=$STATE_ARG
elif [ "$MODE" = desktop ]; then
    case $OS_KIND in
    Darwin) STATE_DIR=$EFF_HOME/Library/Application\ Support/Vigil ;;
    *) STATE_DIR=$EFF_HOME/.config/Vigil ;;
    esac
else
    STATE_DIR=${VIGIL_DIR:-$EFF_HOME/.vigil}
fi
if [ "$HELM_REQ" = 0 ]; then
    if [ -d "$STATE_DIR" ]; then _found=found; else _found=none; fi
    printf "state dir: %s at %s\n" "$_found" "$STATE_DIR" >>"$LOOKED"
fi

NAME=vigil-support-$KIND-$VERSION-$STAMP
STAGE=$WORK/bundle/$NAME
mkdir -p "$STAGE/configuration" "$STAGE/health" "$STAGE/logs" "$STAGE/system"

# The API is asked for its version only; its payload is per-install collection.
# Helm takes it from the forwarded health answer instead: localhost may be some
# other install.
HEALTH_VERSION=
health_version() { # file with the /api/health answer
    HEALTH_VERSION=$(awk 'match($0, /"version" *: *"[^"]*"/) {
        v = substr($0, RSTART, RLENGTH); sub(/^"version" *: *"/, "", v); sub(/"$/, "", v); print v; exit }' "$1")
    case $HEALTH_VERSION in *[!0-9A-Za-z.+_-]*) HEALTH_VERSION= ;; esac # it lands in the manifest
}
if [ "$HELM_REQ" = 0 ] && [ "$N_INSTALLS" = 1 ] && has curl; then
    ITEM=$((ITEM + 1))
    run_limited 10 "$RAW/$ITEM" curl -fsS --max-time 5 "$API_URL/api/health"
    [ "$RC" = 0 ] && health_version "$RAW/$ITEM.out"
fi

# --- per-install collection --------------------------------------------------

collect_secret_file() { # as collect_file; the file's secret values are learned first
    LEARN=1
    collect_file "$@"
    LEARN=0
}

collect_secret_cmd() { # as collect_cmd
    LEARN=1
    collect_cmd "$@"
    LEARN=0
}

# collect_where DEST NAME DIR...   the first DIR holding NAME wins
collect_where() {
    _wd=$1
    _wn=$2
    shift 2
    for _dir in "$@"; do
        [ -n "$_dir" ] || continue
        if [ -e "$_dir/$_wn" ] || [ -L "$_dir/$_wn" ]; then
            collect_file "$_wd" "$_dir/$_wn" 0 "$_dir"
            return
        fi
    done
    skip "$_wd" "$_wn not found in: $*"
}

# Existence only: the path and whether it is there, never its content.
never() { # label path [note]
    if [ -e "$2" ] || [ -L "$2" ]; then _p=present; else _p=absent; fi
    skip "configuration/never-included/$1" "never included; ${3:-$_p}" "$2"
}

# Containers of this install, from docker rather than a fixed list: KEPT holds
# names, EXCLUDED "name<TAB>state" for lab/demo containers and a user-run Ollama.
KEPT=$WORK/containers.kept
EXCLUDED=$WORK/containers.excluded
CONT_ERR=
BACKEND= # the backend container of a Compose or Desktop install
list_containers() {
    : >"$KEPT"
    : >"$EXCLUDED"
    BACKEND=
    if ! has docker; then
        CONT_ERR="docker not found"
        return
    fi
    ITEM=$((ITEM + 1))
    run_limited 20 "$RAW/$ITEM" docker ps -a --format '{{.Names}}|{{.Label "com.docker.compose.project"}}|{{.State}}|{{.Label "com.docker.compose.service"}}'
    if [ "$RC" != 0 ]; then
        CONT_ERR="docker ps -a failed (exit $RC)"
        return
    fi
    while IFS='|' read -r _name _proj _state _svc; do
        case $_name in '' | *[!A-Za-z0-9_.-]*) continue ;; esac
        case $_name in
        deeptempo-splunk | deeptempo-kafka | deeptempo-elasticsearch | deeptempo-kibana | deeptempo-misp-* | deeptempo-pgadmin | *ollama*)
            printf '%s\t%s\n' "$_name" "${_state:-unknown}" >>"$EXCLUDED"
            continue
            ;;
        esac
        if [ "$MODE" = desktop ]; then
            [ "$_proj" = vigil ] || continue
        else
            case $_name in
            deeptempo-*) ;;
            *) [ -n "$SRC_PROJECT" ] && [ "$_proj" = "$SRC_PROJECT" ] || continue ;;
            esac
        fi
        echo "$_name" >>"$KEPT"
        # Desktop's backend has no fixed name; its Compose service label does
        if [ -z "$BACKEND" ] && { [ "$_svc" = backend ] || [ "$_name" = deeptempo-backend ]; }; then BACKEND=$_name; fi
    done <"$RAW/$ITEM.out"
}

# Under Compose and Desktop the State Directory is a volume of the backend
# container, so it is read with `docker cp` (a TAR stream; works on a stopped
# container and runs nothing in it). --state-dir makes the host copy win.
state_in_container() { [ "$MODE" != native ] && [ -z "$STATE_ARG" ]; }

STATE_MOUNT=
STATE_WHY=
resolve_state_mount() {
    STATE_MOUNT=
    STATE_WHY=
    state_in_container || return 0
    if [ -z "$BACKEND" ]; then
        STATE_WHY="no backend container of this install${CONT_ERR:+ ($CONT_ERR)}"
        return 0
    fi
    ITEM=$((ITEM + 1))
    # --format on .Mounts only: never raw inspect, never the container environment
    run_limited 20 "$RAW/$ITEM" docker inspect --format '{{range .Mounts}}{{.Destination}}{{"\n"}}{{end}}' "$BACKEND"
    if [ "$RC" != 0 ]; then
        STATE_WHY="docker inspect of $BACKEND failed (exit $RC)"
        return 0
    fi
    STATE_MOUNT=$(awk '/\/\.vigil$/ { print; exit }' "$RAW/$ITEM.out")
    case $STATE_MOUNT in
    '' | *[!A-Za-z0-9_./-]* | [!/]*)
        STATE_MOUNT=
        STATE_WHY="no State Directory mount (a path ending in /.vigil) in $BACKEND"
        ;;
    esac
}

# docker cp into a temp tar, then extract the one regular file by name to stdout.
# A symlink, a directory or any other member fails, so nothing is followed.
CP_MEMBER='t=$3; b=${2##*/}
docker cp "$1:$2" - >"$t" || { rm -f "$t"; exit 1; }
n=$(tar -tf "$t" 2>/dev/null); k=$(tar -tvf "$t" 2>/dev/null | cut -c1)
if [ "$n" != "$b" ] || [ "$k" != - ]; then rm -f "$t"; echo "not a regular file in the container" >&2; exit 1; fi
tar -xOf "$t" "$b"; r=$?; rm -f "$t"; exit $r'

# collect_state DEST NAME [HOSTDIR...]   a State Directory file, from the host or the backend container
collect_state() {
    if ! state_in_container; then
        _sd=$1
        _sn=$2
        shift 2
        collect_where "$_sd" "$_sn" "$STATE_DIR" "$@"
    elif [ -n "$STATE_WHY" ]; then
        skip "$1" "$STATE_WHY" "State Directory in the backend container"
    else
        collect_cmd "$1" "$SRC_SECS" "docker cp $BACKEND:$STATE_MOUNT/$2" 0 \
            sh -c "$CP_MEMBER" _ "$BACKEND" "$STATE_MOUNT/$2" "$WORK/cp.tar"
    fi
}

collect_compose_config() {
    _dest=configuration/compose-config.yml
    if [ "$MODE" = native ]; then
        skip "$_dest" "native install: Compose is not what runs Vigil"
        return
    fi
    if ! has docker; then
        skip "$_dest" "docker not found"
        return
    fi
    if [ ! -s "$COMPOSE_FILES" ]; then
        skip "$_dest" "no compose file found"
        return
    fi
    set --
    [ -n "$COMPOSE_PROJECT" ] && set -- "$@" -p "$COMPOSE_PROJECT"
    [ "$MODE" = compose ] && [ -r "$CHECKOUT/.env" ] && set -- "$@" --env-file "$CHECKOUT/.env"
    while IFS= read -r _f; do set -- "$@" -f "$_f"; done <"$COMPOSE_FILES"
    # A variable the app injects at launch (the Desktop's tokens) fails interpolation;
    # the uninterpolated file is still worth having.
    collect_secret_cmd "$_dest" "$SRC_SECS" "docker compose config" 0 sh -c \
        'docker compose "$@" config 2>/dev/null || docker compose "$@" config --no-interpolate' _ "$@"
}

# The database passwords are bare values in owner-only files of the State
# Directory, so `learn` (which wants name=value lines) cannot read them. An
# unreadable file stops the run: shipping logs without knowing its value would
# leave it in them.
learn_db_passwords() {
    for _f in $DB_PASSWORD_FILES; do
        _p=$STATE_DIR/$_f
        [ -e "$_p" ] || [ -L "$_p" ] || continue
        # No trailing newline in these files: add one, or the values run together.
        if [ -f "$_p" ] && [ -r "$_p" ] && _v=$(tr -d '\000\r' <"$_p" 2>/dev/null); then
            printf '%s\n' "$_v" | sed -n 1p >>"$VALUES"
        else
            die "cannot read $_p; refusing to collect without its value to redact (fix its mode, or run as its owner or with sudo). Nothing written."
        fi
    done
}

collect_configuration() {
    # The files that hold secret values go first, so their values are known
    # before anything else is stored.
    learn_db_passwords
    if [ "$MODE" = desktop ]; then
        skip configuration/env "the Desktop has no .env"
    else
        collect_secret_file configuration/env "$CHECKOUT/.env" 0 "$CHECKOUT"
    fi
    collect_compose_config

    _ck=$CHECKOUT
    [ "$MODE" = desktop ] && _ck=
    collect_state configuration/state/backups.json backups.json "$_ck"
    collect_state configuration/state/detection_sources.json detection_sources.json
    collect_where configuration/state/mcp-config.json mcp-config.json "$_ck" "$STATE_DIR"
    collect_where configuration/state/INTENT.md INTENT.md "$_ck" "$STATE_DIR"
    collect_where configuration/state/vigil-autostart .vigil-autostart "$_ck" "$STATE_DIR"

    if [ "$MODE" = desktop ]; then
        while IFS= read -r _f; do
            collect_file "configuration/deployment/$(basename "$_f")" "$_f" 0 "$(dirname "$_f")"
        done <"$COMPOSE_FILES"
    else
        _d=$CHECKOUT/infra/docker
        for _f in docker-compose.yml otel-collector.yaml prometheus.yml bifrost/config.json; do
            collect_file "configuration/deployment/$_f" "$_d/$_f" 0 "$_d"
        done
        if [ -d "$_d/grafana" ]; then
            find "$_d/grafana" -type f \( -name '*.yml' -o -name '*.yaml' \) | sort >"$WORK/grafana.txt"
            while IFS= read -r _f; do
                collect_file "configuration/deployment/${_f#"$CHECKOUT"/infra/docker/}" "$_f" 0 "$_d"
            done <"$WORK/grafana.txt"
        fi
    fi

    never secrets.enc "$STATE_DIR/secrets.enc"
    never master.key "$STATE_DIR/master.key"
    never jwt_secret "$STATE_DIR/jwt_secret"
    never redis_password "$STATE_DIR/redis_password"
    for _f in $DB_PASSWORD_FILES; do never "$_f" "$STATE_DIR/$_f"; done
    never state-dir-env "$STATE_DIR/.env"
    never home-deeptempo-env "$EFF_HOME/.deeptempo/.env"
    never bifrost-data "$STATE_DIR/bifrost"
    [ "$MODE" = desktop ] && never desktop-config "$STATE_DIR/config.json"
    # Repositories of a container's State Directory are paths in the container
    # (not checked); they are read from the redacted copy already in the bundle.
    _bj=$STATE_DIR/backups.json
    state_in_container && _bj=$STAGE/configuration/state/backups.json
    if [ -r "$_bj" ]; then
        awk '{ s = $0; while (match(s, /"repo" *: *"[^"]*"/)) {
            v = substr(s, RSTART, RLENGTH); sub(/^"repo" *: *"/, "", v); sub(/"$/, "", v); print v
            s = substr(s, RSTART + RLENGTH) } }' "$_bj" | head -n 20 >"$WORK/repos.txt"
        _i=0
        while IFS= read -r _r; do
            _i=$((_i + 1))
            case $_r in
            /*)
                if state_in_container; then
                    never "backup-repository-$_i" "$_r" "not checked: State Directory is in a container"
                else
                    never "backup-repository-$_i" "$_r"
                fi
                ;;
            *) never "backup-repository-$_i" "$_r" "not a local path, not checked" ;;
            esac
        done <"$WORK/repos.txt"
    fi
}

collect_health() {
    _api=${API_URL%/}
    for _h in "api.json|$_api/api/health" \
        "daemon-health.json|http://localhost:9091/health" \
        "daemon-status.json|http://localhost:9091/status" \
        "webhook-health.json|http://localhost:8081/health" \
        "agent-serve-healthz.txt|http://localhost:6989/healthz" \
        "agent-worker-healthz.txt|http://localhost:6990/healthz" \
        "bifrost-health.json|http://localhost:8080/health"; do
        _url=${_h#*|}
        collect_cmd "health/${_h%%|*}" "$SRC_SECS" "GET $(printf '%s' "$_url" | sed 's|//[^/@]*@|//|')" 0 \
            curl -fsS --max-time 5 "$_url"
    done
    if [ -n "$CONT_ERR" ]; then
        skip health/containers.txt "$CONT_ERR"
    elif [ ! -s "$KEPT" ]; then
        skip health/containers.txt "no containers of this install"
    else
        # --format only: raw inspect output and container environments stay out.
        collect_cmd health/containers.txt "$SRC_SECS" "docker inspect --format" 0 sh -c \
            'for n; do docker inspect --format "{{.Name}} state={{.State.Status}} restarts={{.RestartCount}} created={{.Created}} started={{.State.StartedAt}} image={{.Config.Image}}" "$n" 2>&1; done' _ $(cat "$KEPT")
    fi
}

# collect_tree DEST_PREFIX DIR [find tests...]   every matching file under DIR, in place
collect_tree() {
    _pre=$1
    _root=$2
    shift 2
    if [ ! -d "$_root" ]; then
        skip "$_pre/" "$_root not found"
        return
    fi
    find "$_root" \( -type f -o -type l \) "$@" | sort >"$WORK/tree.txt"
    while IFS= read -r _f; do
        collect_file "$_pre/${_f#"$_root"/}" "$_f" 0 "$_root"
    done <"$WORK/tree.txt"
}

collect_logs() {
    case $MODE in
    native | compose)
        collect_tree logs/checkout "$CHECKOUT/logs"
        ;;
    desktop)
        if [ "$OS_KIND" = Darwin ] && [ -z "$STATE_ARG" ]; then _dl=$EFF_HOME/Library/Logs/Vigil; else _dl=$STATE_DIR/logs; fi
        collect_tree logs/desktop "$_dl" \( -name 'vigil-desktop.log*' -o \( -path '*/containers/*' -name 'vigil-*.log' \) \)
        ;;
    esac
    collect_state logs/state/vigil.log vigil.log
    if [ -n "$CONT_ERR" ]; then
        skip logs/docker/ "$CONT_ERR"
    else
        while IFS= read -r _n; do
            collect_cmd "logs/docker/$_n.log" "$LOG_SECS" "docker logs --since ${SINCE}d" 0 sh -c \
                'exec docker logs --timestamps --since "$1" "$2" 2>&1' _ "$((SINCE * 24))h" "$_n"
        done <"$KEPT"
    fi
    if [ ! -s "$KEPT" ] && [ -z "$CONT_ERR" ]; then
        skip logs/docker/ "no containers of this install"
    fi
}

# --- Helm --------------------------------------------------------------------

# Everything is read with the administrator's own kubectl and helm, from the
# release's namespace. Nothing runs inside the cluster beyond a port-forward.
HELM_HOST_WHY="Helm: the host is not the install"

# kube_list DEST SOURCE cmd...   cmd prints names; LIST is its output. On failure
# DEST is recorded as not collected and the status is 1.
LIST=
kube_list() {
    _ld=$1
    _ls=$2
    shift 2
    ITEM=$((ITEM + 1))
    _stem=$RAW/$ITEM
    LIST=$_stem.out
    run_limited 30 "$_stem" "$@"
    _why=$(failure_reason "$_stem" 2 30)
    [ -z "$_why" ] && return 0
    skip "$_ld" "$_why" "$_ls"
    return 1
}

# GET /api/health through a port-forward to the backend Service, on a local port
# kubectl picks. The forward is a child of this function's job, so the time limit
# and the exit traps take it down with everything else.
api_via_forward() { # service
    has curl || { echo "curl not found" >&2; return 1; }
    _pf=$WORK/port-forward.out
    : >"$_pf"
    kubectl -n "$HELM_NS" port-forward "svc/$1" :6987 >"$_pf" 2>&1 &
    _pid=$!
    _port=
    while :; do
        _port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9][0-9]*\) .*/\1/p' "$_pf" | head -n 1)
        [ -n "$_port" ] && break
        if ! kill -0 "$_pid" 2>/dev/null; then
            cat "$_pf" >&2
            return 1
        fi
        sleep 1
    done
    curl -fsS --noproxy '*' --max-time 5 "http://127.0.0.1:$_port/api/health"
    _rc=$?
    kill_tree "$_pid" KILL
    return $_rc
}

# Node names from the NODE column of `get pods -o wide`: the column is cut at its
# header's offsets, since a cell such as "1 (5m ago)" holds spaces.
pod_nodes() { # kubectl get pods args
    kubectl "$@" -o wide >"$WORK/pods-wide.txt" || return $?
    awk 'NR == 1 { s = index($0, "NODE"); e = index($0, "NOMINATED"); next }
        s { v = (e > s ? substr($0, s, e - s) : substr($0, s)); gsub(/^ +| +$/, "", v); if (v != "" && v != "<none>") print v }' \
        "$WORK/pods-wide.txt" | sort -u
}

tools_info() {
    kubectl version --client 2>&1
    helm version 2>&1
}

helm_configuration() {
    _ns=$1
    _sel=$2
    # Values first, so what they hold is known before anything else is stored.
    collect_secret_cmd configuration/helm-values.yaml "$SRC_SECS" "helm get values $HELM_REL" 2 \
        helm get values "$HELM_REL" -n "$_ns" -o yaml
    collect_secret_cmd configuration/helm-values-all.yaml "$SRC_SECS" "helm get values --all $HELM_REL" 2 \
        helm get values "$HELM_REL" -n "$_ns" --all -o yaml
    # Names and key names only; the template never prints a value.
    collect_cmd configuration/kubernetes-secrets.txt "$SRC_SECS" "kubectl get secrets, names and keys only" 2 \
        kubectl -n "$_ns" get secrets -o \
        'go-template={{range .items}}{{.metadata.name}} {{.type}}{{range $k, $v := .data}} {{$k}}{{end}}{{"\n"}}{{end}}'
    if kube_list configuration/configmaps/ "kubectl get configmaps" \
        kubectl -n "$_ns" get configmaps -l "$_sel" --no-headers -o custom-columns=NAME:.metadata.name; then
        cp "$LIST" "$WORK/configmaps.list"
        [ -s "$WORK/configmaps.list" ] || skip configuration/configmaps/ "no ConfigMaps of this release" "kubectl get configmaps"
        while IFS= read -r _cm; do
            case $_cm in '' | *[!A-Za-z0-9_.-]*) continue ;; esac
            collect_cmd "configuration/configmaps/$_cm.yaml" "$SRC_SECS" "kubectl get configmap $_cm -o yaml" 2 \
                kubectl -n "$_ns" get configmap "$_cm" -o yaml
        done <"$WORK/configmaps.list"
    fi
}

helm_health() {
    _ns=$1
    _sel=$2
    collect_cmd health/pods.txt "$SRC_SECS" "kubectl get pods -o wide" 2 kubectl -n "$_ns" get pods -l "$_sel" -o wide
    collect_cmd health/workloads.txt "$SRC_SECS" "kubectl get deploy,statefulset,job,hpa" 2 \
        kubectl -n "$_ns" get deploy,statefulset,job,hpa -l "$_sel"
    collect_cmd health/pods-describe.txt "$SRC_SECS" "kubectl describe pods" 2 kubectl -n "$_ns" describe pods -l "$_sel"
    for _f in daemon-health.json daemon-status.json webhook-health.json agent-serve-healthz.txt \
        agent-worker-healthz.txt bifrost-health.json; do
        skip "health/$_f" "Helm: only /api/health is read; see health/pods.txt"
    done
    if kube_list health/api.json "kubectl get service" \
        kubectl -n "$_ns" get service -l "$_sel,app.kubernetes.io/component=backend" --no-headers -o custom-columns=NAME:.metadata.name; then
        _svc=$(sed -n 1p "$LIST")
        case $_svc in
        '' | *[!A-Za-z0-9_.-]*) skip health/api.json "no backend Service in this release" "kubectl get service" ;;
        *)
            _api_item=$((ITEM + 1))
            collect_cmd health/api.json "$SRC_SECS" "kubectl port-forward svc/$_svc, GET /api/health" 2 api_via_forward "$_svc"
            health_version "$RAW/$_api_item.out"
            ;;
        esac
    fi
}

helm_logs() {
    _ns=$1
    # Lab pods are listed too, to be recorded as excluded.
    if ! kube_list logs/pods/ "kubectl get pods" kubectl -n "$_ns" get pods -l "app.kubernetes.io/instance=$HELM_REL" \
        --no-headers -o 'custom-columns=NAME:.metadata.name,COMPONENT:.metadata.labels.app\.kubernetes\.io/component,PHASE:.status.phase,INIT:.spec.initContainers[*].name,CONTAINERS:.spec.containers[*].name'; then
        return
    fi
    cp "$LIST" "$WORK/pods.list"
    if [ ! -s "$WORK/pods.list" ]; then
        skip logs/pods/ "no pods of this release" "kubectl get pods"
        return
    fi
    skip logs/pods/ "only pods that exist now can be read; a pod that was replaced or rescheduled needs the cluster's own log collection" "kubectl get pods"
    while read -r _pod _comp _phase _init _conts; do
        case $_pod in '' | *[!A-Za-z0-9_.-]*) continue ;; esac
        case $_comp in
        pgadmin | splunk)
            skip "logs/pods/$_pod/" "excluded: lab/demo component $_comp; state ${_phase:-unknown}" "kubectl get pods"
            continue
            ;;
        esac
        _oifs=$IFS
        IFS=,
        # shellcheck disable=SC2086
        set -- $_init $_conts
        IFS=$_oifs
        for _ctr in "$@"; do
            case $_ctr in '<none>' | '' | *[!A-Za-z0-9_.-]*) continue ;; esac
            collect_cmd "logs/pods/$_pod/$_ctr.log" "$LOG_SECS" "kubectl logs --since ${SINCE}d" 2 \
                kubectl -n "$_ns" logs "$_pod" -c "$_ctr" --timestamps --since "$((SINCE * 24))h"
            ABSENT_RE='previous terminated container'
            ABSENT_WHY="no previous container"
            collect_cmd "logs/pods/$_pod/$_ctr.previous.log" "$LOG_SECS" "kubectl logs --previous" 2 \
                kubectl -n "$_ns" logs "$_pod" -c "$_ctr" --previous --timestamps --since "$((SINCE * 24))h"
        done
    done <"$WORK/pods.list"
    # In-cluster Postgres and Redis show up as pods; their absence means external.
    for _x in postgres redis; do
        grep -qi "$_x" "$WORK/pods.list" ||
            skip "logs/pods/$_x/" "external, not applicable: no $_x pod in this release" "kubectl get pods"
    done
}

collect_helm() {
    if [ "$N_INSTALLS" != 1 ]; then
        for _p in configuration health logs; do skip "$_p/" "${HELM_WHY:-no Vigil install found}"; done
        return
    fi
    _sel="app.kubernetes.io/instance=$HELM_REL,app.kubernetes.io/component notin ($(echo "$HELM_LAB" | tr '|' ','))"
    helm_configuration "$HELM_NS" "$_sel"
    helm_health "$HELM_NS" "$_sel"
    helm_logs "$HELM_NS"
}

collect_helm_system() {
    if [ -n "$HELM_TOOL_WHY" ]; then
        skip system/tools.txt "$HELM_TOOL_WHY"
    else
        collect_cmd system/tools.txt "$SRC_SECS" "kubectl version --client; helm version" 0 tools_info
    fi
    if [ "$N_INSTALLS" = 1 ]; then
        collect_cmd system/nodes.txt "$SRC_SECS" "kubectl get pods -o wide, NODE column" 2 \
            pod_nodes -n "$HELM_NS" get pods -l "app.kubernetes.io/instance=$HELM_REL"
        collect_cmd system/events.txt "$SRC_SECS" "kubectl get events" 2 \
            kubectl -n "$HELM_NS" get events --sort-by=.lastTimestamp
    else
        for _f in nodes events; do skip "system/$_f.txt" "${HELM_WHY:-no Vigil install found}"; done
    fi
    for _f in timezone-sync processes processes-vigil disk journal syslog kernel macos-log; do
        skip "system/$_f.txt" "$HELM_HOST_WHY"
    done
}

# Medic's section is not a collect_cmd source: no tail cut, no redact.awk.
# A newline stays; any other byte outside printable ASCII, an empty stdout,
# or more than MEDIC_MAX bytes is malformed and nothing is kept.
MEDIC_STOPPED="Medic is not running; its history is still kept; rerun once Medic is running"
MEDIC_CMD="python -m services.medic section --since-days $SINCE"
MEDIC_SIZE=
MEDIC_SHA=

# Sets _lim. Returns 1 when the overall limit is already spent.
source_budget() {
    _left=$((TOTAL_SECS - ($(date +%s) - T0)))
    if [ "$_left" -le 0 ]; then
        return 1
    fi
    _lim=$SRC_SECS
    [ "$_lim" -gt "$_left" ] && _lim=$_left
    return 0
}

# Full stdout, not the newest SRC_MAX. Sets RC and _stem.
capture_full() { # secs cmd...
    _secs=$1
    shift
    ITEM=$((ITEM + 1))
    _stem=$RAW/$ITEM
    {
        ("$@" </dev/null >"$_stem.out" 2>"$_stem.err"; echo $? >"$_stem.st")
    } &
    supervise "$_secs" "$_stem" $!
}

medic_over_time() { skip "$_dest" "overall time limit of ${TOTAL_SECS} s reached" "$_src"; }

# Exit 0 and acceptable bytes: remember them. Anything else: not collected.
accept_medic() { # stem limit elev
    if [ "$RC" != 0 ]; then
        _why=$(failure_reason "$1" "$3" "$2")
        skip "$_dest" "$_why" "$_src"
        return
    fi
    _sz=$(wc -c <"$1.out" | tr -d ' ')
    _bad=$(tr -d '\012\040-\176' <"$1.out" | wc -c | tr -d ' ')
    if [ "${_sz:-0}" -eq 0 ] || [ "$_sz" -gt "$MEDIC_MAX" ] || [ "${_bad:-0}" -ne 0 ]; then
        skip "$_dest" "malformed" "$_src"
        return
    fi
    MEDIC_BYTES=$1.out
    MEDIC_SIZE=$_sz
    if has sha256sum; then
        MEDIC_SHA=$(sha256sum "$MEDIC_BYTES" | awk '{ print $1 }')
    elif has shasum; then
        MEDIC_SHA=$(shasum -a 256 "$MEDIC_BYTES" | awk '{ print $1 }')
    else
        MEDIC_SHA="unavailable (no sha256sum or shasum)"
    fi
    record "$_dest" collected "ok" "$_src" "$_sz" 0 0
}

# elev: see failure_reason. The command is Medic's section, already chosen.
run_medic() { # elev cmd...
    _elev=$1
    shift
    source_budget || { medic_over_time; return; }
    capture_full "$_lim" "$@"
    accept_medic "$_stem" "$_lim" "$_elev"
}

collect_medic_compose() {
    if ! has docker; then
        skip "$_dest" "docker not found" "$_src"
        return
    fi
    source_budget || { medic_over_time; return; }
    [ "$_lim" -gt 20 ] && _lim=20
    capture_full "$_lim" docker inspect -f '{{.State.Running}}' deeptempo-medic
    if [ "$RC" != 0 ]; then
        if grep -qiE 'no such (object|container)' "$_stem.err" "$_stem.out" 2>/dev/null; then
            skip "$_dest" "$MEDIC_STOPPED" "$_src"
        else
            _why=$(failure_reason "$_stem" 0 "$_lim")
            skip "$_dest" "$_why" "$_src"
        fi
        return
    fi
    _run=$(tr -d '[:space:]' <"$_stem.out")
    if [ "$_run" != true ]; then
        skip "$_dest" "$MEDIC_STOPPED" "$_src"
        return
    fi
    run_medic 0 docker exec deeptempo-medic python -m services.medic section --since-days "$SINCE"
}

collect_medic_helm() {
    if [ -n "$HELM_WHY" ]; then
        skip "$_dest" "$HELM_WHY" "$_src"
        return
    fi
    if [ "$N_INSTALLS" != 1 ] || [ -z "$HELM_NS" ] || [ -z "$HELM_REL" ]; then
        skip "$_dest" "$MEDIC_STOPPED" "$_src"
        return
    fi
    source_budget || { medic_over_time; return; }
    _sel="app.kubernetes.io/component=medic,app.kubernetes.io/instance=$HELM_REL"
    _tpl=$WORK/medic-pod.tpl
    printf '%s\n' '{{range .items}}{{printf "%s\t%s\t" .metadata.name .status.phase}}{{range .status.conditions}}{{if eq .type "Ready"}}{{.status}}{{end}}{{end}}{{printf "\n"}}{{end}}' >"$_tpl"
    capture_full "$_lim" kubectl -n "$HELM_NS" get pods -l "$_sel" -o "go-template-file=$_tpl"
    if [ "$RC" != 0 ]; then
        _why=$(failure_reason "$_stem" 2 "$_lim")
        skip "$_dest" "$_why" "$_src"
        return
    fi
    _n=$(awk -F '\t' '$2 == "Running" && $3 == "True" { c++ } END { print c + 0 }' "$_stem.out")
    if [ "$_n" -eq 0 ]; then
        skip "$_dest" "$MEDIC_STOPPED" "$_src"
        return
    fi
    if [ "$_n" -ne 1 ]; then
        skip "$_dest" "more than one Running and Ready Medic pod" "$_src"
        return
    fi
    _pod=$(awk -F '\t' '$2 == "Running" && $3 == "True" { print $1; exit }' "$_stem.out")
    case $_pod in
    '' | *[!A-Za-z0-9.-]*)
        skip "$_dest" "Medic pod name is not usable" "$_src"
        return
        ;;
    esac
    run_medic 2 kubectl -n "$HELM_NS" exec "$_pod" -c medic -- python -m services.medic section --since-days "$SINCE"
}

collect_medic_host() {
    # Already root: do not go through the medic-loop sudo rule. Not root: the
    # script does not run sudo for this.
    if ! has id || [ "$(id -u 2>/dev/null)" != 0 ]; then
        skip "$_dest" "needs elevation" "$_src"
        return
    fi
    _rt=${VIGIL_MEDIC_HOST_RUNTIME:-/opt/vigil-medic}
    if [ -n "${VIGIL_MEDIC_DATA_DIR:-}" ]; then
        _data=$VIGIL_MEDIC_DATA_DIR
    elif [ "$OS_KIND" = Darwin ]; then
        _data="/Library/Application Support/vigil-medic"
    else
        _data=/var/lib/vigil-medic
    fi
    run_medic 0 sh -c 'cd / && exec sudo -n -u vigil-medic -- env -i PATH=/usr/bin:/bin HOME="$1" LANG=C.UTF-8 PYTHONPATH="$2" PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 VIGIL_MEDIC_DATA_DIR="$1" nice -n 10 "$3" -m services.medic section --since-days "$4"' _ "$_data" "$_rt/app" "$_rt/venv/bin/python" "$SINCE"
}

collect_medic() {
    _dest=medic/section.json
    _src=$MEDIC_CMD
    source_budget || { medic_over_time; return; }
    # Desktop has no Medic. --mode desktop stays that way even when no
    # Desktop install was found and the bundle is host-only.
    if [ "$HELM_REQ" = 1 ]; then
        collect_medic_helm
    elif [ "$MODE" = desktop ] || [ "$MODE_ARG" = desktop ]; then
        skip "$_dest" "not installed" "$_src"
    elif [ "$MODE" = compose ]; then
        collect_medic_compose
    else
        collect_medic_host
    fi
}

section 2/6 "collecting configuration, health and logs"
[ "$MEDIC" = 1 ] && collect_medic
if [ "$HELM_REQ" = 1 ]; then
    collect_helm
elif [ "$N_INSTALLS" = 1 ]; then
    list_containers
    find_compose_files
    resolve_state_mount
    collect_configuration
    collect_health
    collect_logs
    while IFS='	' read -r _n _s; do
        skip "logs/docker/$_n.log" "excluded: lab/demo container; state $_s" "docker ps -a"
    done <"$EXCLUDED"
else
    for _p in configuration health logs; do skip "$_p/" "no Vigil install found"; done
fi

# --- system ------------------------------------------------------------------

section 3/6 "host, clock and processes"
collect_cmd system/host.txt "$SRC_SECS" "hostname; uname -a" 0 sh -c 'hostname; uname -a'
collect_cmd system/clock.txt "$SRC_SECS" "date" 0 sh -c 'date -u; date; date +%Z'
if [ "$HELM_REQ" = 1 ]; then
    : # skipped with the other host-level files, below
elif has timedatectl; then
    collect_cmd system/timezone-sync.txt "$SRC_SECS" "timedatectl" 0 timedatectl
elif has systemsetup; then
    collect_cmd system/timezone-sync.txt "$SRC_SECS" "systemsetup" 0 sh -c 'systemsetup -gettimezone; systemsetup -getusingnetworktime'
else
    skip system/timezone-sync.txt "neither timedatectl nor systemsetup found"
fi
if [ "$HELM_REQ" = 0 ]; then
    collect_cmd system/processes.txt "$SRC_SECS" "ps -ef" 0 ps -ef
    collect_cmd system/processes-vigil.txt "$SRC_SECS" "ps -ef, Vigil entries" 0 \
        sh -c "ps -ef | awk 'NR == 1 || /[v]igil|[d]eeptempo/'"
fi

section 4/6 "disk space and OS release"
collect_disk() {
    # One df per location, each headed by the path it describes: a single
    # df over all of them prints no path column, so on a one-filesystem
    # host the rows are identical and cannot be told apart.
    set --
    for _d in "$STATE_DIR" "$OUTDIR" "$TMP_PARENT"; do
        [ -d "$_d" ] && set -- "$@" "$_d"
    done
    if [ -n "$CHECKOUT" ]; then
        for _d in "$CHECKOUT/logs" "$CHECKOUT/data"; do
            [ -d "$_d" ] && set -- "$@" "$_d"
        done
    fi
    collect_cmd system/disk.txt "$SRC_SECS" "df -Pk, Vigil write locations" 0 sh -c \
        'for d; do echo "$d"; df -Pk "$d"; done' _ "$@"
}
[ "$HELM_REQ" = 0 ] && collect_disk
if [ -r "$FS_ROOT/etc/os-release" ] || [ -L "$FS_ROOT/etc/os-release" ]; then
    collect_file system/os-release.txt "$FS_ROOT/etc/os-release" 0 "$FS_ROOT/etc" "$FS_ROOT/usr/lib"
elif has sw_vers; then
    collect_cmd system/os-release.txt "$SRC_SECS" "sw_vers" 0 sw_vers
else
    skip system/os-release.txt "no /etc/os-release and no sw_vers"
fi

section 5/6 "system logs"
if [ "$HELM_REQ" = 1 ]; then
    collect_helm_system
elif [ "$OS_KIND" = Darwin ]; then
    _last=24h
    [ "$SINCE_SET" = 1 ] && _last=${SINCE}d
    collect_cmd system/macos-log.txt "$LOG_SECS" "log show --last $_last, Docker and Vigil entries" 1 \
        log show --style compact --last "$_last" --predicate \
        'process CONTAINS[c] "docker" OR process CONTAINS[c] "vigil" OR eventMessage CONTAINS[c] "docker" OR eventMessage CONTAINS[c] "vigil"'
    for _f in journal syslog kernel; do skip "system/$_f.txt" "Linux only"; done
else
    collect_cmd system/journal.txt "$LOG_SECS" "journalctl --since '$SINCE days ago'" 1 \
        journalctl --no-pager --since "$SINCE days ago"
    _sys=
    for _f in /var/log/syslog /var/log/messages; do
        [ -e "$FS_ROOT$_f" ] || [ -L "$FS_ROOT$_f" ] && { _sys=$FS_ROOT$_f; break; }
    done
    if [ -n "$_sys" ]; then
        collect_file system/syslog.txt "$_sys" 1 "$FS_ROOT/var/log"
    else
        skip system/syslog.txt "no /var/log/syslog or /var/log/messages"
    fi
    collect_cmd system/kernel.txt "$LOG_SECS" "dmesg" 1 dmesg
    skip system/macos-log.txt "macOS only"
fi

# --- manifest and summary ----------------------------------------------------

section 6/6 "writing the manifest and summary"
M_VERSION=$VERSION M_CREATED=$CREATED M_MODE=$MODE M_OS=$HOST_OS M_NOTE=$INSTALL_NOTE \
    M_HEALTH=$HEALTH_VERSION M_LOOKED=$LOOKED M_FOUND=$N_INSTALLS \
    awk -F '\t' '
    function q(s) { gsub(/[^ -~]/, "?", s); gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s); return "\"" s "\"" }
    BEGIN {
        printf "{\n  \"format_version\": 1,\n  \"support_version\": %s,\n  \"created_utc\": %s,\n", q(ENVIRON["M_VERSION"]), q(ENVIRON["M_CREATED"])
        printf "  \"mode\": %s,\n  \"host_os\": %s,\n", q(ENVIRON["M_MODE"]), q(ENVIRON["M_OS"])
        printf "  \"install\": {\"found\": %s, \"description\": %s, \"api_version\": ", (ENVIRON["M_FOUND"] > 0 ? "true" : "false"), q(ENVIRON["M_NOTE"])
        printf "%s},\n  \"looked\": [", (ENVIRON["M_HEALTH"] == "" ? "null" : q(ENVIRON["M_HEALTH"]))
        sep = "\n    "
        while ((getline l < ENVIRON["M_LOOKED"]) > 0) { printf "%s%s", sep, q(l); sep = ",\n    " }
        printf "\n  ],\n  \"entries\": ["
        sep = "\n    "
    }
    {
        printf "%s{\"path\": %s, \"state\": %s, \"reason\": %s, \"source\": %s", sep, q($1), q($2), q($3), q($4)
        if ($2 == "collected") {
            printf ", \"bytes\": %d, \"redactions\": %d", $5, $7
            if ($6 > 0) printf ", \"bytes_cut\": %d", $6
        }
        printf "}"
        sep = ",\n    "
    }
    END { printf "\n  ]\n}\n" }' "$ITEMS" >"$STAGE/manifest.json" || die "cannot write manifest.json"

{
    echo "Vigil support bundle"
    printf 'Version:  %s\nMode:     %s (%s)\nHost OS:  %s\nCreated:  %s (UTC)\n' \
        "$VERSION" "$MODE" "$INSTALL_NOTE" "$HOST_OS" "$CREATED"
    if [ -n "$HEALTH_VERSION" ] && [ "$HEALTH_VERSION" != "$VERSION" ]; then
        printf 'Version mismatch: this tool is %s, /api/health reports %s\n' "$VERSION" "$HEALTH_VERSION"
    fi
    echo
    # never-included entries are existence-only by design, not failures
    awk -F '\t' '$2 == "collected" { next }
        index($3, "never included;") == 1 { v++; vl = vl "  " $1 ": " $3 "\n"; next }
        { n++; l = l "  " $1 ": " $3 "\n" }
        END { printf "Not collected (%d)\n%s", n, l
            if (v) printf "\nNever included (existence only)\n%s", vl }' "$ITEMS"
    echo
    if [ "$MODE" != helm ] && [ "$N_INSTALLS" = 1 ]; then
        echo "Container logs: logs/docker/ reaches back to each container's creation (see created= in health/containers.txt). A container recreated by hand (docker compose up -d after an image change, say) starts its log afresh. The snapshots Vigil saves before its own teardowns are under logs/checkout/containers/ (Native, Compose) or logs/desktop/containers/ (Desktop). Vigil's own services also log to logs/state/vigil.log, which lives in the State Directory volume and survives a recreate."
        echo
    fi
    awk -F '\t' '$2 == "collected" { t += $7; if ($7 > 0) { l = l "  " $1 ": " $7 "\n"; k++ } }
        END { printf "Redactions: %d in %d files (other files: none)\n%s", t, k, l }' "$ITEMS"
    echo
    echo "Credentials in free log text that match no known format cannot be guaranteed caught."
    echo
    echo "$NOTICE"
} >"$STAGE/SUMMARY.txt" || die "cannot write SUMMARY.txt"

# --- pack --------------------------------------------------------------------

# A numeric suffix keeps concurrent runs from overwriting each other.
_n=0
FINAL=$OUTDIR/$NAME.tar.gz
until (
    set -C
    : >"$FINAL"
) 2>/dev/null; do
    _n=$((_n + 1))
    [ "$_n" -le 99 ] || die "cannot reserve a file name in $OUTDIR"
    FINAL=$OUTDIR/$NAME-$_n.tar.gz
done
RESERVED=$FINAL
# The side file takes this reserved name, including its numeric suffix.
# It is removed with the archive unless the tar is kept.
if [ -n "$MEDIC_BYTES" ]; then
    _side=${FINAL%.tar.gz}.medic.json
    mkdir -p "$STAGE/medic" || die "cannot write the Medic section; nothing written"
    cp "$MEDIC_BYTES" "$STAGE/medic/section.json" || die "cannot write the Medic section; nothing written"
    chmod 600 "$STAGE/medic/section.json"
    _existed=0
    [ -e "$_side" ] && _existed=1
    # noclobber's own "File exists" line is not the reason we print.
    if (set -C; cat "$MEDIC_BYTES" >"$_side") 2>/dev/null; then
        MEDIC_SIDE=$_side
        chmod 600 "$MEDIC_SIDE" || die "cannot write the Medic section; nothing written"
    else
        [ "$_existed" = 0 ] && [ -e "$_side" ] && MEDIC_SIDE=$_side
        die "cannot write the Medic section; nothing written"
    fi
fi
COPYFILE_DISABLE=1 tar -czf "$FINAL" -C "$WORK/bundle" "$NAME" || die "tar failed; nothing written"
chmod 600 "$FINAL"
KEEP=1
# Run with sudo, the bundle belongs to the invoking user, not root: hand it
# over, so they can read, review and attach the file they were told to make.
# The Medic side file gets the same hand-off.
if [ "$SUDO_FIRED" = 1 ]; then
    _owned=0
    if [ -n "${SUDO_UID:-}" ] && [ -n "${SUDO_GID:-}" ]; then
        chown "$SUDO_UID:$SUDO_GID" "$FINAL" 2>/dev/null && _owned=1
    fi
    [ "$_owned" = 1 ] || printf 'Note: the bundle is owned by root, not the invoking user: %s\n' "$FINAL"
    if [ -n "$MEDIC_SIDE" ]; then
        _sowned=0
        if [ -n "${SUDO_UID:-}" ] && [ -n "${SUDO_GID:-}" ]; then
            chown "$SUDO_UID:$SUDO_GID" "$MEDIC_SIDE" 2>/dev/null && _sowned=1
        fi
        [ "$_sowned" = 1 ] || printf 'Note: the Medic section is owned by root, not the invoking user: %s\n' "$MEDIC_SIDE"
    fi
fi

SIZE=$(wc -c <"$FINAL" | tr -d ' ')
if has sha256sum; then
    SUM=$(sha256sum "$FINAL" | awk '{ print $1 }')
elif has shasum; then
    SUM=$(shasum -a 256 "$FINAL" | awk '{ print $1 }')
else
    SUM="unavailable (no sha256sum or shasum)"
fi

if [ -n "$MEDIC_SIDE" ]; then
    echo
    echo "Medic section (for a public report)"
    printf 'Path:    %s\n' "$MEDIC_SIDE"
    printf 'Window:  %s days (--since)\n' "$SINCE"
    printf 'Size:    %s bytes\n' "$MEDIC_SIZE"
    printf 'SHA-256: %s\n' "$MEDIC_SHA"
    echo "The incident count and field names are the file header."
fi
echo
echo "$NOTICE"
echo
printf 'Bundle:  %s\nSize:    %s bytes\nSHA-256: %s\n' "$FINAL" "$SIZE" "$SUM"
if awk -F '\t' '$2 != "collected" && index($3, "never included;") != 1 { f = 1 } END { exit !f }' "$ITEMS"; then
    echo
    echo "Not collected:"
    awk -F '\t' '$2 != "collected" && index($3, "never included;") != 1 { print "  " $1 ": " $3 }' "$ITEMS"
    if awk -F '\t' '$3 == "needs elevation" { f = 1 } END { exit !f }' "$ITEMS"; then
        echo "Run with sudo to include the items marked \"needs elevation\"."
    fi
    if awk -F '\t' '$2 != "collected" && $3 ~ /^needs elevation: / { f = 1 } END { exit !f }' "$ITEMS"; then
        echo "Cluster permissions are missing for the items marked \"needs elevation\"; each reason names the permission the cluster refused."
    fi
fi
if awk -F '\t' 'index($3, "never included;") == 1 { f = 1 } END { exit !f }' "$ITEMS"; then
    echo
    echo "Never included (existence only):"
    awk -F '\t' 'index($3, "never included;") == 1 { print "  " $1 ": " $3 }' "$ITEMS"
fi
exit 0
