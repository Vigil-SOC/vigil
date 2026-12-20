#!/usr/bin/env bash
# scripts/egress-check.sh — the nightly "no route out" run (#5146, epic #5139 decision 14).
#
#   scripts/egress-check.sh fetch      network on: the latest beta by the digests in its
#                                      signed vigil-release list, its source tree, the model
#   scripts/egress-check.sh up         cut the route, bring the stack up as shipped
#   scripts/egress-check.sh exercise   first-run setup, sign-in, Install Readiness, a chat, a hunt
#   scripts/egress-check.sh report     every destination something tried; exit 1 if any
#   scripts/egress-check.sh logs DIR   every container's log, into DIR
#   scripts/egress-check.sh down       remove the stack (a local re-run)
#
# The stack is the default Compose set plus the daemon and medic profiles, from the
# beta's own source tree, the way README's "Run released images" starts it. An
# override (written here, never shipped) makes every network `internal: true`, so
# nothing has a route off its bridge, and adds three things of the harness's:
#   egress-sentry   dnsmasq on every network, the `dns:` of every service. Docker's
#                   resolver answers stack names itself and forwards any other name
#                   here, where it is logged and answered NXDOMAIN.
#   egress-capture  tcpdump on the host's side of every bridge: any packet from the
#                   stack to an address that is not a stack container (the host's
#                   own bridge address included).
#   ollama          the model server, on the cut network, its model pulled before the cut.
# extra_hosts is cleared, so a dial to host.docker.internal is a logged lookup too.
# A connection to a literal outside IP fails with no route before any packet exists,
# so it is not seen; every outside name is.
# Every service gets a fixed address, so the report names whoever tried, even a
# container that has since restarted. Both logs are checked each run with a canary
# (a throwaway container on the cut network, before the stack starts); a log that
# did not see its canary fails the run. No destination is tolerated.
#
# Env: WORK (default /tmp/egress-check), BETA (default: the version
#      ghcr.io/vigil-soc/vigil-backend:beta carries), MODEL (default qwen2.5:1.5b,
#      scripts/local_model.sh's), BIFROST_LOCAL_SHEETS (passed through to Compose).
# Needs: docker (compose >= 2.24), cosign, jq, python3, openssl.
set -euo pipefail

WORK=${WORK:-/tmp/egress-check}
SRC=$WORK/src
MODEL=${MODEL:-qwen2.5:1.5b}
REG=ghcr.io/vigil-soc
# Betas are signed by beta.yml on main (SECURITY.md).
SIGNER=https://github.com/Vigil-SOC/vigil/.github/workflows/beta.yml@refs/heads/main
SENTRY_IMAGE=vigil-egress-sentry:local
# CPU-only Ollama, 47 MB (ollama/ollama is 3.5 GB of GPU libraries).
OLLAMA_IMAGE=alpine/ollama:0.40.25@sha256:7de3b6f4ff618a6002504219c42baa6155ea774793635577b77daf31f76a294a
OLLAMA_VOLUME=vigil-egress-ollama
CANARY=egress-canary.invalid
CANARY_PORT=9
# One /24 per network; the sentry sits at .250, above the range Docker hands out.
SUBNET_BASE=10.213
mkdir -p "$WORK"

log() { echo "--- $*" >&2; }
die() { echo "::error::$*" >&2; exit 1; }

# The beta's environment for every compose call: its secrets dirs, images and switches.
stack_env() {
    export VIGIL_DIR=$WORK/state VIGIL_MEDIC_SECRETS_DIR=$WORK/medic-secrets
    export VIGIL_MEDIC_COMPOSE_OVERRIDE=$WORK/egress.yml OLLAMA_URL=http://ollama:11434
    set -a
    # shellcheck source=/dev/null
    . "$WORK/images.env"
    set +a
    # shellcheck source=/dev/null
    source "$SRC/scripts/lib.sh"
    load_env
    # Exported after .env, so .env's own lines (all shipped commented out) can't undo them.
    export OLLAMA_URL=http://ollama:11434
    # The stack as env.example ships it: a key in the caller's shell turns a provider on.
    unset ANTHROPIC_API_KEY CLAUDE_API_KEY OPENAI_API_KEY GEMINI_API_KEY
    if [ -n "${BIFROST_LOCAL_SHEETS:-}" ]; then export BIFROST_LOCAL_SHEETS; else unset BIFROST_LOCAL_SHEETS; fi
}
dcx() { dc --profile daemon --profile medic "$@"; }

# README's released-images path: Vigil's secrets, then Medic's (which also puts
# Medic's overlay on every dc call). Both keep what they minted before.
secrets() {
    (cd "$SRC" && ./start.sh secrets > /dev/null && scripts/medic/enable-compose.sh --secrets-only > /dev/null)
    export JWT_SECRET_KEY REDIS_PASSWORD POSTGRES_PASSWORD POSTGRES_APP_PASSWORD POSTGRES_AGENT_PASSWORD
    JWT_SECRET_KEY=$(cat "$VIGIL_DIR/jwt_secret")
    REDIS_PASSWORD=$(cat "$VIGIL_DIR/redis_password")
    POSTGRES_PASSWORD=$(cat "$VIGIL_DIR/postgres_password")
    POSTGRES_APP_PASSWORD=$(cat "$VIGIL_DIR/postgres_app_password")
    POSTGRES_AGENT_PASSWORD=$(cat "$VIGIL_DIR/postgres_agent_password")
}

# ---------------------------------------------------------------------------
fetch() {
    local version digest c
    version=${BETA:-$(docker buildx imagetools inspect "$REG/vigil-backend:beta" --format '{{json .Image}}' \
        | jq -r 'map(.config.Labels["org.opencontainers.image.version"])[0] // empty')}
    [ -n "$version" ] || die "no beta version found on $REG/vigil-backend:beta"
    digest=$(docker buildx imagetools inspect "$REG/vigil-release:$version" --format '{{json .Manifest}}' | jq -r .digest)
    log "beta $version, vigil-release@$digest"
    cosign verify --certificate-identity "$SIGNER" \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com \
        "$REG/vigil-release@$digest" > /dev/null || die "vigil-release:$version is not signed by beta.yml"
    docker pull -q "$REG/vigil-release@$digest" > /dev/null
    c=$(docker create "$REG/vigil-release@$digest" none)
    rm -rf "$SRC" && mkdir -p "$SRC"
    docker cp -q "$c:/list.json" "$WORK/list.json"
    docker cp -q "$c:/vigil-$version-source.tar.gz" "$WORK/source.tar.gz"
    docker rm "$c" > /dev/null
    tar -xzf "$WORK/source.tar.gz" -C "$SRC" --strip-components=1
    echo "$version" > "$WORK/version"

    # Every Compose image, by the reference the list gives it, and the variable it goes in.
    : > "$WORK/images.env"
    while read -r ref name; do
        docker pull -q "$ref" > /dev/null
        case "$name" in
            "$REG"/vigil-*) var=$(basename "${name%%:*}" | tr 'a-z-' 'A-Z_') ;;
            postgres:19-*) var=VIGIL_POSTGRES ;;
            redis:*) var=VIGIL_REDIS ;;
            maximhq/bifrost:*) var=VIGIL_BIFROST ;;
            *) continue ;;  # pinned in the Compose file itself (postgres-export's 16)
        esac
        echo "${var}_IMAGE=$ref" >> "$WORK/images.env"
    done < <(jq -r '.images[] | select(.sources | index("compose")) | "\(.ref) \(.name)"' "$WORK/list.json")
    cat "$WORK/images.env" >&2

    # The harness's own two images, and the model in its volume.
    docker build -q -t "$SENTRY_IMAGE" - > /dev/null <<'EOF'
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache dnsmasq tcpdump curl
EOF
    docker pull -q "$OLLAMA_IMAGE" > /dev/null
    docker rm -f egress-model-pull > /dev/null 2>&1 || true
    docker run -d --name egress-model-pull -v "$OLLAMA_VOLUME:/root/.ollama" "$OLLAMA_IMAGE" > /dev/null
    for _ in $(seq 30); do docker exec egress-model-pull ollama list > /dev/null 2>&1 && break; sleep 1; done
    docker exec egress-model-pull ollama pull "$MODEL" > /dev/null 2>&1 || die "could not pull $MODEL"
    docker rm -f egress-model-pull > /dev/null

    # Every image the stack names must be here now: after the cut nothing can be pulled.
    stack_env
    secrets
    write_override
    local missing=0 img
    for img in $(dcx config --images); do
        docker image inspect "$img" > /dev/null 2>&1 || { echo "::error::not on this host: $img" >&2; missing=1; }
    done
    [ "$missing" = 0 ] || die "the release list does not cover every image the stack runs"
}

# The override that cuts the route. Rendered from the stack's own config, so every
# service of the three profiles gets the sentry as its resolver.
write_override() {
    local cfg=$WORK/config.json
    # Without the override: it is what is being written.
    VIGIL_MEDIC_COMPOSE_OVERRIDE= dcx config --format json > "$cfg"
    # Names inside the stack, every profile's: Docker forwards one whose container
    # is not up yet (or whose profile is off), and it is no call out.
    VIGIL_MEDIC_COMPOSE_OVERRIDE= dc --profile '*' config --format json 2> /dev/null \
        | jq '[.services | to_entries[] | .key, .value.container_name, (.value.networks // {} | .[]? | .aliases[]?)]
              | map(select(.)) + ["ollama", "egress-ollama", "egress-sentry"] | unique' > "$WORK/stack-names.json"
    python3 -I - "$cfg" "$WORK" "$SUBNET_BASE" "$SENTRY_IMAGE" "$OLLAMA_IMAGE" "$OLLAMA_VOLUME" <<'PY'
import json, sys
cfg_path, work, base, sentry, ollama, volume = sys.argv[1:]
cfg = json.load(open(cfg_path))
nets = sorted(cfg["networks"], key=lambda n: (n != "deeptempo-network", n))
sub = {n: f"{base}.{i + 1}" for i, n in enumerate(nets)}
# Fixed addresses from .130 up, clear of Docker's own range (.0/25); harness at .250+.
addr, nxt = {}, {n: 130 for n in nets}
def at(name, n, host=None):
    if host is None:
        host, nxt[n] = nxt[n], nxt[n] + 1
    addr[f"{sub[n]}.{host}"] = name
    return f"      {n}: {{ipv4_address: {sub[n]}.{host}}}"
L = ["# Written by scripts/egress-check.sh: no route out, every lookup logged.", "services:"]
for name, svc in sorted(cfg["services"].items()):
    on = sorted(svc.get("networks") or {}, key=nets.index)
    if not on:  # network_mode: none
        continue
    L += [f"  {name}:", f"    dns: [{sub[on[0]]}.250]", "    extra_hosts: !reset []", "    networks:"]
    L += [at(svc.get("container_name") or name, n) for n in on]
L += [
    "  egress-sentry:",
    f"    image: {sentry}",
    "    container_name: egress-sentry",
    "    command: [dnsmasq, -k, --log-queries, --log-facility=-, --no-resolv, --no-hosts, --address=/#/]",
    "    networks:",
]
L += [at("egress-sentry", n, 250) for n in nets]
L += [
    "  ollama:",
    f"    image: {ollama}",
    "    container_name: egress-ollama",
    "    command: [serve]",
    "    environment: {OLLAMA_NO_CLOUD: '1'}  # else it looks up ollama.com",
    f"    dns: [{sub['deeptempo-network']}.250]",
    "    volumes: [ollama:/root/.ollama]",
    "    networks:",
    at("egress-ollama", "deeptempo-network"),
    "volumes:",
    f"  ollama: {{external: true, name: {volume}}}",
    "networks:",
]
for n in nets:
    L += [f"  {n}:", "    internal: true", "    ipam:", "      config:",
          f"        - {{subnet: {sub[n]}.0/24, ip_range: {sub[n]}.0/25}}"]
addr[f"{sub['deeptempo-network']}.251"] = "egress-canary"
open(f"{work}/egress.yml", "w").write("\n".join(L) + "\n")
json.dump(addr, open(f"{work}/addresses.json", "w"), indent=1)
PY
}

# ---------------------------------------------------------------------------
up() {
    stack_env
    secrets
    write_override

    # The resolver first: it creates every network, and nothing may start before it.
    dcx up -d --no-build egress-sentry
    start_capture
    # enable-compose.sh brings the backend up (and what it needs), mints the
    # gateway's token, hands Medic's files to their readers and starts Medic.
    dcx up -d --no-build ollama
    "$SRC/scripts/medic/enable-compose.sh"
    dcx up -d --no-build
    wait_healthy
}

start_capture() {
    local filter="" ifs="" n id br gw local_net
    local_net="$SUBNET_BASE.0.0/16"
    for n in $(jq -r '.networks[].name' "$WORK/config.json"); do
        id=$(docker network inspect -f '{{.Id}}' "$n")
        br=$(docker network inspect -f '{{index .Options "com.docker.network.bridge.name"}}' "$n")
        ifs+=" ${br:-br-${id:0:12}}"
        # The host's own address on the bridge (none where Medic's networks inhibit it).
        gw=$(docker network inspect -f '{{range .IPAM.Config}}{{.Gateway}}{{end}}' "$n")
        [[ $gw =~ ^[0-9.]+$ ]] || gw=""  # unset prints as "invalid IP"
        [ -z "$gw" ] || filter+=" or dst host $gw"
        case "$n" in *deeptempo-network) echo "$gw" > "$WORK/canary-gateway" ;; esac
    done
    docker rm -f egress-capture > /dev/null 2>&1 || true
    # One tcpdump per bridge: from a stack address to anything not a stack container.
    docker run -d --name egress-capture --network host --cap-add NET_RAW --cap-add NET_ADMIN \
        --entrypoint sh "$SENTRY_IMAGE" -c "
        for i in $ifs; do
          tcpdump -l -n -i \$i 'ip and src net $local_net and (not dst net $local_net$filter) and not ip multicast and not ip broadcast' &
        done; wait" > /dev/null
    sleep 2
    docker logs egress-capture 2>&1 | grep -q 'listening on' || die "the capture did not start: $(docker logs egress-capture 2>&1 | tail -5)"
    # The canary: a lookup forwarded the way every service's is, and a packet to the host.
    docker run --rm --network "$(jq -r '.networks["deeptempo-network"].name' "$WORK/config.json")" \
        --ip "$SUBNET_BASE.1.251" --dns "$SUBNET_BASE.1.250" "$SENTRY_IMAGE" \
        sh -c "nslookup $CANARY > /dev/null 2>&1; nc -w 2 $(cat "$WORK/canary-gateway") $CANARY_PORT < /dev/null; true"
}

wait_healthy() {
    local deadline=$(( $(date +%s) + 900 )) bad c s
    while :; do
        bad=""
        for c in $(dcx ps -a --format '{{.Name}}'); do
            s=$(docker inspect -f '{{.State.Status}}/{{if .State.Health}}{{.State.Health.Status}}{{end}}/{{.State.ExitCode}}' "$c")
            case "$s" in
                running/healthy/*|running//*|exited//0|exited/*/0) ;;
                *) bad+=" $c($s)" ;;
            esac
        done
        [ -z "$bad" ] && { log "every container up"; return 0; }
        (( $(date +%s) < deadline )) || die "not up after 15 minutes:$bad"
        sleep 10
    done
}

# ---------------------------------------------------------------------------
API=http://backend:6987
TOKEN=
call() { # OUT METHOD PATH [JSON]: status on stdout, body in OUT. From inside the network.
    local auth=() out
    [ -z "$TOKEN" ] || auth=(-H "Authorization: Bearer $TOKEN")
    out=$(docker exec egress-sentry curl -sS --max-time "${CALL_SECONDS:-60}" -w '\n%{http_code}' -X "$2" "$API$3" "${auth[@]}" \
        -H 'Content-Type: application/json' -H 'X-CSRF-Token: egress' -H 'Cookie: csrf_token=egress' ${4:+-d "$4"}) || true
    printf '%s' "${out%$'\n'*}" > "$1"
    echo "${out##*$'\n'}"
}
expect() { # STATUS WANTED WHAT OUT
    [[ $1 =~ ^$2$ ]] || { echo "::error::$3: HTTP $1" >&2; head -c 2000 "$4" >&2; echo >&2; exit 1; }
}

exercise() {
    stack_env
    local b=$WORK/body.json code pass name totp run status deadline

    # The model, as local_model.sh makes it routable: Bifrost rechecks Ollama on a
    # restart, then the backend mirrors Bifrost's catalogue into its own.
    name=$(docker exec egress-ollama ollama list | awk -v m="$MODEL" 'NR > 1 && ($1 == m || $1 == m ":latest") {print $1; exit}')
    [ -n "$name" ] || die "$MODEL is not in the model volume"
    local pw ok=0
    pw=$(docker exec deeptempo-bifrost printenv BIFROST_ADMIN_PASSWORD)
    key_status() {
        docker exec egress-sentry curl -sf --max-time 5 -u "vigil:$pw" http://bifrost:8080/api/providers/ollama/keys \
            | jq -r '(.keys // [])[0].status // empty'
    }
    if [ "$(key_status || true)" != success ]; then
        docker restart deeptempo-bifrost > /dev/null
        for _ in $(seq 60); do [ "$(key_status 2> /dev/null || true)" = success ] && { ok=1; break; }; sleep 2; done
        [ "$ok" = 1 ] || die "Bifrost did not mark the ollama key routable"
    fi
    docker exec deeptempo-backend python -c '
import sys
from core.llm.bifrost.admin import sync_after_ollama_start
from core.storage.connection import get_db_manager
from core.storage.models import LLMProviderConfig
r = sync_after_ollama_start()
if not r.get("bifrost_synced"): sys.exit(f"sync did not finish: {r}")
db = get_db_manager()
if db._engine is None: db.initialize()
with db.session_scope() as s:
    row = s.get(LLMProviderConfig, "bifrost-ollama")
    if row is None or not row.is_active: sys.exit("no active bifrost-ollama provider")
'
    log "model $name routable"

    # First-run setup, sign-in, MFA, as use-case-check-nightly.yml does it.
    code=$(docker logs deeptempo-backend 2>&1 | grep -o 'First-run setup code: [0-9a-f]*' | head -1 | awk '{print $NF}')
    [ -n "$code" ] || die "no setup code in the backend log"
    pass="Aa1!$(openssl rand -hex 12)"
    expect "$(call "$b" POST /api/auth/bootstrap \
        "{\"username\":\"egress-admin\",\"email\":\"egress-admin@example.com\",\"password\":\"$pass\",\"setup_code\":\"$code\"}")" 201 bootstrap "$b"
    expect "$(call "$b" POST /api/auth/login "{\"username_or_email\":\"egress-admin\",\"password\":\"$pass\"}")" 200 login "$b"
    TOKEN=$(jq -r .access_token "$b")
    expect "$(call "$b" POST /api/auth/mfa/setup)" 200 'MFA setup' "$b"
    totp=$(python3 -I -c 'import base64,hashlib,hmac,struct,sys,time
k = base64.b32decode(sys.argv[1].upper() + "=" * (-len(sys.argv[1]) % 8))
h = hmac.new(k, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
o = h[-1] & 15
print("%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 10**6))' "$(jq -r .secret "$b")")
    expect "$(call "$b" POST /api/auth/mfa/verify "{\"code\":\"$totp\",\"password\":\"$pass\"}")" 200 'MFA verify' "$b"
    for c in chat_default triage investigation summarization reporting; do
        expect "$(call "$b" PUT "/api/ai/config/$c" "{\"provider_id\":\"bifrost-ollama\",\"model_id\":\"$name\"}")" 200 "assign $c" "$b"
    done
    log "signed in; every component on $name"

    expect "$(call "$b" GET /api/install-readiness)" 200 'Install Readiness' "$b"
    jq -c . "$b" | head -c 3000 >&2; echo >&2

    expect "$(CALL_SECONDS=600 call "$b" POST /api/claude/chat/stream \
        '{"messages":[{"role":"user","content":"Reply with the single word ok."}]}')" 200 chat "$b"
    grep -q '"type": *"text"' "$b" || die "the chat streamed no text: $(head -c 600 "$b")"
    log "chat: $(head -c 600 "$b" | tr '\n' ' ')"

    expect "$(call "$b" POST /api/workflows/threat-hunt/execute \
        '{"hypothesis":"A host on the network is beaconing to a command-and-control server.","iterations":1,"max_wall_minutes":10}')" '20[0-9]' 'start a hunt' "$b"
    run=$(jq -r '.run_id // empty' "$b")
    [ -n "$run" ] || die "the hunt started with no run id: $(head -c 600 "$b")"
    deadline=$(( $(date +%s) + 1200 ))
    while :; do
        expect "$(call "$b" GET "/api/workflows/runs/$run")" 200 'read the hunt' "$b"
        status=$(jq -r .status "$b")
        case "$status" in queued|pending|running|starting) ;; *) break ;; esac
        (( $(date +%s) < deadline )) || die "the hunt $run did not end in 20 minutes"
        sleep 15
    done
    log "hunt $run: $status $(jq -r '.reason // .error // ""' "$b" | head -c 300)"
}

# ---------------------------------------------------------------------------
report() {
    # Nothing to read if the run stopped before the harness was in place.
    [ -f "$WORK/addresses.json" ] && docker inspect egress-sentry egress-capture > /dev/null 2>&1 \
        || die "the resolver and capture never started; see the step that failed above"
    python3 -I - "$WORK" "$CANARY" "$CANARY_PORT" <<'PY'
import json, os, re, subprocess, sys
work, canary, canary_port = sys.argv[1], sys.argv[2], sys.argv[3]

def sh(*a):
    r = subprocess.run(a, capture_output=True, text=True)
    return r.stdout + r.stderr

# Who holds each address: fixed by the override.
who = json.load(open(os.path.join(work, "addresses.json")))
name_of = lambda ip: who.get(ip, ip)

# Search domains a container inherits from the host: a name tried with one is the same name.
suffixes = []
for line in open("/etc/resolv.conf"):
    if line.startswith("search"):
        suffixes = sorted(line.split()[1:], key=len, reverse=True)

stack = set(json.load(open(os.path.join(work, "stack-names.json"))))
names, packets, saw = {}, {}, {"lookup": False, "packet": False}
for line in sh("docker", "logs", "egress-sentry").splitlines():
    m = re.search(r"query\[\w+\] (\S+) from (\S+)", line)
    if not m:
        continue
    name = m[1].rstrip(".")
    for s in suffixes:
        if name.endswith("." + s):
            name = name[: -len(s) - 1]
            break
    if name == canary:
        saw["lookup"] = True
        continue
    if name in stack:
        continue
    names.setdefault(name, set()).add(name_of(m[2]))

gw = open(os.path.join(work, "canary-gateway")).read().strip() if os.path.exists(os.path.join(work, "canary-gateway")) else ""
for line in sh("docker", "logs", "egress-capture").splitlines():
    m = re.search(r" IP (\d+\.\d+\.\d+\.\d+)\.?(\d*) > (\d+\.\d+\.\d+\.\d+)\.?(\d*):? (.*)", line)
    if not m:
        continue
    src, dst, port, rest = m[1], m[3], m[4], m[5]
    if dst == gw and port == canary_port and who.get(src) == "egress-canary":
        saw["packet"] = True
        continue
    proto = "udp" if "UDP" in rest or "udp" in rest else "icmp" if "ICMP" in rest else "tcp"
    packets.setdefault(f"{dst}:{port} ({proto})" if port else f"{dst} ({proto})", set()).add(name_of(src))

lines, errors = ["## No route out", ""], []
for what, seen in (("lookup", "the resolver"), ("packet", "the capture")):
    if not saw[what]:
        errors.append(f"{seen} did not see the canary {what}: it proves nothing")
if names:
    lines += ["| Name looked up | By |", "|---|---|"] + [f"| `{n}` | {', '.join(sorted(b))} |" for n, b in sorted(names.items())]
    errors += [f"DNS query for {n} from {', '.join(sorted(b))}" for n, b in sorted(names.items())]
if packets:
    lines += ["", "| Packet to | From |", "|---|---|"] + [f"| `{d}` | {', '.join(sorted(b))} |" for d, b in sorted(packets.items())]
    errors += [f"packet to {d} from {', '.join(sorted(b))}" for d, b in sorted(packets.items())]
if not names and not packets:
    lines.append("Nothing tried to leave: no lookup of a name outside the stack, no packet to an address outside it.")
lines += ["", f"Canary lookup seen: {saw['lookup']}. Canary packet seen: {saw['packet']}."]
print("\n".join(lines))
if os.environ.get("GITHUB_STEP_SUMMARY"):
    open(os.environ["GITHUB_STEP_SUMMARY"], "a").write("\n".join(lines) + "\n")
for e in errors:
    print(f"::error::{e}")
sys.exit(1 if errors else 0)
PY
}

logs() {
    local dir=${1:?usage: logs DIR} c
    mkdir -p "$dir"
    for c in $(docker ps -a --format '{{.Names}}' | grep -E '^(deeptempo|egress)-'); do
        docker logs "$c" > "$dir/$c.log" 2>&1 || true
    done
    cp "$WORK"/egress.yml "$WORK"/images.env "$WORK"/version "$dir/" 2> /dev/null || true
}

# Local re-runs: the stack, its volumes and the capture; the model volume stays.
down() {
    stack_env
    dcx down -v --remove-orphans
    docker rm -f egress-capture > /dev/null 2>&1 || true
    # Secrets for a database that is gone; some files belong to Medic's uids.
    docker run --rm --network none -v "$WORK:/w" "$SENTRY_IMAGE" rm -rf /w/state /w/medic-secrets
}

case "${1:-}" in
    fetch|up|exercise|report|down) "$1" ;;
    logs) logs "${2:-}" ;;
    *) sed -n '2,9p' "$0" >&2; exit 2 ;;
esac
