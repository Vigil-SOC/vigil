# Vigil SOC

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Latest release](https://img.shields.io/github/v/release/Vigil-SOC/vigil)](https://github.com/Vigil-SOC/vigil/releases/latest)
[![CI/CD Pipeline](https://github.com/Vigil-SOC/vigil/actions/workflows/ci-cd.yml/badge.svg)](https://github.com/Vigil-SOC/vigil/actions/workflows/ci-cd.yml)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-blue.svg)](.python-version)
[![Discord](https://img.shields.io/badge/Discord-Join_the_community-5865F2?logo=discord&logoColor=white)](https://discord.gg/nVprk5uHGq)
[![GitHub Stars](https://img.shields.io/github/stars/Vigil-SOC/vigil?style=social)](https://github.com/Vigil-SOC/vigil/stargazers)

If Vigil is useful to you, a star helps others find it.

Vigil is an open source, agentic AI SOC released under Apache 2.0. Your playbooks are plain-text Markdown files, your agent logic is readable code, and your integrations use an open standard ([MCP](https://modelcontextprotocol.io/)). It is a capability you own, not a black box you rent.

Vigil runs on its own: a local clone, Docker, and any supported LLM provider (a local Ollama model works). [LogLM](https://www.deeptempo.ai/platform), DeepTempo's cybersecurity foundation model for [behavioral anomaly detection](https://www.deeptempo.ai/learning-center/behavioral-anomaly-detection), is not a prerequisite; its findings arrive by file upload or an HTTP feed. Docs and community: [vigilsoc.org](https://vigilsoc.org).

**Vigil is GA.** Stable releases and a daily beta of `main` are published on the [releases page](https://github.com/Vigil-SOC/vigil/releases/latest). We believe it is the first AI SOC built for a human *on* the loop rather than *in* it: what some call an *autonomous* SOC, as distinct from a merely agentic one.

The project draws on the founders' experience building [StackStorm](https://github.com/StackStorm/st2) and supporting teams, including Netflix, that used it to reach high levels of automation carefully. One lesson carries through: the system can only demote its own autonomy, and only humans can promote it. Vigil checks projected cost and confidence before acting, and asks a human when either looks off.

Vigil rests on three parts — **agents** you can read, fork, and rewire; **workflows** defined as Markdown files you edit directly; and **integrations** connected over MCP — plus the most important one: **you**. Contribute feedback, code, a star, or memes on Discord.

---

## Agents

Vigil ships a set of built-in specialist agents covering the core SOC roles — triage, investigation, threat hunting, correlation, response, reporting, ATT&CK mapping, forensics, threat intel, compliance, malware and network analysis — and you can add your own from the console. The set grows and changes with the project; the built-ins are manifests in [`core/agents/manifests/`](core/agents/manifests/) and are described at [vigilsoc.org/docs/agents](https://vigilsoc.org/docs/agents/).

Every agent can call Vigil's backend tools (findings, cases, approvals, detections, ATT&CK, threat intel, memory, skills) and the tools of whichever MCP integrations you have connected. Each agent's needs and prompt are visible in its manifest; every agent runs on the investigation model assignment.

Response actions are proposed as approval requests. A request from the Response agent always waits for an analyst. The daemon's executor carries out an approved action within about 30 seconds unless Stop holds it, and an AutoOps investigation that proposes containment pages PagerDuty when it is enabled. On approval, the pipeline carries out a containment act through the integration that carries its kind: `isolate_host` (Microsoft Defender isolation or Carbon Black quarantine), `disable_user` (Entra ID), `block_ip` (Cloudflare WAF or Palo Alto), `block_domain` (Cloudflare Gateway) and `revoke_session` (Cloudflare Access), each on the vendor's own ID, with the state the vendor answers recorded (and read back where the carrier has a lookup or state read), and undo tools where the carrier has one (a Cloudflare Access revoke has no way back). `block_agent` stops one declared AI agent at Vigil's own agentgateway, on the agent's Entity Key, and Unblock undoes it. `slow_agent` is its quiet form at the same gateway: the agent's calls are delayed, some answering the gateway's own timeout, and Unblock undoes it. `block_tool` denies one MCP tool, or every tool on one server, at the same gateway, for every caller or for one declared agent, and Unblock undoes it. `revoke_grant` removes one grant an application identity holds, through Entra ID, and Restore puts the same grant back. `block_request` blocks requests to one application listed as a test target, as a Cloudflare WAF custom rule whose expression must be limited to that host, or as one SecLang rule switched to block for that host on a Caddy + Coraza edge (`<host>@<rule id>`), and Unblock removes the rule or switches it back to observe. `contain_workload` switches one Kubernetes workload from observe to enforce under one named runtime sensor policy (`<namespace>/<name>@<policy>`), through Tetragon, and Release returns it to observe. `mark_ip` puts one address on the site's own Palo Alto tag `vigil-mark` or Caddy matcher `vigil_mark`, whose rules and routes the site owns, for 24 hours unless given another end time, and Unmark removes it. `quarantine_file` ships with no carrier, so a proposed quarantine stays a proposal until one is bound; a kind whose carrier is not connected stays a proposal too.

## Workflows

A workflow is a `WORKFLOW.md` file: YAML frontmatter that says what runs, and a Markdown body that explains it. Built-in workflows live under [`core/workflows/definitions/`](core/workflows/definitions/); edit them there, build your own from the Workflows screen, or disable the ones you don't use.

A workflow's `run_kind` decides how it executes:

| `run_kind` | How it runs | Built-in examples |
|---|---|---|
| `compose` (default) | Walks the declared `phases` in order, each phase handled by the named agent with the listed tools | Your custom workflows |
| `investigate` | A single lead agent works the objectives and narrative; no phases | Incident Response, Full Investigation, Forensic Analysis, Cloud Incident |
| `root_cause` | A single agent traces a confirmed compromise backward, step by step | Root Cause Analysis |
| `hunt` / `adjudicate` | A lead runs a hypothesis loop, dispatching worker agents and deciding each next move from the evidence | Threat Hunt, Shadow Adjudication |

Start one from chat, for example `"Run incident response on finding f-20260215-abc123"`, or from the Workflows screen.

### Create your own workflow

```markdown
---
name: phishing-triage
description: "Triage and investigate phishing reports from user submissions."
use_case: "A user reports a suspicious email and the SOC needs to assess, investigate, and contain."
trigger_examples:
  - "Run phishing triage on finding f-20260401-abc123"
objectives:
  - "Decide whether the reported mail is malicious"
  - "Contain it without waiting on a second report"
phases:
  - id: assess
    agent: triage
    name: "Assess the Report"
    tools: [get_finding, list_findings]
    instructions: |
      Fetch the finding, extract sender/domain/URLs, score severity, check for
      known-bad indicators. Hand on the verdict and the indicators you found.

  - id: investigate
    agent: investigator
    name: "Investigate"
    tools: [get_finding, search_detections]
    instructions: |
      Correlate with detection rules. Build an evidence timeline. Hand on the
      timeline and related findings.

  - id: contain
    agent: responder
    name: "Contain"
    tools: [shell, update_case]
    approval_required: true
    instructions: |
      If confirmed malicious: block the sender domain, quarantine matching emails,
      and plan remediation with confidence scores.
---

# Phishing Triage Workflow

An overview for whoever reads this file. The `phases` above are what actually
runs, in the order written.
```

`approval_required: true` holds a phase for a human before it acts. Scaffold a new file with:

```bash
python scripts/create_workflow.py phishing-triage --agents triage,investigator,responder
# creates core/workflows/definitions/phishing-triage/WORKFLOW.md
```

---

## Integrations

Vigil connects agents to your existing tools through [MCP](https://modelcontextprotocol.io/). Integrations span SIEM and log search, EDR/XDR, cloud security (AWS, Azure, GCP), identity, threat intel, sandboxes, detection engineering, ticketing, chat and paging, network security, and data pipelines. The catalogue changes as vendors ship official MCP servers and contributors add new ones; each integration's tool server is defined in its folder (`mcp_servers` in `core/integrations/<name>/descriptor.py`), an operator's own server is a declared source (`sources/<name>.md`), and [vigilsoc.org/docs/integrations](https://vigilsoc.org/docs/integrations/) describes each one.

An integration is one of two things:

- **An upstream MCP server**: a vendor's or community's own server, pinned to a version in its integration's descriptor (npx, uvx, Docker, or a remote endpoint).
- **A vendor slice**: a server Vigil maintains at `core/integrations/<vendor>/tool.py`, used where no suitable upstream server exists. See [vendor slices](https://vigilsoc.org/docs/vendor-slices/), and [adding an integration](docs/adding-an-integration.md) for the folder that defines one.

What an integration can do depends on its server: some are read-only lookups, others can act (for example, Microsoft Defender isolation or Carbon Black quarantine). The integrations docs list each one's tools.

The **Health** column in **Settings → Integrations** shows whether each integration works in your deployment. Some integrations have never been run against a live instance, because the project has no free one to test against. If an integration doesn't work for you, please open an issue saying which one, with your Vigil version.

Enable and configure integrations under **Settings → Integrations**, or generate one from API docs with the **Custom Integration Builder**. If you build an integration you find useful, someone else will too. Please contribute it.

**Vigil's own MCP server.** Vigil serves its SOC operations (findings, cases, approvals, hunts) at `/mcp`, the same tools its agents use. The finding, case, and approval tools that mirror frozen `/api/v1` operations are frozen: their names and input schemas are pinned in [`tools/mcp/frozen_tools.snapshot.json`](tools/mcp/frozen_tools.snapshot.json). The rest may change in any minor; [`VERSIONING.md`](VERSIONING.md) lists what is frozen. To work Vigil from a Claude Code session, install [the Claude Code client](clients/claude-code/README.md): `claude plugin marketplace add Vigil-SOC/vigil@v<your Vigil version> --sparse .claude-plugin clients/claude-code`, then `claude plugin install vigil-soc@vigil`.

**Detection rules.** The detection-engineering integration ([security-detections-mcp](https://www.npmjs.com/package/security-detections-mcp)) indexes community rule sets (Sigma, Splunk ESCU, Elastic, KQL) for search, coverage analysis, and gap identification. Vigil does not ship the rules; fetch them with `./scripts/setup_detection_repos.sh` (or `SETUP_DETECTION_REPOS=1 ./setup_dev.sh`), or add Security Detections under **Settings → Integrations → Add integration** and choose **Fetch rules**. Like every bundled integration it is off until you add it there.

---

## What Vigil is not

- **Not a SIEM or log store.** Vigil works on findings from your existing tools, connected over MCP. It does not ingest or retain raw telemetry.
- **Not a detection-rule pack.** Community rule sets (Sigma, Splunk ESCU, Elastic, KQL) are fetched separately and indexed for search, coverage analysis, and gap identification. Vigil does not ship the rules and does not execute them.
- **Not autonomous response.** Response actions are proposed as approval requests and wait for an analyst. No confidence score auto-approves an action.

---

## Quick Start

```bash
git clone https://github.com/Vigil-SOC/vigil.git
cd vigil
./start.sh
```

Then open http://localhost:6988 and create the admin account on the bootstrap screen. While no account exists, the API prints a setup code in this terminal; enter it there.

Sign-in cookies are `Secure` by default (`VIGIL_COOKIE_SECURE=true`), so the console needs HTTPS: Chromium accepts them on `http://localhost`, but reached by IP or hostname over plain HTTP (or in Safari, even on localhost) sign-in fails. Set `VIGIL_COOKIE_SECURE=false` only for loopback or SSH-tunnel access (see `env.example`).

Security keys (WebAuthn) are tied to the hostname the console is reached at: set `VIGIL_CONSOLE_HOSTNAME` (no scheme or port) and keep `VIGIL_COOKIE_SECURE=true`, or use `localhost`; otherwise keys stay off and sign-in by password and authenticator app is unchanged ([security keys](docs/security-keys.md)).

`start.sh` provisions the pinned Python with [uv](https://docs.astral.sh/uv/), installs dependencies, starts PostgreSQL, Redis, and the Bifrost LLM gateway in Docker, starts a host Ollama if one is installed (optional), initializes the schema and reference data, and launches the API, the agent layer, and the frontend. No LogLM or cloud API key is needed to reach a running UI.

- **`AGENT_INTERNAL_TOKEN`** lets the agent layer talk to the API. `start.sh` (and `setup_dev.sh`) creates `.env` from `env.example` and fills an empty token with a random one; a value already set is kept. Without it the agent layer does not start: workflow runs stay queued and chat answers 503.
- **Database passwords.** `POSTGRES_PASSWORD` (the database owner), `POSTGRES_APP_PASSWORD` (the `vigil_app` login the backend, daemon and workers use) and `POSTGRES_AGENT_PASSWORD` (the `vigil_agent` login the agent layer uses) are generated per install and kept in owner-only files in `~/.vigil` (`postgres_password`, `postgres_app_password`, `postgres_agent_password`, beside `jwt_secret`), never in `.env`. The files are protected by their permissions, not encrypted. `start.sh` creates a missing one, moves a value still in `.env` (or one you exported) into its file and drops the `.env` line, replaces a value an older `env.example` shipped, and sets the database to match the files on every start. The processes it launches get `POSTGRES_PASSWORD_FILE`, never a password. Compose and the backend refuse a published value unless `DEV_MODE=true`. `sudo docker compose` and `sudo ./start.sh` use root's home, so root's `~/.vigil`.
- **The SOC daemon** (alert polling, auto-triage) runs only with `./start.sh -d`; the foreground start says so. Setup's system checks show whether the daemon and the agent layer are running.
- **Authentication is on by default.** No account or default password ships; the first visit creates the admin, using the setup code the API prints at startup while no account exists. `start.sh` creates the JWT signing secret at `~/.vigil/jwt_secret`. For an unauthenticated instance on your own machine, set `DEV_MODE=true` in `.env`; the backend announces the bypass on every startup.

> **Stable vs. development build:** `main` is the active development branch. For a tested build, check out a release tag (`git checkout v<version>`) or pull a published image. Releases are listed on the [releases page](https://github.com/Vigil-SOC/vigil/releases/latest); how they are cut is in [releasing](docs/releasing.md).
>
> | Image tag | Points to | Who it's for |
> |---|---|---|
> | `1.2.1`, `1.2` | An exact version | Production (recommended) |
> | `stable` (same as `latest`) | The newest stable release | Anyone who wants stable without pinning |
> | `beta` | The newest daily build of `main` | Our own deployments, testers |
>
> Every `ghcr.io/vigil-soc/vigil-*` image (`backend`, `daemon`, `agent`, `mcp-runner`, `medic`, `medic-gateway`, `medic-dockerproxy`) is tagged this way. A beta also carries its own version, like `1.2.0-beta.20261115.42`; it never gets `latest` or `stable`, and that version tag is deleted 14 days after it is built, so pin to one only for a short test. `beta` is a daily build of `main` that may include database changes, and it is one-way: a database that has run a beta can't go back to the previous stable release.
>
> Each release and beta also publishes, under its version only: the Helm chart at `oci://ghcr.io/vigil-soc/charts/vigil`, its dependencies vendored, and `ghcr.io/vigil-soc/vigil-release`, a scratch image holding `list.json` (every image an install runs, Vigil's and third-party, by index digest and per-platform digest) and the source tree it was built from. From `1.4.0`, each platform of each of the seven images also has a signed SPDX SBOM inside the image's own index (earlier releases, and patch releases on lines cut before `1.4.0`, have none); see [SECURITY.md](SECURITY.md#sboms) for what it covers and how it travels to a mirror. The release notes list each artifact's digest.
>
> All of them are signed keyless: releases by [`.github/workflows/release.yml`](.github/workflows/release.yml), betas by [`beta.yml`](.github/workflows/beta.yml). Images are signed per index and per platform manifest. Verify an image, one of its platform manifests, that platform's SBOM, the chart and the list (image tags drop the leading `v`; the certificate identity uses the git tag):
>
> ```bash
> ID=https://github.com/Vigil-SOC/vigil/.github/workflows/release.yml@refs/tags/v<version>
> # A beta instead: ID=https://github.com/Vigil-SOC/vigil/.github/workflows/beta.yml@refs/heads/main
> ISSUER=https://token.actions.githubusercontent.com
> cosign verify --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER" ghcr.io/vigil-soc/vigil-backend:<version>
> AMD64=$(docker buildx imagetools inspect --raw ghcr.io/vigil-soc/vigil-backend:<version> \
>   | jq -r '.manifests[] | select(.platform.architecture == "amd64") | .digest')
> cosign verify --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER" "ghcr.io/vigil-soc/vigil-backend@$AMD64"
> # That platform's SBOM: the attestation manifest in the same index that describes it, signed the same way
> SBOM=$(docker buildx imagetools inspect --raw ghcr.io/vigil-soc/vigil-backend:<version> \
>   | jq -r --arg p "$AMD64" '.manifests[] | select(.annotations["vnd.docker.reference.digest"] == $p) | .digest')
> cosign verify --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER" "ghcr.io/vigil-soc/vigil-backend@$SBOM"
> # Print it (SPDX JSON; use "linux/arm64" for the other platform)
> docker buildx imagetools inspect ghcr.io/vigil-soc/vigil-backend:<version> --format '{{ json (index .SBOM "linux/amd64") }}'
> # The chart and the list
> cosign verify --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER" ghcr.io/vigil-soc/charts/vigil:<version>
> cosign verify --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER" ghcr.io/vigil-soc/vigil-release:<version>
> ```

### Prerequisites

- **Docker** (running): PostgreSQL, Redis, and Bifrost run in containers.
- **Node.js 20+**: runs the agent layer and the frontend. Without Node, neither starts and workflows cannot run.
- **Git**.
- **No system Python needed**: `start.sh` provisions the version pinned in `.python-version` with uv, independent of any Python you already have.
- **An LLM provider** (optional to reach the UI): a local Ollama model (no key), an AMD Lemonade Server model (the **Lemonade (AMD)** preset under Add provider; a key only if Lemonade is configured with one), or a remote provider such as Anthropic, OpenAI or Google Vertex. Vigil names none as the default: until you choose one, chat and runs refuse rather than guess. Configure it under **Settings → AI models → Providers & Keys**; see the [Bifrost notes](https://vigilsoc.org/docs/bifrost/). With no provider key, `scripts/local_model.sh` serves a small local model Bifrost can reach and prints the model id to use.

### Windows (WSL2)

> **Not yet tested inside WSL2 on a Windows machine.** `start.sh` runs end to end on Ubuntu 24.04, the distro `wsl --install` sets up, with its WSL2 branches switched on; Docker Desktop's integration and the Windows side are unverified. Please report what breaks.

`start.sh` is a bash script, so run Vigil inside WSL2, not in PowerShell or Git Bash.

- **WSL2 with Ubuntu** (`wsl --install -d Ubuntu` in an administrator PowerShell, then reboot). Inside Ubuntu: `sudo apt update && sudo apt install -y git curl`.
- **Docker Desktop for Windows**, running, with **Settings → Resources → WSL integration** turned on for your Ubuntu distro. `docker ps` must work inside Ubuntu before you start.
- **Node.js 20+ inside Ubuntu**, for example with [nvm](https://github.com/nvm-sh/nvm). Ubuntu's own `nodejs` package is older than 20, and a Windows Node install is not visible to the scripts. Without it, `start.sh` still starts the API but not the console or the agent layer, and its ready banner says so.
- **Clone into the Linux home** (`~/vigil`), not under `/mnt/c`. On the Windows drive, auto-reload, file permissions and Docker mounts are slow or unreliable; `start.sh` warns if it finds itself there. The repo's `.gitattributes` keeps shell scripts on LF line endings even if Git for Windows made the checkout. That only applies to files checked out after it: if `start.sh` fails with `$'\r': command not found`, the clone predates it. Clone again inside Ubuntu, or run `git rm -r --cached -q . && git reset --hard` in the checkout (this discards uncommitted changes).
- **Memory.** WSL2 takes up to half of the machine's RAM by default, and Docker Desktop runs inside it. On an 8 GB laptop, put this in `%UserProfile%\.wslconfig` and run `wsl --shutdown` in PowerShell:

  ```ini
  [wsl2]
  memory=6GB
  ```

  On 8 GB, keep the local model small (`qwen2.5:1.5b`, about 1 GB) or use a hosted provider.
- **Ollama** is optional. Ollama for Windows listens on Windows' localhost, which WSL2 does not share in its default networking, so `start.sh` will report it as not found (the containers may still reach it through Docker Desktop; the model list on the host side will not). Either install Ollama inside Ubuntu, or turn on `networkingMode=mirrored` under `[wsl2]` (Windows 11 22H2 or later). Neither setup is verified. `scripts/local_model.sh` stops with an explanation under Docker Desktop.

Open http://localhost:6988 in your Windows browser; `start.sh` tries `wslview`, then `explorer.exe`, and the URL is in the ready banner either way.

On Windows, use `start.sh` and `shutdown_all.sh`. The desktop app has no Windows build, and `scripts/vigil-upgrade.sh` and `scripts/vigil-backup.sh` are for a Linux server running Vigil under systemd.

### Run

```bash
./start.sh              # interactive; Ctrl+C to stop
./start.sh -d           # background: logs/ + pidfiles, also starts the SOC daemon
./start.sh --with splunk   # add a profiled service (splunk, kafka, pgadmin, jaeger,
./start.sh --all           #   prometheus, grafana, otel-collector), or all of them
```

Core services come from `.vigil-autostart` (or `$AUTOSTART_SERVICES`), defaulting to `postgres redis bifrost ollama`.

| | URL |
|---|---|
| Frontend | http://localhost:6988 |
| API | http://localhost:6987 |
| API docs | http://localhost:6987/docs |
| Grafana (`--with grafana` or `--all`) | http://localhost:3001 |

Grafana's login is the user `admin` and the `GRAFANA_PASSWORD` in `.env`, which `./start.sh` fills with a random value before Grafana's first start. Grafana keeps that password from its first start, so editing `.env` alone changes nothing later; see "Change the Grafana password" under Run with Docker. Grafana asks for sign-in; `GRAFANA_ANONYMOUS_ENABLED="true"` in `.env` turns on a no-login Viewer view.

### Shutdown

```bash
./shutdown_all.sh            # stop native processes; containers keep running
./shutdown_all.sh -d         # stop everything; data is kept
./shutdown_all.sh -d --full  # stop everything and PERMANENTLY DELETE all data volumes
```

`-d --full` runs `docker compose down -v`, which deletes every named volume in the compose file: `postgres_db` (database), `postgres_data` (the database from before Postgres 19), `bifrost_data` (Bifrost config and keys), `vigil_home` (the Compose State Directory, including `master.key`), `vigil_investigations`, `redis_data`, `backup_repo` (the default on-box backup repository), `upgrade_state` (pre-upgrade restore points and upgrade history), and any optional-profile volumes. Keep backups outside the compose volumes (`VIGIL_BACKUP_REPO`) first. See `./shutdown_all.sh --help`.

<details>
<summary>Manual install (separate terminals)</summary>

```bash
# Python environment (uv fetches the interpreter in .python-version)
uv python install
uv venv --python "$(cat .python-version)" --python-preference only-managed venv
source venv/bin/activate
uv pip install -r requirements.lock
cp env.example .env   # set AGENT_INTERNAL_TOKEN
export PYTHONPATH="${PWD}:${PYTHONPATH}"

# 1. Containers
docker compose -f infra/docker/docker-compose.yml up -d postgres redis bifrost

# 2. Schema. The upgrade one-shot creates it; the API does not.
docker compose -f infra/docker/docker-compose.yml up -d upgrade

# 3. API
uvicorn services.api.main:app --host 127.0.0.1 --port 6987 --reload

# 4. Agent layer (drains the queue workflow runs are enqueued to)
scripts/agent_up.sh
# optional: python -m services.worker   (ARQ LLM worker)

# 5. Frontend
cd clients/web && npm install && npm run dev
```

</details>

### Run with Docker (full stack)

```bash
docker compose --env-file .env -f infra/docker/docker-compose.yml up -d
```

Run `./start.sh secrets` first and paste the `export` lines it prints into the same shell (see [Run released images](#run-released-images)): the three database passwords live in `~/.vigil`, not `.env`, and `up` stops with a one-line message naming `./start.sh secrets` while any is unset. Pass the repo-root `.env` explicitly, or the containers get none of its values and `AGENT_INTERNAL_TOKEN` reaches them empty. The `backend` container refuses to start without `JWT_SECRET_KEY`. Set it in `.env`, for example `export JWT_SECRET_KEY="$(cat ~/.vigil/jwt_secret)"` if `start.sh` has run before, or `openssl rand -base64 48`.

The default set runs the database, cache, gateway, backup, API, and agent layer: everything a chat-driven workflow needs. Opt-in profiles add more: `daemon` (the SOC daemon plus the ARQ worker, for headless 24/7 monitoring), `dev`, `observability`, `splunk`, `kafka`, `elastic`, and `misp`. The `kafka` broker is `kafka:29092` for a container in the stack and `localhost:9092` on the host. It needs a login on every listener: `./start.sh` fills `KAFKA_SASL_PASSWORD` (Vigil's login, user `vigil`), `KAFKA_PRODUCER_PASSWORD` (a producer's, user `producer`, write only) and the broker's own `KAFKA_BROKER_ADMIN_PASSWORD` in `.env`, which is not a client login. A producer connects with `security.protocol=SASL_PLAINTEXT`, `sasl.mechanism=PLAIN` and the producer login. Any client that can commit offsets for the `vigil-soc` group changes where Vigil resumes reading, so only Vigil's login can. Topics are not auto-created; create each one in `KAFKA_TOPICS` from inside the broker container, which holds a client file for the admin login (`docker exec deeptempo-kafka /opt/kafka/bin/kafka-topics.sh --bootstrap-server kafka:29092 --command-config /tmp/admin.properties --create --topic <name>`):

```bash
docker compose --env-file .env -f infra/docker/docker-compose.yml --profile daemon up -d
```

**Change a database password.** Postgres keeps the owner password in its volume from the first start, so editing a file alone locks the owner out. With `start.sh`, write the new value to `~/.vigil/postgres_password`, `postgres_app_password` or `postgres_agent_password` (keep them all different, and keep the file `0600`), then run `./start.sh`: it sets all three in the database from the files before anything logs in. Without `start.sh`, set the role in the database first, then update its file:

```bash
docker exec -i deeptempo-postgres psql -U deeptempo -d deeptempo_soc <<'SQL'
ALTER ROLE deeptempo PASSWORD '<new owner password>';
ALTER ROLE vigil_app PASSWORD '<new vigil_app password>';
ALTER ROLE vigil_agent PASSWORD '<new vigil_agent password>';
SQL
```

Then run `./start.sh secrets` and paste its `export` lines into the shell, and check that `.env` holds no `POSTGRES_PASSWORD`, `POSTGRES_APP_PASSWORD` or `POSTGRES_AGENT_PASSWORD` value: one there wins over its file and is moved into it at the next `./start.sh secrets`.

All three passwords reach containers only as Compose secret files: the owner's reaches `postgres`, `upgrade`, `backup` and `backup-pre-upgrade`; the `vigil_app` and `vigil_agent` passwords reach `upgrade`, `backend`, `agent-worker`, `agent-serve` (and `soc-daemon` and `llm-worker` with the `daemon` profile). Recreate those containers to pick up a change. `docker compose restart` doesn't, because Compose keeps a running container's secret file. `postgres` reads its file only on a first start, so recreating it changes nothing in the database; it just drops the old value:

```bash
docker compose --env-file .env -f infra/docker/docker-compose.yml [--profile daemon] up -d --force-recreate postgres upgrade backup backend agent-worker agent-serve [soc-daemon llm-worker]
```

This needs Docker Compose v2.6.1 or newer (the standalone `docker-compose` v1 can't build these secrets).

**Change the Grafana password.** With the `observability` profile, Grafana's login is the user `admin` and `GRAFANA_PASSWORD` in `.env`. An empty value makes the `grafana` container exit with a message naming `./start.sh` instead of starting with Grafana's stock `admin` / `admin`; the other services are unaffected. Grafana stores the password on its first start, and an `.env` copied from an older `env.example` may still hold `GRAFANA_PASSWORD="admin"` for a Grafana that already ran, so editing `.env` alone changes nothing. With Grafana running, change the stored value, then set the same value in `.env`:

```bash
docker exec deeptempo-grafana grafana cli admin reset-admin-password '<new value>'
# then set GRAFANA_PASSWORD="<new value>" in .env
```

On the host, `./start.sh -d` also runs the daemon (`services/daemon/main.py`), or run it alone against a running stack with `python services/daemon/main.py`.

### Run released images

Compose can run a release's images with nothing built on the host. Every image comes from one variable, each defaulting to what a checkout builds or pulls today. For a site with no route out, [docs/air-gapped.md](docs/air-gapped.md) builds a bundle on a connected machine, checks it at the site and loads it, on Compose or Helm, setting these variables for you:

| Variable | Services | Default |
|---|---|---|
| `VIGIL_BACKEND_IMAGE` | `upgrade`, `backend`, `backup`, `backup-pre-upgrade`, `llm-worker` | `vigil-backend:local` |
| `VIGIL_DAEMON_IMAGE` | `soc-daemon` | `vigil-daemon:local` |
| `VIGIL_AGENT_IMAGE` | `agent-worker`, `agent-serve`, `agent-shell` | `vigil-agent:local` |
| `VIGIL_MCP_RUNNER_IMAGE` | `mcp-runner-token`, `metrics-token`, `mcp-runner` | `vigil-mcp-runner:local` |
| `VIGIL_MEDIC_IMAGE` | `medic` | `vigil-medic:local` |
| `VIGIL_MEDIC_GATEWAY_IMAGE` | `medic-gateway` | `vigil-medic-gateway:local` |
| `VIGIL_MEDIC_DOCKERPROXY_IMAGE` | `medic-dockerproxy` | `vigil-medic-dockerproxy:local` |
| `VIGIL_POSTGRES_IMAGE` | `postgres` | `postgres:19-alpine@sha256:…` (pinned; must be a 19 image) |
| `VIGIL_POSTGRES_PREVIOUS_IMAGE` | `postgres-export` | `postgres:16-alpine@sha256:…` (pinned; must be a 16 image) |
| `VIGIL_REDIS_IMAGE` | `redis` | `redis:7-alpine@sha256:…` (pinned) |
| `VIGIL_BIFROST_IMAGE` | `bifrost` | `maximhq/bifrost:${BIFROST_IMAGE_TAG:-v2.2.1@sha256:…}` (pinned) |

Load (or pull) the images first, set the variables in `.env` or the shell, then mint this install's secrets and start. `./start.sh secrets` needs only openssl, awk and Docker: no virtualenv, no package install, nothing started. It prints the five `export` lines below, because the JWT secret, the Redis password and the three database passwords stay in owner-only files in `~/.vigil`, never in `.env` (a database password still in `.env` from an older release is moved there and its line dropped). Without them, `up` stops with a message naming `./start.sh secrets`:

```bash
./start.sh secrets
export JWT_SECRET_KEY="$(cat ~/.vigil/jwt_secret)"
export REDIS_PASSWORD="$(cat ~/.vigil/redis_password)"
export POSTGRES_PASSWORD="$(cat ~/.vigil/postgres_password)"
export POSTGRES_APP_PASSWORD="$(cat ~/.vigil/postgres_app_password)"
export POSTGRES_AGENT_PASSWORD="$(cat ~/.vigil/postgres_agent_password)"
scripts/medic/enable-compose.sh   # with Medic only
docker compose --env-file .env --env-file ~/.vigil-medic/secrets/compose.env \
  -f infra/docker/docker-compose.yml -f infra/docker/medic/docker-compose.medic.yml \
  --profile daemon --profile medic up -d --no-build
```

Run `scripts/medic/enable-compose.sh` in full, not with `--secrets-only`: it starts the backend and Medic, mints Medic's token, and on Linux hands each secret file to the container that reads it. With `--secrets-only` the containers start and read healthy, but the console shows Medic as Down.

Without Medic, leave out that script, its `compose.env`, its Compose file and `--profile medic`. `--no-build` makes a missing image an error that names it (`No such image: …`) instead of a build. `scripts/medic/enable-compose.sh` builds no Medic image while any of the three Medic variables is set.

**On Compose, an image's integrity holds when it is loaded, not when it runs.** Compose starts whatever the tag points at when the container is created, and anyone with Docker on the host can retag it afterwards. Verify each image when you load it (`cosign verify`, see [SECURITY.md](SECURITY.md)), and name it by digest (`ghcr.io/vigil-soc/vigil-backend@sha256:…`) to make a retag visible.

The optional profiles (`dev`, `observability`, `splunk`, `kafka`, `elastic`, `misp`, `wazuh-sandbox`) are not covered: their images are pinned to exact upstream releases, pulled from their registries, and kept current by Dependabot's `docker-compose` updates. After an upgrade, `docker compose pull` and recreate a profile's containers to move them to the new release. An existing `misp` install moving to MISP 3.0 also needs its one-time database upgrade first ([docs/upgrading.md](docs/upgrading.md#misp-30-under---profile-misp)).

### Install on Kubernetes

```bash
helm install vigil ./infra/helm/vigil \
  --namespace vigil --create-namespace \
  --set secrets.anthropicApiKey="$ANTHROPIC_API_KEY" \
  --set secrets.postgresPassword="$(openssl rand -hex 24)" \
  --set secrets.vigilAppPassword="$(openssl rand -hex 24)" \
  --set secrets.jwtSecretKey="$(python -c 'import secrets; print(secrets.token_urlsafe(64))')"
```

See the [Helm guide](https://vigilsoc.org/docs/helm/) for values, external Postgres/Redis, ingress, and troubleshooting.

### Desktop app

The desktop app packages the stack without a source tree. It runs the backend and agent images from an offline tarball, alongside a bundled Bifrost gateway, so **Docker must be installed and running**. Bifrost reaches a host Ollama through `host.docker.internal`.

```bash
bash clients/desktop/scripts/bundle-image.sh linux/arm64   # tarball is arch-specific
cd clients/desktop && npm run dist                          # macOS DMG / Linux AppImage
```

Local builds are ad-hoc signed, not notarized, so macOS may report the app as "damaged". Clear the quarantine with `xattr -dr com.apple.quarantine /Applications/Vigil.app`, or use **System Settings → Privacy & Security → Open Anyway**.

---

## Getting help: the support bundle

`vigil-support.sh` writes one redacted `tar.gz` you can attach to a support request. It is POSIX `sh`, runs on Linux and macOS, and uploads nothing.

```bash
sh scripts/vigil-support/vigil-support.sh   # from a checkout
```

Without a checkout, download `vigil-support-<version>.tar.gz` and its `.sha256` from the [release](https://github.com/Vigil-SOC/vigil/releases/latest), verify it, extract it, and run `sh vigil-support/vigil-support.sh`. Vigil Desktop shows the exact command under **Support Bundle Command…** in the tray menu. For a Helm install, run it from your own machine with your current `kubectl` context: `--mode helm [--release NAME --namespace NS]`.

Re-run with `sudo` to include system logs that need elevation; the bundle still examines, and belongs to, the invoking user's install. `sudo` resets `VIGIL_DIR`, so pass `--state-dir` for a non-default State Directory.

> **DATA NOTICE:** the bundle holds host information: hostname, the full process list with command lines, system logs, and disk usage. Known credential formats are redacted, but secrets in free log text cannot be guaranteed caught. Review it before you share it.

When it finds a Vigil install, the bundle also collects its configuration, health output, container status, and logs. Secrets, keys, and database contents are never included; `SUMMARY.txt` lists what was left out. See [`scripts/vigil-support/README.md`](scripts/vigil-support/README.md).

Pass `--medic` to also write Medic's section for the `--since` window: `medic/section.json` inside the archive, for the site's own team, and `<archive>.medic.json` beside it, the part that can go on a public defect report. Without the flag the run is unchanged, and the archive itself stays the site file the data notice describes.

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│  Web console (React)  ·  Chat  ·  Desktop app  ·  /mcp clients    │
└──────────────────────────────────────────────────────────────────┘
                               │
                               ▼
┌──────────────────────────────────────────────────────────────────┐
│  API (Python / FastAPI)                                           │
│  Findings · Cases · Approvals · Detections · ATT&CK · Workflows   │
└──────────────────────────────────────────────────────────────────┘
                │ enqueue runs (BullMQ / Redis)      ▲ backend tools
                ▼                                    │
┌──────────────────────────────────────────────────────────────────┐
│  Agent layer (TypeScript)                                         │
│  Workflow runtimes: compose · investigate · root cause · hunt     │
│  Agents call backend tools and MCP integration tools              │
└──────────────────────────────────────────────────────────────────┘
        │ model calls                       │ tool calls
        ▼                                   ▼
┌──────────────────────────┐  ┌────────────────────────────────────┐
│  Bifrost LLM gateway     │  │  MCP integrations                  │
│  Anthropic · OpenAI ·    │  │  SIEM · EDR · cloud · identity ·   │
│  Vertex · Ollama         │  │  intel · sandbox · ticketing · …   │
└──────────────────────────┘  └────────────────────────────────────┘

  PostgreSQL: findings, cases, approvals, runs, settings
  SOC daemon (optional): alert polling and auto-enrichment
```

## Project structure

```
vigil/
├── core/              # Shared Python library: domains (findings, cases, llm,
│   │                  #   integrations, …) over a storage/platform tier
│   ├── agents/        # Built-in agent definitions
│   ├── integrations/  # Vendor slices and the MCP registry
│   └── workflows/definitions/   # Built-in WORKFLOW.md files
├── services/
│   ├── api/           # FastAPI backend
│   ├── agent/         # TypeScript agent layer (workflow runtimes, worker + serve)
│   ├── daemon/        # Headless autonomous SOC
│   └── worker/        # ARQ LLM worker
├── clients/
│   ├── web/           # React + Tailwind frontend
│   └── desktop/       # Desktop app
├── tools/mcp/         # Vigil's own MCP server and frozen tool snapshot
└── infra/             # Docker Compose, Helm chart, DB init
```

## Documentation

Guides live at **[vigilsoc.org/docs](https://vigilsoc.org/docs/)**:

| Doc | Contents |
|-----|----------|
| [Agents](https://vigilsoc.org/docs/agents/) | Built-in agents and how to customize them |
| [Integrations](https://vigilsoc.org/docs/integrations/) | MCP integrations and setup |
| [Detection engineering](https://vigilsoc.org/docs/detection-engineering/) | Rule search, coverage, and gaps |
| [Chat-driven case management](https://vigilsoc.org/docs/chat-case-management/) | Building cases in natural language |
| [Configuration](https://vigilsoc.org/docs/configuration/) | Environment variables, secrets, deployment |
| [Helm](https://vigilsoc.org/docs/helm/) | Chart values, secrets, install |
| [Splunk testing](https://vigilsoc.org/docs/splunk-testing/) · [Postgres → Splunk](https://vigilsoc.org/docs/postgres-to-splunk/) | Test data and export scripts |
| [Contributing](https://vigilsoc.org/docs/contributing/) | How to contribute, DCO |
| [Security keys](docs/security-keys.md) | The hostname and HTTPS rule, an internal CA for air-gapped consoles, and what "keys unavailable" means |
| [Operator endpoints](docs/operator-endpoints.md) | API routes with no console screen: secrets backend status, dotenv → encrypted migration |
| [Practice data](docs/practice-data.md) | What teaches Vigil and what does not, what the sample-alert clear removes, and what it cannot trace |
| [Agent capacity](docs/capacity.md) | How many agent runs one install holds at once, what holds them back first, and how to size the worker settings against a model server |
| [Audit trail](docs/audit-trail.md) | What the trail keeps and does not rewrite, what a backup or a forwarded copy still holds, and that an account has no set end date |
| [SECURITY.md](SECURITY.md) | Vulnerability reporting, supported versions, disclosure |
| [VERSIONING.md](VERSIONING.md) | What is frozen, what is not, and how the contract changes |
| [Adoption figures](docs/metrics.md) | Daily views, clones, stars, forks, and contributor history, published unaltered at [Vigil-SOC/metrics](https://github.com/Vigil-SOC/metrics) |

## Contributing

Contributions are welcome: bug fixes, integrations, agent prompts, workflows, or new agents. Join the community on [Discord](https://discord.gg/nVprk5uHGq).

1. Fork the repo and create a feature branch.
2. Make your changes and test them.
3. Open a pull request with a clear description.

See the [contributing guide](https://vigilsoc.org/docs/contributing/) for the full process.

## License

Apache 2.0. See [LICENSE](LICENSE).

## References

- [Vigil](https://vigilsoc.org/): project homepage
- [DeepTempo](https://deeptempo.ai): Vigil sponsor; LogLM findings arrive by file upload or an HTTP feed
- [Vigil-SOC/metrics](https://github.com/Vigil-SOC/metrics): the project's adoption figures, published daily so anyone can check them
- [Model Context Protocol](https://modelcontextprotocol.io/): MCP specification
- [SOCBench](https://socbench.org): open benchmark for AI in cybersecurity operations
