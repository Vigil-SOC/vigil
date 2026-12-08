"""Deployment Hardening checks read from the stored Deployment Survey.

Plain code, no model. Each check is a dict ``id, outcome, reason, fix, extra``
that ``day1`` wraps with :func:`core.reporting.day1._check`. Rule sentences, with
their sources and the date checked, are in ``core/reporting/checks.py``.

A ``null`` fact is "not checked", never a fail. A list the collector could not
read is "not checked" with its reason; a list the file lacks is "not in the
survey". Only validated names, counts and fixed text reach a check: nothing else
from the file is echoed (``deployment_survey.parse`` rebuilt it on upload).
"""

from __future__ import annotations

import ipaddress
from typing import Any, Optional

from core.reporting.deployment_survey import DB_PASSWORD_NAMES, repository

PASS = "pass"
FAIL = "fail"
NOT_CHECKED = "not_checked"
NEEDS_A_PERSON = "needs_a_person"

# The command for each install shape the survey covers; Home shows these.
SURVEY_COMMANDS = {
    "compose": "sh scripts/vigil-support/vigil-support.sh survey",
    "helm": "sh scripts/vigil-support/vigil-support.sh survey --mode helm",
    "native": "sh scripts/vigil-support/vigil-support.sh survey --mode native",
}
RUN_SURVEY = (
    f"Run `{SURVEY_COMMANDS['compose']}` on the Compose host, "
    "`survey --mode native` on the start.sh host, or "
    "`survey --mode helm` with kubectl and helm, and upload the file."
)
NOT_RUN = f"not checked: survey not run yet. {RUN_SURVEY}"
NOT_COVERED = "not checked: install shape not covered."
_REASONS = {
    "needs_elevation": "Docker refused this user; re-run the survey with sudo",
    "timed_out": "the read timed out",
    "refused": "the read was refused",
    "not_in_this_shape": "it does not apply to this install shape",
    "in_docker_vm": "it sits inside Docker Desktop's virtual machine, which the survey does not enter",
}
# A host read (not Docker) that failed without root.
_HOST_ELEVATION = "the read needs root; re-run the survey with sudo"
NODE_ACCESS = "not checked: needs node access."
_RESTRICTED_CAPS = {"NET_BIND_SERVICE"}
# The documented exceptions (infra/helm/vigil/README.md, "Agent shell" and "MCP
# runner"; infra/docker/docker-compose.yml): root, with exactly the capabilities
# their shape declares, keyed by (exception, "compose" or "helm"). On Compose and
# start.sh the runner also holds NET_ADMIN for its egress filter
# (services/mcp_runner/egress.py); Helm uses a NetworkPolicy instead.
_UID_CAPS = frozenset({"SETUID", "SETGID", "KILL"})
_EXCEPTION_CAPS = {
    ("agent-shell", "compose"): _UID_CAPS,
    ("agent-shell", "helm"): _UID_CAPS,
    ("mcp-runner", "compose"): _UID_CAPS | {"NET_ADMIN"},
    ("mcp-runner", "helm"): _UID_CAPS,
    # Helm init containers (templates/redis-statefulset.yaml, agent-shell-deployment.yaml).
    ("data-owner", "helm"): frozenset({"CHOWN"}),
    ("work-mode", "helm"): frozenset({"CHOWN", "FOWNER"}),
}
_EXCEPTIONS = {
    "agent-shell": "drops each call to its own uid",
    "mcp-runner": "drops each MCP server to its own uid",
    "data-owner": "only re-owns the volume before the main container starts",
    "work-mode": "only re-owns the volume before the main container starts",
}
# Init container -> the chart workload it is an exception in (a same-named
# container elsewhere is not).
_INIT_EXCEPTIONS = {"data-owner": "redis", "work-mode": "agent-shell"}
# Why NET_ADMIN is there: Vigil's own exception, not one Pod Security baseline admits.
_NET_ADMIN_WHY = (
    "NET_ADMIN is only for the runner's own egress filter, in its own network "
    "namespace: Vigil's own documented exception on Compose and start.sh"
)
_PROXY = "medic-dockerproxy"
# Shapes whose containers are Compose services on one Docker host. On native
# (start.sh, or the systemd server on it) they are the dependency containers.
_HOST_SHAPES = ("compose", "native")
# start.sh's host listeners (vigil-support.sh VIGIL_PORTS) and the setting that
# binds each; the Vite dev server (frontend) sets its own host in vite.config.ts.
_HOST_BINDS = {
    "backend": "BIND_HOST",
    "frontend": None,
    "daemon": "DAEMON_BIND_HOST",
    "agent": "AGENT_BIND_HOST",
}
_CONSOLE_PORT = 6987
_WEBHOOK_PORT = 8081
_LISTED = 8  # names shown in one reason; the rest are counted


def _base(workload: str, names: tuple[str, ...]) -> Optional[str]:
    """The chart or Compose service a workload is: ``vigil-mcp-runner`` is ``mcp-runner``."""
    for name in names:
        if workload == name or workload.endswith("-" + name):
            return name
    return None


def _names(items: list[str]) -> str:
    shown = ", ".join(items[:_LISTED])
    return shown + (f" and {len(items) - _LISTED} more" if len(items) > _LISTED else "")


def _unavailable(survey: dict, key: str) -> Optional[str]:
    """Why a list cannot be scored, or None when it is there."""
    value = survey.get(key)
    if value is None:
        return "not checked: not in the survey."
    if isinstance(value, dict) and "state" in value:  # ns_labels is a map, not a list
        reason = _REASONS.get(value.get("reason"), "it was not collected")
        return f"not checked: {reason}."
    return None


def _res(check_id, outcome, reason, fix=None, **extra) -> dict[str, Any]:
    return {
        "id": check_id,
        "outcome": outcome,
        "reason": reason,
        "fix": fix,
        "extra": extra,
    }


def unscored(reason: str, shape: Optional[str] = None) -> list[dict[str, Any]]:
    """Every survey-fed id, one reason (no survey, old survey, shape not covered)."""
    return [_res(i, NOT_CHECKED, reason) for i in ids(shape)]


# Read from the survey's host_facts on Compose and native: they keep their result across a
# Vigil upgrade (day1._scored_survey). On Helm the host is a node.
HOST_IDS = (
    "deployment.data_at_rest",
    "deployment.time_sync",
    "deployment.runtime_api",
)


def ids(shape: Optional[str]) -> tuple[str, ...]:
    common = (
        "deployment.privileges",
        "deployment.docker_socket",
        "deployment.exposure",
        "deployment.release",
        "deployment.image_signature",
        *HOST_IDS,
    )
    compose = ("deployment.secret_files", "deployment.env_credentials")
    helm = (
        "deployment.netpol",
        "deployment.netpol_enforced",
        "deployment.roles",
        "deployment.namespace_pss",
        "deployment.ingress_tls",
        "deployment.sa_token",
    )
    if shape in ("compose", "native"):
        return common + compose
    if shape == "helm":
        return common + helm
    return common + compose + helm


def score(survey: dict) -> list[dict[str, Any]]:
    """Every check one usable survey gives."""
    mode = survey["mode"]
    out = [
        *_privileges(survey, mode),
        *_docker_socket(survey, mode),
        _exposure(survey, mode),
        *_release(survey, mode),
        _res("deployment.image_signature", NOT_CHECKED, _NO_SIGNATURE),
    ]
    if mode in _HOST_SHAPES:
        out += [
            _secret_files(survey),
            _env_credentials(survey, mode),
            *host_checks(survey),
        ]
    if mode == "helm":
        out += [
            *_data_at_rest(survey),
            _res("deployment.time_sync", NOT_CHECKED, NODE_ACCESS),
            _res("deployment.runtime_api", NOT_CHECKED, NODE_ACCESS),
            _netpol(survey),
            _res(
                "deployment.netpol_enforced",
                NEEDS_A_PERSON,
                "A person has to confirm the cluster's network plugin enforces "
                "NetworkPolicy: the survey records the policies, not whether "
                "anything applies them.",
                "Check the CNI (Calico, Cilium and others enforce; a plain "
                "flannel install does not). See the Kubernetes NetworkPolicy "
                "documentation.",
            ),
            _roles(survey),
            _namespace(survey),
            _ingress_tls(survey),
            _sa_token(survey),
        ]
    return out


# ─── privileges ─────────────────────────────────────────────────────────────

_FIXES = {
    "compose": {
        "root": 'set `user: "<uid>:<gid>"` with a non-zero uid',
        "caps": "set `cap_drop: [ALL]` and add back only what it needs",
        "escalation": "add `no-new-privileges:true` under `security_opt`",
        "seccomp": "remove `seccomp:unconfined` from `security_opt`",
        "privileged": "remove `privileged: true`",
        "hostns": "remove `network_mode: host`, `pid: host` and `ipc: host`",
        "mounts": "replace each host bind mount with a named volume",
    },
    "helm": {
        "root": "set `runAsNonRoot: true` and a non-zero `runAsUser` under `podSecurityContext`",
        "caps": "set `containerSecurityContext.capabilities.drop: [ALL]` and add back only what it needs",
        "escalation": "set `containerSecurityContext.allowPrivilegeEscalation: false`",
        "seccomp": "set `podSecurityContext.seccompProfile.type: RuntimeDefault`",
        "privileged": "remove `privileged: true` from the container's security context",
        "hostns": "set `hostNetwork`, `hostPID` and `hostIPC` to false",
        "mounts": "replace each hostPath volume with a PersistentVolumeClaim or emptyDir",
    },
}


def _kind(mode: str) -> str:
    return "helm" if mode == "helm" else "compose"


# Compose services whose data only the image's own uid can read: its entrypoint
# re-owns the data to it, so any other uid fails.
_COMPOSE_ROOT = {
    "postgres": 'set `user: "70:70"` (the postgres:16-alpine image\'s own ids, which its entrypoint re-owns the data to; any other uid cannot read that data)',
    "redis": 'set `user: "999:1000"` (the redis image\'s own ids, which its entrypoint re-owns the data to; any other uid cannot read that data)',
}
# Helm workloads whose security context the chart hard-codes: no value reaches it.
_CHART_SET = (
    "postgres",
    "postgresql",
    "redis",
    "agent-shell",
    "medic",
    "medic-gateway",
)
_EXTERNAL = {
    "postgres": "postgresql.enabled=false with the `postgresql.external` values",
    "postgresql": "postgresql.enabled=false with the `postgresql.external` values",
    "redis": "redis.enabled=false with the `redis.external` values",
}


def _fix(mode: str, c: dict, keys: list[str]) -> str:
    kind = _kind(mode)
    workload = c["workload"]
    if kind == "helm" and (base := _base(workload, _CHART_SET)):
        out = (
            f"The chart sets the security context of {workload}"
            f"{' (' + c['container'] + ')' if c.get('container') else ''} "
            "and no value changes it, so this is a change to the chart's template, not to values.yaml."
        )
        if base in _EXTERNAL:
            out += f" To run without the bundled one, set {_EXTERNAL[base]}."
        return out
    where = (
        f"In infra/docker/docker-compose.yml (or an override file), on the {workload} service: "
        if kind == "compose"
        else f"In values.yaml, in the security context of {workload} (else the top-level ones): "
    )
    fixes = [
        (
            _COMPOSE_ROOT[workload]
            if kind == "compose" and k == "root" and workload in _COMPOSE_ROOT
            else _FIXES[kind][k]
        )
        for k in keys
    ]
    return where + "; ".join(fixes) + "."


def _keys(containers: list[dict], mode: str) -> list[str]:
    """One unique id suffix per container. Compose names the service; Helm names
    the workload and its container."""
    seen: dict[str, int] = {}
    keys = []
    for c in containers:
        key = c["workload"] + (
            f".{c['container']}" if mode == "helm" and c.get("container") else ""
        )
        seen[key] = seen.get(key, 0) + 1
        keys.append(key + (f".{seen[key]}" if seen[key] > 1 else ""))
    return keys


def _exception(c: dict, mode: str) -> Optional[str]:
    """The documented exception a container is: Compose by its service name, Helm
    by its container name in the chart's own workload (the two init containers by
    the workload they belong to)."""
    if mode != "helm":
        return c["workload"] if (c["workload"], "compose") in _EXCEPTION_CAPS else None
    name = c.get("container") or ""
    if name in _EXCEPTIONS and _base(
        c["workload"], (_INIT_EXCEPTIONS.get(name, name),)
    ):
        return name
    return None


def _privileges(survey: dict, mode: str) -> list[dict[str, Any]]:
    if (why := _unavailable(survey, "containers")) is not None:
        return [_res("deployment.privileges", NOT_CHECKED, why)]
    containers = survey["containers"]
    out = [
        _one(f"deployment.privileges.{key}", c, mode)
        for key, c in zip(_keys(containers, mode), containers)
    ]
    if not out:
        out = [
            _res(
                "deployment.privileges",
                NOT_CHECKED,
                "not checked: the survey lists no containers.",
            )
        ]
    return out


def _one(check_id: str, c: dict, mode: str) -> dict[str, Any]:
    exception = _exception(c, mode)
    problems: list[tuple[str, str]] = []  # (fix key, reason)
    unknown: list[str] = []
    root = c["run_as_non_root"] is False or c["user_root"]
    if exception is None and root:
        problems.append(("root", "runs as root"))
    elif exception is None and c["run_as_non_root"] is None:
        unknown.append("whether it runs as root")
    adds, drops = c["caps_add"], c["caps_drop"]
    if drops is None or adds is None:
        unknown.append("its capabilities")
    else:
        if "ALL" not in drops:
            problems.append(("caps", "does not drop all capabilities"))
        if exception is not None:
            allowed = _EXCEPTION_CAPS[(exception, _kind(mode))]
            if set(adds) != allowed:
                # Name only what differs, so the declared set is never read as the fault.
                diff = [
                    f"{verb} {_names(sorted(caps))}"
                    for verb, caps in (
                        ("adds", set(adds) - allowed),
                        ("lacks", allowed - set(adds)),
                    )
                    if caps
                ]
                problems.append(
                    (
                        "caps",
                        f"{' and '.join(diff)}, where its documented exception on this "
                        f"shape declares exactly {_names(sorted(allowed))}",
                    )
                )
        elif extra := sorted(set(adds) - _RESTRICTED_CAPS):
            problems.append(("caps", f"adds {_names(extra)}"))
    if c["allow_privilege_escalation"] is True:
        problems.append(("escalation", "allows privilege escalation"))
    elif c["allow_privilege_escalation"] is None:
        unknown.append("whether it allows privilege escalation")
    if c["seccomp"] in ("unset", "unconfined"):
        problems.append(
            (
                "seccomp",
                (
                    "has no seccomp profile"
                    if c["seccomp"] == "unset"
                    else "runs unconfined by seccomp"
                ),
            )
        )
    elif c["seccomp"] is None:
        unknown.append("its seccomp profile")
    if c["privileged"] is True:
        problems.append(("privileged", "is privileged"))
    elif c["privileged"] is None:
        unknown.append("whether it is privileged")
    for key, label in (
        ("host_network", "network"),
        ("host_pid", "PID"),
        ("host_ipc", "IPC"),
    ):
        if c[key] is True:
            problems.append(("hostns", f"shares the host {label} namespace"))
        elif c[key] is None:
            unknown.append(f"its host {label} namespace")
    if c["host_mounts"] is None:
        unknown.append("its host mounts")
    elif n := sum(1 for m in c["host_mounts"] if not m["socket"]):
        problems.append(("mounts", f"mounts {n} host path{'s' if n != 1 else ''}"))
    extra = {"workload": c["workload"]}
    if problems:
        keys = list(dict.fromkeys(k for k, _ in problems))
        return _res(
            check_id,
            FAIL,
            "It " + "; ".join(r for _, r in problems) + ".",
            _fix(mode, c, keys),
            **extra,
        )
    if unknown:
        return _res(
            check_id,
            NOT_CHECKED,
            f"not checked: the survey could not tell {_names(unknown)}.",
            **extra,
        )
    if exception is not None:
        allowed = _EXCEPTION_CAPS[(exception, _kind(mode))]
        why = f". {_NET_ADMIN_WHY}" if "NET_ADMIN" in allowed else ""
        return _res(
            check_id,
            PASS,
            f"Documented exception: it may run as root with only {_names(sorted(allowed))}, "
            f"which {_EXCEPTIONS[exception]}{why}. "
            "It keeps those limits, and meets the restricted profile otherwise.",
            exception=exception,
            **extra,
        )
    return _res(check_id, PASS, "It meets the restricted profile.", **extra)


# ─── Docker socket ──────────────────────────────────────────────────────────


def _docker_socket(survey: dict, mode: str) -> list[dict[str, Any]]:
    if (why := _unavailable(survey, "containers")) is not None:
        return [_res("deployment.docker_socket", NOT_CHECKED, why)]
    containers = survey["containers"]
    if not containers:
        return [
            _res(
                "deployment.docker_socket",
                NOT_CHECKED,
                "not checked: the survey lists no containers.",
            )
        ]
    out, unknown = [], 0
    for key, c in zip(_keys(containers, mode), containers):
        mounted = c["docker_socket_mount"]
        if mounted is None:
            unknown += 1
        elif mounted:
            out.append(
                _proxy(c)
                if mode != "helm" and c["workload"] == _PROXY
                else _socket_fail(c, mode, key)
            )
    if unknown:
        out.append(
            _res(
                "deployment.docker_socket",
                NOT_CHECKED,
                f"not checked: the survey could not tell whether {unknown} container(s) mount a socket.",
            )
        )
    if out:
        return out
    return [
        _res(
            "deployment.docker_socket",
            PASS,
            "No container mounts a Docker or Podman socket.",
        )
    ]


def _socket_fail(c: dict, mode: str, key: str) -> dict[str, Any]:
    fix = (
        f"On the {c['workload']} service in infra/docker/docker-compose.yml, remove the Docker socket bind mount. "
        "Medic reads Docker only through medic-dockerproxy."
        if mode != "helm"
        else f"Remove the hostPath volume of the Docker socket from {c['workload']} in values.yaml or its overlay."
    )
    return _res(
        f"deployment.docker_socket.{key}",
        FAIL,
        "It mounts the container runtime's socket, which is control of the host.",
        fix,
        workload=c["workload"],
    )


def _proxy(c: dict) -> dict[str, Any]:
    """Medic's filtering proxy: the one named exception. Only these three are read."""
    check_id = f"deployment.docker_socket.{_PROXY}"
    sockets = [m for m in c["host_mounts"] or [] if m["socket"]]
    nets = c["networks"]
    fails: list[tuple[str, str]] = []  # (what is wrong, its fix)
    unknown = []
    if not sockets or any(m["read_only"] is None for m in sockets):
        unknown.append("whether the socket mount is read-only")
    elif any(m["read_only"] is False for m in sockets):
        fails.append(
            (
                "its socket mount is read-write",
                "mount the socket with `read_only: true`",
            )
        )
    if c["read_only_root"] is None:
        unknown.append("whether its root is read-only")
    elif not c["read_only_root"]:
        fails.append(
            ("its root filesystem is writable", "set `read_only: true` on the service")
        )
    if nets is None or any(n["internal"] is None for n in nets):
        unknown.append("whether its networks are internal")
    elif any(n["internal"] is False for n in nets):
        fails.append(
            (
                "it is on a network that is not internal-only",
                "keep it on `medic-private` (`internal: true`) only",
            )
        )
    extra = {"workload": _PROXY, "exception": _PROXY}
    if fails:
        return _res(
            check_id,
            FAIL,
            "Medic's Docker proxy keeps the socket only on its terms, and "
            + "; ".join(w for w, _ in fails)
            + ".",
            "On the medic-dockerproxy service in infra/docker/docker-compose.yml and infra/docker/medic/docker-compose.medic.yml: "
            + "; ".join(f for _, f in fails)
            + ".",
            **extra,
        )
    if unknown:
        return _res(
            check_id,
            NOT_CHECKED,
            f"not checked: the survey could not tell {_names(unknown)}.",
            **extra,
        )
    return _res(
        check_id,
        PASS,
        "Documented exception: Medic's filtering proxy holds the socket read-only, with a read-only root, "
        "on internal-only networks. Only those three are checked here.",
        **extra,
    )


# ─── release ────────────────────────────────────────────────────────────────

_NO_SIGNATURE = "not checked: no offline signature check yet."
_SIGNATURE_LIMIT = "that list's signature isn't checked yet"


def _list_fix(version: str, mode: str) -> str:
    return (
        f"Copy list.json out of the release image: `docker create --name vigil-release "
        f"ghcr.io/vigil-soc/vigil-release:{version} none`, `docker cp "
        "vigil-release:/list.json .`, `docker rm vigil-release`. Then run "
        f"`{SURVEY_COMMANDS[mode]} --release-list list.json` and upload the file."
    )


def _short(digest: str) -> str:
    return digest[:19] + "…"


def _release(survey: dict, mode: str) -> list[dict[str, Any]]:
    """The release check: what runs against the list the survey carries."""
    cid = "deployment.release"
    version = survey["vigil_version"]
    lst = survey.get("release_list")
    if lst is None:
        return [
            _res(
                cid,
                NOT_CHECKED,
                "not checked: no release list.",
                _list_fix(version, mode),
            )
        ]
    if "state" in lst:
        why = (
            "the file was unreadable or not a release list"
            if lst.get("reason") == "refused"
            else _REASONS.get(lst.get("reason"), "it was not collected")
        )
        return [
            _res(
                cid,
                NOT_CHECKED,
                f"not checked: the release list could not be used: {why}.",
                _list_fix(version, mode),
            )
        ]
    if lst["version"] != version:
        return [
            _res(
                cid,
                NOT_CHECKED,
                f"not checked: the list is for {lst['version']}, this install is {version}.",
                _list_fix(version, mode),
            )
        ]
    if mode == "native":
        return [_release_checkout(survey.get("checkout"), lst)]
    if (why := _unavailable(survey, "containers")) is not None:
        return [_res(cid, NOT_CHECKED, why)]
    containers = survey["containers"]
    # Digests the list publishes per Vigil repository; the rest is third-party.
    vigil: dict[str, set[str]] = {}
    other: set[str] = set()
    for img in lst["images"]:
        repo = repository(img["name"])
        if img["vigil"]:
            vigil.setdefault(repo, set()).update(
                [img["digest"], *(p["digest"] for p in img["platforms"])]
            )
        else:
            other.add(repo)
    out = []
    for key, c in zip(_keys(containers, mode), containers):
        image = c.get("image")
        if image in other:
            continue  # third-party: pinned by digest, not scored here
        out.append(_release_one(f"{cid}.{key}", c, mode, vigil, lst))
    return out or [
        _res(cid, NOT_CHECKED, "not checked: the survey lists no Vigil container.")
    ]


def _release_one(
    check_id: str, c: dict, mode: str, vigil: dict[str, set[str]], lst: dict
) -> dict[str, Any]:
    extra = {"workload": c["workload"]}
    image = c.get("image")
    if mode == "helm":
        if "running_digests" not in c:
            return _res(
                check_id,
                NOT_CHECKED,
                "not checked: the survey does not record the running digests: "
                "it is from an older collector.",
                "Run the survey again with this version's support script.",
                **extra,
            )
        digests = c["running_digests"]
        if digests is not None and not digests:
            return _res(check_id, NOT_CHECKED, "not checked: no running pod.", **extra)
    else:
        digests = [c["image_digest"]] if c.get("image_digest") else None
    if digests is None:
        return _res(
            check_id,
            NOT_CHECKED,
            (
                "not checked: the survey could not read a digest."
                if mode == "helm"
                else "not checked: no registry digest."
            ),
            **extra,
        )
    if image not in vigil:
        return _res(
            check_id, NOT_CHECKED, "not checked: not in the release list.", **extra
        )
    wrong = [d for d in digests if d not in vigil[image]]
    if wrong:
        return _res(
            check_id,
            FAIL,
            f"{image} runs {_names([_short(d) for d in wrong])}, which release "
            f"{lst['version']} does not publish for it.",
            (
                "Run the images the release published (pull them by tag or digest "
                "rather than building or retagging them), or supply the list of the "
                "version this install runs."
                if mode != "helm"
                else "Upgrade the release to the chart of this version, which names "
                "the published images, and check no image override replaces them."
            ),
            **extra,
        )
    return _res(
        check_id,
        PASS,
        f"{image} matches the release list supplied to the survey (version "
        f"{lst['version']}, commit {lst['commit'][:12]}); {_SIGNATURE_LIMIT}.",
        **extra,
    )


def _release_checkout(ck: Optional[dict], lst: dict) -> dict[str, Any]:
    cid = "deployment.release"
    if ck is None:
        return _res(cid, NOT_CHECKED, "not checked: no git checkout.")
    if ck["dirty"]:
        return _res(cid, NOT_CHECKED, "not checked: local changes.")
    if ck["commit"] != lst["commit"]:
        return _res(cid, NOT_CHECKED, "not checked: not a release checkout.")
    return _res(
        cid,
        PASS,
        f"The checkout is at commit {ck['commit'][:12]}, which the release list "
        f"supplied to the survey names (version {lst['version']}); {_SIGNATURE_LIMIT}.",
    )


# ─── exposure ───────────────────────────────────────────────────────────────


def _loopback(bind: str) -> bool:
    return ipaddress.ip_address(bind).is_loopback


def _exposure(survey: dict, mode: str) -> dict[str, Any]:
    cid = "deployment.exposure"
    if (why := _unavailable(survey, "ports")) is not None:
        return _res(cid, NOT_CHECKED, why)
    offenders: list[str] = []
    owners: set[str] = set()  # native: whose listeners are offenders
    for p in survey["ports"]:
        if _loopback(p["bind"]):
            continue
        owner = p["owner"].removeprefix("deeptempo-")
        if mode != "helm":
            allowed = (p["port"] == _CONSOLE_PORT and owner == "backend") or (
                p["port"] == _WEBHOOK_PORT and owner in ("soc-daemon", "daemon")
            )
        else:  # a NodePort or LoadBalancer Service, by the Service's name
            allowed = _base(owner, ("backend", "daemon")) is not None
        if not allowed:
            owners.add(p["owner"])
            tag = f"{p['owner']} on port {p['port']}/{p['proto']}"  # IPv4 and IPv6 are one
            if tag not in offenders:
                offenders.append(tag)
    services = survey.get("services")
    if mode == "helm" and isinstance(services, list):
        for s in services:
            if (
                s["type"] in ("NodePort", "LoadBalancer")
                and _base(s["name"], ("backend", "daemon")) is None
            ):
                tag = f"{s['name']} (Service, {s['type']})"
                if not any(o.startswith(s["name"] + " ") for o in offenders):
                    offenders.append(tag)
    if offenders:
        fix = (
            "Publish the port on loopback: in infra/docker/docker-compose.yml write `127.0.0.1:<port>:<port>` "
            "for it, or drop the `ports:` entry. Only the console (6987) and the daemon webhook (8081) may stay open."
            if mode == "compose"
            else (
                "Set the Service type to ClusterIP in values.yaml (`<component>.service.type`). "
                "Only the console and the daemon webhook Services may be NodePort or LoadBalancer."
                if mode == "helm"
                else _native_exposure_fix(owners)
            )
        )
        return _res(
            cid,
            FAIL,
            f"{len(offenders)} beyond-loopback listener(s) other than the console and the daemon webhook: {_names(offenders)}.",
            fix,
            count=len(offenders),
        )
    return _res(
        cid,
        PASS,
        (
            "Only the console port, and the daemon webhook where it runs, are open beyond loopback."
            if mode != "helm"
            else "Only the console and daemon webhook Services are NodePort or LoadBalancer."
        ),
    )


def _native_exposure_fix(open_: set[str]) -> str:
    """start.sh binds its own processes by setting; its containers are Compose's."""
    settings = sorted(filter(None, (_HOST_BINDS.get(o) for o in open_)))
    parts = []
    if settings:
        parts.append(
            f"Set {', '.join(f'`{s}=127.0.0.1`' for s in settings)} in the checkout's .env "
            "(start.sh's default is 127.0.0.1; `DAEMON_BIND_HOST` and `AGENT_BIND_HOST` follow "
            "`BIND_HOST` unless set; only the console (6987) and the daemon webhook (8081) may stay "
            "open), and restart with `./start.sh`."
        )
    if "frontend" in open_:
        parts.append(
            "Keep the frontend dev server (6988) on `host: '127.0.0.1'` in clients/web/vite.config.ts."
        )
    if open_ - set(_HOST_BINDS):
        parts.append(
            "For a dependency container, write `127.0.0.1:<port>:<port>` for its port in "
            "infra/docker/docker-compose.yml, or drop the `ports:` entry."
        )
    return " ".join(parts)


# ─── Helm cluster checks ────────────────────────────────────────────────────


def _selects(selector: dict, labels: dict) -> bool:
    """An empty selector selects every pod."""
    for k, v in selector["match_labels"].items():
        if labels.get(k) != v:
            return False
    for e in selector["match_expressions"]:
        has, value, op = e["key"] in labels, labels.get(e["key"]), e["operator"]
        if op == "In" and not (has and value in e["values"]):
            return False
        if op == "NotIn" and has and value in e["values"]:
            return False
        if op == "Exists" and not has:
            return False
        if op == "DoesNotExist" and has:
            return False
    return True


def _netpol(survey: dict) -> dict[str, Any]:
    cid = "deployment.netpol"
    for key in ("containers", "netpols"):
        if (why := _unavailable(survey, key)) is not None:
            return _res(cid, NOT_CHECKED, why)
    if not survey["containers"]:
        return _res(cid, NOT_CHECKED, "not checked: the survey lists no containers.")
    pods: dict[str, Optional[dict]] = {}
    for c in survey["containers"]:
        pods.setdefault(c["workload"], c.get("labels"))
    if any(labels is None for labels in pods.values()):
        return _res(
            cid,
            NOT_CHECKED,
            "not checked: the survey has no pod labels for a workload.",
        )
    open_ = sorted(
        w
        for w, labels in pods.items()
        if not any(_selects(p["pod_selector"], labels) for p in survey["netpols"])
    )
    basis = "This reads the policies the survey recorded, not the cluster."
    if open_:
        return _res(
            cid,
            FAIL,
            f"{len(open_)} of {len(pods)} workloads are selected by no NetworkPolicy: {_names(open_)}. {basis}",
            "Set `networkPolicies.enabled: true` in values.yaml so the chart renders its deny-all and per-component policies.",
            count=len(open_),
        )
    return _res(
        cid,
        PASS,
        f"Every one of the {len(pods)} workloads is selected by a NetworkPolicy. {basis}",
    )


def _roles(survey: dict) -> dict[str, Any]:
    cid = "deployment.roles"
    if (why := _unavailable(survey, "roles")) is not None:
        return _res(cid, NOT_CHECKED, why)
    wide = [r for r in survey["roles"] if r["scope"] == "cluster"]
    if wide:
        grants = [
            f"{r['binding']} gives {r['service_account']} the {r['role_kind']} {r['role']} in every namespace"
            for r in wide
        ]
        return _res(
            cid,
            FAIL,
            f"{len(wide)} cluster-scope grant(s): {_names(grants)}.",
            "Replace each ClusterRoleBinding with a namespaced Role and RoleBinding in the chart's templates or your overlay.",
            count=len(wide),
        )
    return _res(
        cid,
        PASS,
        f"The release's service accounts hold {len(survey['roles'])} role binding(s), all namespace-scoped.",
    )


def _namespace(survey: dict) -> dict[str, Any]:
    cid = "deployment.namespace_pss"
    if (why := _unavailable(survey, "ns_labels")) is not None:
        return _res(cid, NOT_CHECKED, why)
    level = survey["ns_labels"].get("pod-security.kubernetes.io/enforce")
    if level is None:
        return _res(
            cid,
            NEEDS_A_PERSON,
            "The namespace has no Pod Security enforce label: a person has to confirm the cluster applies one another way.",
            "Label the namespace: `kubectl label ns <namespace> pod-security.kubernetes.io/enforce=baseline`.",
        )
    if level in ("baseline", "restricted"):
        return _res(
            cid, PASS, f"The namespace enforces the {level} Pod Security level."
        )
    return _res(
        cid,
        FAIL,
        "The namespace enforces a Pod Security level below baseline.",
        "Set `pod-security.kubernetes.io/enforce=baseline` (or restricted) on the namespace.",
    )


def _ingress_tls(survey: dict) -> dict[str, Any]:
    cid = "deployment.ingress_tls"
    if (why := _unavailable(survey, "ingress")) is not None:
        return _res(cid, NOT_CHECKED, why)
    ingresses = survey["ingress"]
    fix = (
        "Set `ingress.tls` (a `secretName` and its `hosts`) in values.yaml, or confirm "
        "that the load balancer or proxy in front of the console ends TLS."
    )
    if not ingresses:
        return _res(
            cid,
            NEEDS_A_PERSON,
            "The release has no Ingress: a person has to confirm TLS protects the "
            "console where it is reached (a load balancer or proxy may end it).",
            fix,
        )
    plain = [i["name"] for i in ingresses if not i["tls"]]
    if plain:
        return _res(
            cid,
            NEEDS_A_PERSON,
            f"Ingress without TLS: {_names(plain)} ({len(plain)} of {len(ingresses)}). "
            "A person has to confirm TLS ends in front of it instead.",
            fix,
            count=len(plain),
        )
    names = _names([i["name"] for i in ingresses])
    return _res(cid, PASS, f"Every Ingress of the release carries TLS: {names}.")


# The chart's documented token holders (values.yaml, serviceAccount; medic.yaml;
# upgrade.yaml): Medic, and the upgrade Job that scales (<medic base>-upgrade-apply).
# A hook Job may be gone after it ran: absent is not a failure.
_TOKEN_HOLDERS = ("medic", "upgrade-apply")


def _sa_token(survey: dict) -> dict[str, Any]:
    cid = "deployment.sa_token"
    if (why := _unavailable(survey, "containers")) is not None:
        return _res(cid, NOT_CHECKED, why)
    tokens: dict[str, Optional[bool]] = {}
    for c in survey["containers"]:
        if "automount_token" not in c:
            return _res(cid, NOT_CHECKED, "not checked: not in the survey.")
        tokens.setdefault(c["workload"], c["automount_token"])
    if not tokens:
        return _res(cid, NOT_CHECKED, "not checked: the survey lists no containers.")
    held = sorted(
        w for w, t in tokens.items() if t and _base(w, _TOKEN_HOLDERS) is None
    )
    unknown = sorted(w for w, t in tokens.items() if t is None)
    if held:
        tail = f" The survey could not tell for {len(unknown)} more." if unknown else ""
        return _res(
            cid,
            FAIL,
            f"{len(held)} workload(s) the chart does not document as token holders "
            f"mount a service-account token: {_names(held)}.{tail}",
            "Set `serviceAccount.automountServiceAccountToken: false` in values.yaml "
            "(the chart's default), and remove any `automountServiceAccountToken: true` "
            "an overlay sets on these pods.",
            count=len(held),
        )
    if unknown:
        return _res(
            cid,
            NOT_CHECKED,
            f"not checked: the survey could not read the service account of {_names(unknown)}.",
        )
    return _res(
        cid,
        PASS,
        f"Of the {len(tokens)} workloads, only Medic and the upgrade apply Job may hold "
        "a service-account token, as the chart documents; no other mounts one.",
    )


# Provisioner -> the StorageClass parameters by which it states encryption
# (README.md, "Helm survey"). The collector records only these keys; "encrypted"
# counts when "true", the others when set at all.
_AT_REST = {
    "ebs.csi.aws.com": ("encrypted", "kmsKeyId"),
    "kubernetes.io/aws-ebs": ("encrypted", "kmsKeyId"),
    "pd.csi.storage.gke.io": ("disk-encryption-kms-key",),
    "disk.csi.azure.com": ("diskEncryptionSetID", "diskEncryptionType"),
    "rbd.csi.ceph.com": ("encrypted",),
    "driver.longhorn.io": ("encrypted",),
}
_COVERAGE = (
    "This check confirms that encryption covers the data, not which cipher or "
    "module protects it."
)


def _states(v: dict) -> bool:
    enc = v["encryption"] or {}
    return any(
        k in enc and (k != "encrypted" or enc[k] == "true")
        for k in _AT_REST.get(v["provisioner"] or "", ())
    )


def _data_at_rest(survey: dict) -> list[dict[str, Any]]:
    cid = "deployment.data_at_rest"
    value = survey.get("volumes")
    if isinstance(value, dict) and value.get("reason") == "refused":
        return [_res(cid, NOT_CHECKED, "not checked: refused by the cluster.")]
    if (why := _unavailable(survey, "volumes")) is not None:
        return [_res(cid, NOT_CHECKED, why)]
    volumes = survey["volumes"]
    out = []
    # No Postgres workload (the chart's, or Bitnami's -postgresql): the database is outside the cluster.
    containers = survey.get("containers")
    if isinstance(containers, list) and not any(
        _base(c["workload"], ("postgres", "postgresql")) for c in containers
    ):
        out.append(
            _res(
                f"{cid}.database",
                NOT_CHECKED,
                "not checked: data is outside the cluster. The release runs no "
                "Postgres (`postgresql.enabled=false`); the database provider has "
                "to confirm its storage is encrypted.",
            )
        )
    if not volumes:
        out.insert(
            0,
            _res(
                cid,
                NOT_CHECKED,
                "not checked: the release has no PersistentVolumeClaim.",
            ),
        )
        return out
    unstated = [
        f"{v['claim']} ({v['provisioner'] or v['storage_class'] or 'no class'})"
        for v in volumes
        if not _states(v)
    ]
    if unstated:
        main = _res(
            cid,
            NEEDS_A_PERSON,
            f"{len(unstated)} of {len(volumes)} claim(s) sit on a StorageClass that "
            f"does not state encryption: {_names(unstated)}. Some providers encrypt "
            f"every disk without saying so; a person has to confirm it. {_COVERAGE}",
            "Confirm with the storage provider that these volumes are encrypted at "
            "rest, or set `<component>.persistence.storageClassName` in values.yaml "
            'to a class that states it (for example `encrypted: "true"` on '
            "ebs.csi.aws.com, or `disk-encryption-kms-key` on pd.csi.storage.gke.io).",
            count=len(unstated),
        )
    else:
        main = _res(
            cid,
            PASS,
            f"Every one of the {len(volumes)} claim(s) sits on a StorageClass whose "
            f"provisioner states encryption. {_COVERAGE}",
        )
    return [main, *out]


# ─── Compose host items ─────────────────────────────────────────────────────

_STATE_FIX = "docker exec deeptempo-backend chmod 600 /home/vigil/.vigil/{name}"
_NATIVE_STATE_FIX = "chmod 600 ~/.vigil/{name}"  # or under VIGIL_DIR
# The files the host scripts write to the host's State Directory, on both shapes;
# the rest of state/ is in the backend's volume on Compose.
_HOST_STATE = {
    "state/jwt_secret",
    "state/redis_password",
    "state/postgres_password",
    "state/postgres_app_password",
    "state/postgres_agent_password",
}
# scripts/medic/enable-compose.sh gives api_key root:10010 0640 on purpose: Medic
# and the backend read it through that group. Only an "other" bit fails it.
_GROUP_READ = {"medic/api_key"}


def _loose(f: dict) -> bool:
    if f["name"] in _GROUP_READ:
        return int(f["mode"], 8) & 0o027 != 0
    return not f["owner_only"]


def _file_fix(name: str, mode: str) -> str:
    if name.startswith("state/"):
        host = mode == "native" or name in _HOST_STATE
        fix = _NATIVE_STATE_FIX if host else _STATE_FIX
        tail = " (or under VIGIL_DIR)" if host else ""
        return "`" + fix.format(name=name.removeprefix("state/")) + "`" + tail
    if name.startswith("medic/"):
        base = name.removeprefix("medic/")
        mode = "640" if name in _GROUP_READ else "600"
        return f"`chmod {mode} ~/.vigil-medic/secrets/{base}` (or under VIGIL_MEDIC_SECRETS_DIR)"
    return "`chmod 600 .env` in the checkout"


def _marked(item: dict, host: bool = False) -> Optional[str]:
    """Why an item was not read, as a phrase, else None."""
    if item.get("state") != "not_collected":
        return None
    if host and item["reason"] == "needs_elevation":
        return _HOST_ELEVATION
    return _REASONS.get(item["reason"], "it was not collected")


def _unread(items: list[tuple[str, str]]) -> str:
    return "; ".join(
        f"{'the State Directory volume' if n == 'state' else n} ({r})" for n, r in items
    )


def _secret_files(survey: dict) -> dict[str, Any]:
    cid = "deployment.secret_files"
    if (why := _unavailable(survey, "files")) is not None:
        return _res(cid, NOT_CHECKED, why)
    files = survey["files"]
    unread = [(f["name"], r) for f in files if (r := _marked(f, True))]
    loose = [f for f in files if "mode" in f and _loose(f)]
    tail = f" Not read: {_unread(unread)}." if unread else ""
    if loose:
        return _res(
            cid,
            FAIL,
            f"{len(loose)} secret file(s) can be read by more than their owner: "
            + _names([f"{f['name']} (mode {f['mode']})" for f in loose])
            + "."
            + tail,
            "Run "
            + "; ".join(_file_fix(f["name"], survey["mode"]) for f in loose)
            + ".",
            count=len(loose),
        )
    if unread:
        return _res(cid, NOT_CHECKED, f"not checked: could not read {_unread(unread)}.")
    if not files:
        return _res(
            cid,
            NOT_CHECKED,
            "not checked: the survey found none of Vigil's secret files.",
        )
    return _res(
        cid,
        PASS,
        f"Each of the {len(files)} secret file(s) is readable by its owner only"
        + (
            " (Medic's api_key also by its documented group)"
            if any(f["name"] in _GROUP_READ for f in files)
            else ""
        )
        + ": "
        + _names([f["name"] for f in files])
        + ".",
    )


def _db_env_fix(file: str, names: list[str], mode: str) -> str:
    # Never the encrypted store: it outranks POSTGRES_PASSWORD_FILE, so the value would hide the file.
    s = "" if len(names) == 1 else "s"
    files = f"owner-only file{s} {_names([n.lower() for n in names])} in the State Directory"
    if file == "state/.env":
        return (
            f"Delete {_names(names)} from the State Directory's .env: the move to the "
            f"{files} never reads that .env, and the State Directory file{s} come"
            f"{'' if s else 's'} first, so the line{s} {'are' if s else 'is'} never used."
        )
    return (
        f"For {_names(names)}, run `./start.sh`"
        + (
            " (on Compose without start.sh, `./start.sh secrets` and then recreate the services)"
            if mode == "compose"
            else ""
        )
        + f": it writes the value to the {files} and deletes the line from the checkout's "
        ".env. If a line stays (a read-only .env, one a deploy tool rewrites, a key set "
        "twice, a value using an expansion), delete it by hand or stop whatever writes it: "
        "the file already holds the value."
    )


def _env_fix(file: str, names: list[str], mode: str) -> str:
    db = [n for n in names if n in DB_PASSWORD_NAMES]
    names = [n for n in names if n not in DB_PASSWORD_NAMES]
    fixes = [_db_env_fix(file, db, mode)] if db else []
    if not names:
        return " ".join(fixes)
    if file == "state/.env":
        keys = ", ".join(f'"{n}"' for n in names)
        fixes.insert(
            0,
            f"Move {_names(names)} into the encrypted store: as someone with platform.write, "
            f'`POST /api/config/secrets/migrate-to-encrypted` with `{{"keys": [{keys}]}}`.'
            + (
                " (scripts/migrate_dotenv_secrets.py run on the host does not reach the "
                "vigil_home volume.)"
                if mode == "compose"
                else ""
            ),
        )
    else:
        fixes.insert(
            0,
            f"Enter {_names(names)} in the console (Settings, the integration's form), which "
            "keeps credentials in the encrypted store, then delete those lines from the checkout's "
            ".env and run `./start.sh` so "
            + (
                "the containers drop them."
                if mode == "compose"
                else "Vigil's processes drop them."
            ),
        )
    return " ".join(fixes)


def _env_credentials(survey: dict, mode: str) -> dict[str, Any]:
    cid = "deployment.env_credentials"
    if (why := _unavailable(survey, "env_credentials")) is not None:
        return _res(cid, NOT_CHECKED, why)
    entries = survey["env_credentials"]
    unread = [(e["file"], r) for e in entries if (r := _marked(e, True))]
    held = [e for e in entries if e.get("names")]
    tail = f" Not read: {_unread(unread)}." if unread else ""
    if held:
        count = sum(len(e["names"]) for e in held)
        return _res(
            cid,
            FAIL,
            "Credentials sit in a plain .env: "
            + "; ".join(f"{e['file']} holds {_names(e['names'])}" for e in held)
            + "."
            + tail,
            " ".join(_env_fix(e["file"], e["names"], mode) for e in held),
            count=count,
        )
    if unread:
        return _res(cid, NOT_CHECKED, f"not checked: could not read {_unread(unread)}.")
    return _res(
        cid,
        PASS,
        "No integration credential or database password is set in "
        + (" or ".join(e["file"] for e in entries) or "a .env")
        + ".",
    )


def _fact(survey: dict, key: str) -> tuple[Optional[dict], Optional[str]]:
    """A host fact, or why it cannot be scored."""
    facts = survey.get("host_facts")
    if not isinstance(facts, dict) or key not in facts:
        return None, "not checked: not in the survey."
    fact = facts[key]
    if (why := _marked(fact, True)) is not None:
        return None, f"not checked: {why}. Read {fact['collected_utc']}."
    return fact, None


def _read(fact: dict) -> str:
    return f" Read {fact['collected_utc']}."


def _disk(survey: dict) -> dict[str, Any]:
    cid = "deployment.data_at_rest"
    fact, why = _fact(survey, "disk_encryption")
    if fact is None:
        return _res(cid, NOT_CHECKED, why)
    if fact["covered"]:
        what = (
            "FileVault is on for this Mac's disk"
            if fact["method"] == "filevault"
            else "A dm-crypt (LUKS) device sits under the filesystem that holds Docker's data root"
        )
        return _res(cid, PASS, f"{what}. {_COVERAGE}{_read(fact)}")
    seen = (
        "FileVault is off"
        if fact["method"] == "filevault"
        else "No dm-crypt (LUKS) device sits under the filesystem that holds Docker's data root"
    )
    if fact["covered"] is None:
        seen = "The survey could not tell whether disk encryption covers Docker's data"
    tool = (
        "turn on FileVault (System Settings, Privacy & Security)"
        if fact["method"] == "filevault"
        else "move Docker's data root onto a LUKS-encrypted volume (cryptsetup)"
    )
    return _res(
        cid,
        NEEDS_A_PERSON,
        f"{seen}. Encryption below the operating system (a self-encrypting drive, "
        f"the cloud provider's disk encryption) cannot be seen from it: a person has "
        f"to confirm it. {_COVERAGE}{_read(fact)}",
        f"If nothing below the OS encrypts it, {tool}. First back up with "
        "`scripts/vigil-backup.sh`, and expect downtime and a reboot.",
    )


def _time_sync(survey: dict) -> dict[str, Any]:
    cid = "deployment.time_sync"
    fact, why = _fact(survey, "time_sync")
    if fact is None:
        return _res(cid, NOT_CHECKED, why)
    fix = (
        "Turn on network time and name a source: `sudo timedatectl set-ntp true` with "
        "`NTP=` in /etc/systemd/timesyncd.conf, or a `server` line in chrony.conf "
        "(macOS: System Settings, General, Date & Time)."
    )
    if fact["synchronized"] is None:
        return _res(
            cid, NOT_CHECKED, f"not checked: the survey could not tell.{_read(fact)}"
        )
    if not fact["synchronized"]:
        return _res(cid, FAIL, f"The clock is not synchronised.{_read(fact)}", fix)
    if not fact["source"]:
        return _res(
            cid,
            NEEDS_A_PERSON,
            "The clock is synchronised, but the survey could not name its source: a "
            f"person has to confirm it is an authoritative one.{_read(fact)}",
            fix,
        )
    return _res(
        cid,
        PASS,
        f"The clock is synchronised to {fact['source']}.{_read(fact)}",
    )


def _runtime_api(survey: dict) -> dict[str, Any]:
    cid = "deployment.runtime_api"
    fact, why = _fact(survey, "runtime_api")
    if fact is None:
        return _res(cid, NOT_CHECKED, why)
    basis = "Read from dockerd's command line and /etc/docker/daemon.json."
    if not fact["tcp"]:
        return _res(
            cid,
            PASS,
            f"dockerd listens on its local socket only. {basis}{_read(fact)}",
        )
    if fact["tlsverify"]:
        return _res(
            cid,
            PASS,
            f"dockerd listens on TCP with tlsverify (mutual TLS). {basis}{_read(fact)}",
        )
    return _res(
        cid,
        FAIL,
        "dockerd listens on TCP without tlsverify: anyone who reaches the port "
        f"controls the host. {basis}{_read(fact)}",
        "Remove the `tcp://` entry from `hosts` in /etc/docker/daemon.json and any "
        "`-H tcp://` in dockerd's service unit, or set `tlsverify: true` with "
        "`tlscacert`, `tlscert` and `tlskey` (Docker's \"Protect the Docker daemon "
        'socket").',
    )


def host_checks(survey: dict) -> list[dict[str, Any]]:
    """The checks read from host_facts: Compose and native, [] on Helm."""
    if survey.get("mode") not in _HOST_SHAPES:
        return []
    return [_disk(survey), _time_sync(survey), _runtime_api(survey)]
