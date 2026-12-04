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

PASS = "pass"
FAIL = "fail"
NOT_CHECKED = "not_checked"
NEEDS_A_PERSON = "needs_a_person"

# The command for each install shape the survey covers; Home shows these.
SURVEY_COMMANDS = {
    "compose": "sh scripts/vigil-support/vigil-support.sh survey",
    "helm": "sh scripts/vigil-support/vigil-support.sh survey --mode helm",
}
RUN_SURVEY = (
    f"Run `{SURVEY_COMMANDS['compose']}` on the Compose host, or "
    "`survey --mode helm` with kubectl and helm, and upload the file."
)
NOT_RUN = f"not checked: survey not run yet. {RUN_SURVEY}"
NOT_COVERED = "not checked: install shape not covered."
_REASONS = {
    "needs_elevation": "Docker refused this user; re-run the survey with sudo",
    "timed_out": "the read timed out",
    "refused": "the read was refused",
    "not_in_this_shape": "it does not apply to this install shape",
}
_RESTRICTED_CAPS = {"NET_BIND_SERVICE"}
# The documented exceptions (infra/helm/vigil/README.md, "Agent shell" and "MCP
# runner"; infra/docker/docker-compose.yml): root, with exactly these three.
_EXCEPTION_CAPS = {"SETUID", "SETGID", "KILL"}
_EXCEPTIONS = {
    "agent-shell": "drops each call to its own uid",
    "mcp-runner": "drops each MCP server to its own uid",
}
_PROXY = "medic-dockerproxy"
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


def ids(shape: Optional[str]) -> tuple[str, ...]:
    common = (
        "deployment.privileges",
        "deployment.docker_socket",
        "deployment.exposure",
    )
    helm = (
        "deployment.netpol",
        "deployment.netpol_enforced",
        "deployment.roles",
        "deployment.namespace_pss",
        "deployment.ingress_tls",
        "deployment.sa_token",
        "deployment.data_at_rest",
    )
    return common if shape == "compose" else common + helm


def score(survey: dict) -> list[dict[str, Any]]:
    """Every check one usable survey gives."""
    mode = survey["mode"]
    out = [
        *_privileges(survey, mode),
        *_docker_socket(survey, mode),
        _exposure(survey, mode),
    ]
    if mode == "helm":
        out += [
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
            *_data_at_rest(survey),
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


def _fix(mode: str, workload: str, keys: list[str]) -> str:
    where = (
        f"In infra/docker/docker-compose.yml (or an override file), on the {workload} service: "
        if mode == "compose"
        else f"In values.yaml, in the security context of {workload} (else the top-level ones): "
    )
    return where + "; ".join(_FIXES[mode][k] for k in keys) + "."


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
    by its container name in the chart's own workload (init containers are not)."""
    if mode == "compose":
        return c["workload"] if c["workload"] in _EXCEPTIONS else None
    name = c.get("container") or ""
    if name in _EXCEPTIONS and _base(c["workload"], (name,)):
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
            if set(adds) != _EXCEPTION_CAPS:
                problems.append(
                    (
                        "caps",
                        f"adds {_names(sorted(adds)) or 'no capabilities'}, not exactly SETUID, SETGID and KILL",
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
            _fix(mode, c["workload"], keys),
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
        return _res(
            check_id,
            PASS,
            f"Documented exception: it may run as root with only SETUID, SETGID and KILL, which {_EXCEPTIONS[exception]}. "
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
                if mode == "compose" and c["workload"] == _PROXY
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
        if mode == "compose"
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


# ─── exposure ───────────────────────────────────────────────────────────────


def _loopback(bind: str) -> bool:
    return ipaddress.ip_address(bind).is_loopback


def _exposure(survey: dict, mode: str) -> dict[str, Any]:
    cid = "deployment.exposure"
    if (why := _unavailable(survey, "ports")) is not None:
        return _res(cid, NOT_CHECKED, why)
    offenders: list[str] = []
    for p in survey["ports"]:
        if _loopback(p["bind"]):
            continue
        owner = p["owner"].removeprefix("deeptempo-")
        if mode == "compose":
            allowed = (p["port"] == _CONSOLE_PORT and owner == "backend") or (
                p["port"] == _WEBHOOK_PORT and owner in ("soc-daemon", "daemon")
            )
        else:  # a NodePort or LoadBalancer Service, by the Service's name
            allowed = _base(owner, ("backend", "daemon")) is not None
        if not allowed:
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
            else "Set the Service type to ClusterIP in values.yaml (`<component>.service.type`). "
            "Only the console and the daemon webhook Services may be NodePort or LoadBalancer."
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
            if mode == "compose"
            else "Only the console and daemon webhook Services are NodePort or LoadBalancer."
        ),
    )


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
