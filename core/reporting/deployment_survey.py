"""The Deployment Survey an operator uploads, and the one row that keeps it.

The collectors are ``scripts/vigil-support/vigil-support.sh survey`` (format in
``scripts/vigil-support/README.md``, "Deployment survey"). The file is read as
data and rebuilt field by field: only known fields survive, every name is held to
the collectors' charsets, and the stored copy is never the uploaded bytes.

The row is written directly, never through the config service: that would copy
the survey into the config audit trail (``audit.read``, audit forwarding). The
trail carries the file's SHA-256, size and mode only.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from datetime import datetime
from typing import Any, Optional

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from core.config import get_settings, in_container
from core.storage.models import SystemConfig
from core.time import utcnow
from core.version import __version__

KEY = "deployment.survey"
FORMAT = "vigil-deployment-survey"
MAX_BYTES = 1024 * 1024  # a survey of a large release is tens of KB
MODES = ("compose", "helm", "native")  # native: start.sh or the systemd server
NOT_COLLECTED = "not_collected"
REASONS = (
    "needs_elevation",
    "timed_out",
    "refused",
    "not_in_this_shape",
    "in_docker_vm",
)

# Compose host, from the collector: letters, digits, . - _ or "unknown".
_HOST = re.compile(r"^[A-Za-z0-9._-]{1,253}$")
# A kube context name: letters, digits and . - _ : / @, up to 253 characters.
_CLUSTER = re.compile(r"^[A-Za-z0-9._:/@-]{1,253}$")
# A DNS-1123 label, which is what a namespace is.
_NAMESPACE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
# Service, container, workload, policy, binding and role names.
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
# RBAC names also carry colons (system:auth-delegator).
_RBAC = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$")
_BIND = re.compile(r"^[0-9A-Fa-f:.]{2,45}$")  # an IP literal, no scope id
_CAP = re.compile(r"^[A-Za-z_]{1,40}$")
_COLLECTED = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_SEC = {"default", "unconfined", "unset"}  # else a profile path, which is capped
_LABEL = re.compile(r"^[A-Za-z0-9._/-]{1,253}$")
_LABEL_VALUE = re.compile(r"^[A-Za-z0-9._-]{0,63}$")
# A provisioner (ebs.csi.aws.com, kubernetes.io/aws-ebs) and the values the
# collector keeps of the allow-listed encryption parameters.
_PROVISIONER = re.compile(r"^[A-Za-z0-9._/-]{1,253}$")
_ENC_KEYS = (
    "encrypted",
    "kmsKeyId",
    "disk-encryption-kms-key",
    "diskEncryptionSetID",
    "diskEncryptionType",
)
_ENC_VALUE = re.compile(r"^[A-Za-z0-9._-]{1,63}$")
_OPERATORS = ("In", "NotIn", "Exists", "DoesNotExist")
# Compose host items: the secret files the collector stats (README.md, "Host
# items"); "state" stands for the State Directory volume when it could not be
# read. jwt_secret, redis_password and postgres_* are read from the host's
# State Directory, so each can also carry its own not_collected marker.
_FILES = (
    "checkout/.env",
    "state",
    "state/secrets.enc",
    "state/master.key",
    "state/jwt_secret",
    "state/redis_password",
    "state/postgres_password",
    "state/postgres_app_password",
    "state/postgres_agent_password",
    "state/.env",
)
_MEDIC_FILE = re.compile(r"^medic/[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_MODE = re.compile(r"^[0-7]{3,4}$")
_ENV_FILES = ("checkout/.env", "state/.env")
_ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{0,127}$")
_SOURCE = re.compile(r"^[A-Za-z0-9._:-]{1,253}$")  # a time source: a host name or IP
_CAP_ITEMS = 500  # no list of a real release comes near this
# Release check: an image repository (host[:port]/path, no tag or digest), a
# sha256 digest, a git commit, the list's version (X.Y.Z or X.Y.Z-beta.DATE.RUN,
# no leading "v": the same string as Vigil's own version) and an OS/arch platform.
_REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,253}$")
_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,400}$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_COMMIT = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_VERSION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$")
_PLATFORM = re.compile(r"^[a-z0-9]+(?:/[A-Za-z0-9._-]+){1,2}$")


class Refused(Exception):
    """An upload that is not stored. ``str(exc)`` is one of the fixed reasons."""


def _refuse(reason: str) -> Refused:
    return Refused(reason)


def in_kubernetes() -> bool:
    """Whether this API runs in a Kubernetes pod (the smallest test there is)."""
    return bool(os.environ.get("KUBERNETES_SERVICE_HOST"))


def parse(raw: bytes) -> dict[str, Any]:
    """The survey rebuilt from ``raw``, or :class:`Refused` with the reason."""
    if len(raw) > MAX_BYTES:
        raise _refuse(f"The file is over {MAX_BYTES // 1024} KB.")
    try:
        doc = json.loads(
            raw.decode("utf-8"),
            parse_constant=lambda _c: (_ for _ in ()).throw(ValueError()),
        )
    except (ValueError, RecursionError):
        raise _refuse("Not a Deployment Survey: the file is not JSON.") from None
    if not isinstance(doc, dict) or doc.get("format") != FORMAT:
        raise _refuse("Not a Deployment Survey: run vigil-support.sh survey.")
    version = doc.get("format_version")
    if type(version) is not int or version != 1:
        raise _refuse("Not a Deployment Survey of format version 1; re-run the survey.")
    if doc.get("vigil_version") != __version__:
        raise _refuse(
            "The survey is from a different Vigil version; re-run the survey."
        )
    mode = doc.get("mode")
    if mode not in MODES:
        raise _refuse("The survey is for an install shape Vigil does not cover yet.")
    if get_settings().vigil_desktop_app:
        raise _refuse("This is the desktop app: a survey does not describe it.")
    if mode == "helm" and not in_kubernetes():
        raise _refuse("A Helm survey, but this Vigil is not running in Kubernetes.")
    if mode == "compose" and in_kubernetes():
        raise _refuse("A Compose survey, but this Vigil is running in Kubernetes.")
    if mode == "compose" and not in_container():
        raise _refuse(
            "A Compose survey, but this Vigil runs on its host (start.sh): "
            "run `survey --mode native`."
        )
    if mode == "native" and (in_container() or in_kubernetes()):
        raise _refuse(
            "A start.sh survey, but this Vigil is not running on its host: "
            "it runs in a container or in Kubernetes."
        )
    try:
        return _rebuild(doc, mode)
    except _Bad as exc:
        raise _refuse(f"The survey is malformed: {exc.args[0]}.") from None


class _Bad(Exception):
    pass


def repository(ref: str) -> str:
    """An image reference without its digest and tag (a registry port is kept)."""
    name = ref.split("@", 1)[0]
    head, _, last = name.rpartition("/")
    return f"{head}/{last.split(':', 1)[0]}" if head else last.split(":", 1)[0]


def _text(value: Any, pattern: re.Pattern, field: str) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise _Bad(field)
    return value


def _bool(value: Any, field: str, nullable: bool = False) -> Optional[bool]:
    if value is None and nullable:
        return None
    if not isinstance(value, bool):
        raise _Bad(field)
    return value


def _dict(value: Any, field: str) -> dict:
    if not isinstance(value, dict):
        raise _Bad(field)
    return value


def _items(value: Any, field: str) -> list:
    if not isinstance(value, list) or len(value) > _CAP_ITEMS:
        raise _Bad(field)
    return value


def _rebuild(doc: dict, mode: str) -> dict[str, Any]:
    collected = doc.get("collected_utc")
    if not isinstance(collected, str) or not _COLLECTED.fullmatch(collected):
        raise _Bad("collected_utc")
    try:
        datetime.strptime(collected, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise _Bad("collected_utc") from None
    out: dict[str, Any] = {
        "format": FORMAT,
        "format_version": 1,
        "vigil_version": __version__,
        "mode": mode,
        "collected_utc": collected,
        "elevated": _bool(doc.get("elevated"), "elevated"),
        "wsl2": False,
    }
    if mode != "helm":
        out["host"] = (
            _text(doc.get("host"), _HOST, "host") if doc.get("host") else "unknown"
        )
        out["wsl2"] = _bool(doc.get("wsl2", False), "wsl2")
    else:
        out["cluster"] = _text(doc.get("cluster"), _CLUSTER, "cluster")
        out["namespace"] = _text(doc.get("namespace"), _NAMESPACE, "namespace")
    # A list is real data or {"state": "not_collected", "reason": R}; a missing
    # key stays missing, which the scorer reads as "not in the survey".
    for key, build in _LISTS.items():
        if key not in doc:
            continue
        out[key] = _list(doc[key], key, build)
    out["release_list"] = _release_list(doc.get("release_list"))
    if mode == "native":
        out["checkout"] = _checkout(doc.get("checkout"))
    if "ns_labels" in doc:
        out["ns_labels"] = _ns_labels(doc["ns_labels"])
    if mode != "helm":
        for key, build in (("files", _file), ("env_credentials", _env_file)):
            if key in doc:
                out[key] = _list(doc[key], key, build)
        if "host_facts" in doc:
            out["host_facts"] = _host_facts(doc["host_facts"])
    return out


def _not_collected(value: Any, field: str) -> Optional[dict]:
    if not isinstance(value, dict) or (field == "ns_labels" and "state" not in value):
        return None  # ns_labels is itself a map; a list that is a map is refused later
    if value.get("state") != NOT_COLLECTED or value.get("reason") not in REASONS:
        raise _Bad(field)
    return {"state": NOT_COLLECTED, "reason": value["reason"]}


def _list(value: Any, field: str, build) -> Any:
    marker = _not_collected(value, field)
    if marker is not None:
        return marker
    return [build(_dict(item, field), field) for item in _items(value, field)]


def _checkout(value: Any) -> Optional[dict]:
    """start.sh: the checkout's commit and whether it has local changes, else None."""
    if value is None:
        return None
    ck = _dict(value, "checkout")
    return {
        "commit": _text(ck.get("commit"), _COMMIT, "checkout.commit"),
        "dirty": _bool(ck.get("dirty"), "checkout.dirty"),
    }


def _release_list(value: Any) -> Optional[dict]:
    """The operator's release list, rebuilt, null when not passed. A list that is
    malformed degrades to a refused marker and never refuses the upload."""
    if value is None:
        return None
    try:
        doc = _dict(value, "release_list")
        if "state" in doc:
            return _not_collected(doc, "release_list")
        images = []
        for item in _items(doc.get("images"), "release_list.images"):
            item = _dict(item, "release_list.images")
            platforms = []
            for p in _items(item.get("platforms"), "release_list.platforms"):
                p = _dict(p, "release_list.platforms")
                platform = p.get("platform")
                platforms.append(
                    {
                        "platform": (
                            platform
                            if isinstance(platform, str)
                            and _PLATFORM.fullmatch(platform)
                            else None
                        ),
                        "digest": _text(
                            p.get("digest"), _DIGEST, "release_list.digest"
                        ),
                    }
                )
            images.append(
                {
                    "name": _text(item.get("name"), _REF, "release_list.name"),
                    "vigil": _bool(item.get("vigil"), "release_list.vigil"),
                    "digest": _text(item.get("digest"), _DIGEST, "release_list.digest"),
                    "platforms": platforms,
                }
            )
        return {
            "version": _text(doc.get("version"), _VERSION, "release_list.version"),
            "commit": _text(doc.get("commit"), _COMMIT, "release_list.commit"),
            "images": images,
        }
    except _Bad:
        return {"state": NOT_COLLECTED, "reason": "refused"}


def _container(item: dict, field: str) -> dict:
    out: dict[str, Any] = {
        "workload": _text(item.get("workload"), _NAME, "containers.workload"),
        "container": (
            _text(item["container"], _NAME, "containers.container")
            if item.get("container")
            else None
        ),
    }
    # The image's repository and registry digest, for the release check; a value
    # that is not a name or a digest reads as unknown, never a refused upload.
    image = item.get("image")
    out["image"] = (
        repository(image)
        if isinstance(image, str) and _REPO.fullmatch(repository(image))
        else None
    )
    digest = item.get("image_digest")
    out["image_digest"] = (
        digest if isinstance(digest, str) and _DIGEST.fullmatch(digest) else None
    )
    # Helm: the digests its running pods hold. Absent from an older survey.
    if "running_digests" in item:
        running = item["running_digests"]
        out["running_digests"] = (
            None
            if running is None
            else [
                _text(d, _DIGEST, "containers.running_digests")
                for d in _items(running, "containers.running_digests")
            ]
        )
    # Only whether "user" names root is kept, never the string.
    user = item.get("user")
    out["user_root"] = isinstance(user, str) and user.split(":")[0].strip() in (
        "0",
        "root",
    )
    for key in (
        "privileged",
        "host_network",
        "host_pid",
        "host_ipc",
        "docker_socket_mount",
        "read_only_root",
    ):
        out[key] = _bool(item.get(key), f"containers.{key}", nullable=True)
    for key in ("run_as_non_root", "allow_privilege_escalation"):
        out[key] = _bool(item.get(key), f"containers.{key}", nullable=True)
    seccomp = item.get("seccomp")
    if seccomp is not None and not isinstance(seccomp, str):
        raise _Bad("containers.seccomp")
    out["seccomp"] = (
        None if seccomp is None else (seccomp if seccomp in _SEC else "profile")
    )
    for key in ("caps_add", "caps_drop"):
        caps = item.get(key)
        out[key] = (
            None
            if caps is None
            else [
                _text(c, _CAP, f"containers.{key}").upper().removeprefix("CAP_")
                for c in _items(caps, f"containers.{key}")
            ]
        )
    mounts = item.get("host_mounts")
    out["host_mounts"] = (
        None
        if mounts is None
        else [
            _mount(_dict(m, "containers.host_mounts"))
            for m in _items(mounts, "containers.host_mounts")
        ]
    )
    nets = item.get("networks")
    out["networks"] = (
        None
        if nets is None
        else [
            _network(_dict(n, "containers.networks"))
            for n in _items(nets, "containers.networks")
        ]
    )
    labels = item.get("labels")
    if labels is not None:
        out["labels"] = _labels(labels, "containers.labels")
    # Absent from a survey collected before it existed: the scorer says so.
    if "automount_token" in item:
        out["automount_token"] = _bool(
            item["automount_token"], "containers.automount_token", nullable=True
        )
    return out


def _mount(item: dict) -> dict:
    source = item.get("source")
    if not isinstance(source, str):
        raise _Bad("containers.host_mounts")
    # The path is not kept: only whether it is a container-runtime socket.
    return {
        # The runtimes' own sockets; another .sock is an ordinary host mount.
        "socket": source.rsplit("/", 1)[-1] in ("docker.sock", "podman.sock"),
        "read_only": _bool(item.get("read_only"), "containers.host_mounts", True),
    }


def _network(item: dict) -> dict:
    return {
        "name": _text(item.get("name"), _NAME, "containers.networks"),
        "internal": _bool(item.get("internal"), "containers.networks", True),
    }


def _labels(value: Any, field: str) -> dict[str, str]:
    labels = _dict(value, field)
    if len(labels) > _CAP_ITEMS:
        raise _Bad(field)
    return {
        _text(k, _LABEL, field): _text(v, _LABEL_VALUE, field)
        for k, v in labels.items()
    }


def _port(item: dict, field: str) -> dict:
    port = item.get("port")
    if type(port) is not int or not 0 < port < 65536:
        raise _Bad("ports.port")
    proto = item.get("proto")
    if proto not in ("tcp", "udp", "sctp"):
        raise _Bad("ports.proto")
    bind = item.get("bind")
    if bind == "":
        # A published port with no host address is every address.
        bind = str(ipaddress.IPv4Address(0))
    try:
        if not isinstance(bind, str) or not _BIND.fullmatch(bind):
            raise ValueError
        ipaddress.ip_address(bind)
    except ValueError:
        raise _Bad("ports.bind") from None
    return {
        "owner": _text(item.get("owner"), _NAME, "ports.owner"),
        "port": port,
        "proto": proto,
        "bind": bind,
    }


def _excluded(item: dict, field: str) -> dict:
    return {"container": _text(item.get("container"), _NAME, field)}


def _service(item: dict, field: str) -> dict:
    return {
        "name": _text(item.get("name"), _NAME, "services.name"),
        "type": _text(item.get("type"), _NAME, "services.type"),
    }


def _netpol(item: dict, field: str) -> dict:
    sel = _dict(item.get("pod_selector"), "netpols.pod_selector")
    exprs = []
    for e in _items(sel.get("match_expressions") or [], "netpols.pod_selector"):
        e = _dict(e, "netpols.pod_selector")
        if e.get("operator") not in _OPERATORS:
            raise _Bad("netpols.pod_selector")
        values = _items(e.get("values") or [], "netpols.pod_selector")
        exprs.append(
            {
                "key": _text(e.get("key"), _LABEL, "netpols.pod_selector"),
                "operator": e["operator"],
                "values": [
                    _text(v, _LABEL_VALUE, "netpols.pod_selector") for v in values
                ],
            }
        )
    return {
        "name": _text(item.get("name"), _NAME, "netpols.name"),
        "pod_selector": {
            "match_labels": _labels(
                sel.get("match_labels") or {}, "netpols.pod_selector"
            ),
            "match_expressions": exprs,
        },
    }


def _role(item: dict, field: str) -> dict:
    scope = item.get("scope")
    if scope not in ("namespace", "cluster"):
        raise _Bad("roles.scope")
    return {
        "binding": _text(item.get("binding"), _RBAC, "roles.binding"),
        "role": _text(item.get("role"), _RBAC, "roles.role"),
        "role_kind": _text(item.get("role_kind"), _NAME, "roles.role_kind"),
        "service_account": _text(
            item.get("service_account"), _NAME, "roles.service_account"
        ),
        "scope": scope,
    }


def _ingress(item: dict, field: str) -> dict:
    return {
        "name": _text(item.get("name"), _NAME, "ingress.name"),
        "tls": _bool(item.get("tls"), "ingress.tls"),
    }


def _volume(item: dict, field: str) -> dict:
    def opt(key: str, pattern: re.Pattern) -> Optional[str]:
        value = item.get(key)
        return None if value is None else _text(value, pattern, f"volumes.{key}")

    enc = item.get("encryption")
    if enc is not None:
        enc = _dict(enc, "volumes.encryption")
        if not set(enc) <= set(_ENC_KEYS):
            raise _Bad("volumes.encryption")
        enc = {k: _text(v, _ENC_VALUE, "volumes.encryption") for k, v in enc.items()}
    return {
        "claim": _text(item.get("claim"), _NAME, "volumes.claim"),
        "workload": opt("workload", _NAME),
        "storage_class": opt("storage_class", _NAME),
        "provisioner": opt("provisioner", _PROVISIONER),
        "encryption": enc,
    }


def _marker(item: dict, field: str) -> Optional[dict]:
    """An item the collector could not read: its fixed reason, else None."""
    if "state" not in item:
        return None
    if item["state"] != NOT_COLLECTED or item.get("reason") not in REASONS:
        raise _Bad(field)
    return {"state": NOT_COLLECTED, "reason": item["reason"]}


def _file(item: dict, field: str) -> dict:
    name = item.get("name")
    if name not in _FILES and not (
        isinstance(name, str) and _MEDIC_FILE.fullmatch(name)
    ):
        raise _Bad("files.name")
    if (marker := _marker(item, "files")) is not None:
        return {"name": name, **marker}
    mode = _text(item.get("mode"), _MODE, "files.mode")
    # Recomputed from the mode, never taken from the file.
    return {"name": name, "mode": mode, "owner_only": int(mode, 8) & 0o077 == 0}


def _integration_names() -> frozenset[str]:
    from core.integrations.integration_secrets import INTEGRATION_SECRET_FIELDS

    return frozenset(
        env for fields in INTEGRATION_SECRET_FIELDS.values() for env in fields.values()
    )


# Since the move to owner-only files, a database password left in .env counts too.
DB_PASSWORD_NAMES = frozenset(
    ("POSTGRES_PASSWORD", "POSTGRES_APP_PASSWORD", "POSTGRES_AGENT_PASSWORD")
)


def _env_file(item: dict, field: str) -> dict:
    name = item.get("file")
    if name not in _ENV_FILES:
        raise _Bad("env_credentials.file")
    if (marker := _marker(item, "env_credentials")) is not None:
        return {"file": name, **marker}
    names = [
        _text(n, _ENV_NAME, "env_credentials.names")
        for n in _items(item.get("names"), "env_credentials.names")
    ]
    # Integration credentials and database passwords; Redis, Bifrost and the
    # other keys Compose needs stay.
    wanted = _integration_names() | DB_PASSWORD_NAMES
    return {"file": name, "names": sorted({n for n in names if n in wanted})}


def _host_facts(value: Any) -> dict:
    facts = _dict(value, "host_facts")
    out: dict[str, Any] = {}
    for key in ("disk_encryption", "time_sync", "runtime_api"):
        if key not in facts:
            continue
        fact = _dict(facts[key], f"host_facts.{key}")
        collected = _text(
            fact.get("collected_utc"), _COLLECTED, f"host_facts.{key}.collected_utc"
        )
        if (marker := _marker(fact, f"host_facts.{key}")) is not None:
            out[key] = {**marker, "collected_utc": collected}
            continue
        if key == "disk_encryption":
            method = fact.get("method")
            if method not in ("dm-crypt", "filevault"):
                raise _Bad("host_facts.disk_encryption.method")
            got = {
                "covered": _bool(fact.get("covered"), f"{key}.covered", True),
                "method": method,
            }
        elif key == "time_sync":
            source = fact.get("source")
            got = {
                "synchronized": _bool(fact.get("synchronized"), f"{key}.sync", True),
                "source": (
                    None if source is None else _text(source, _SOURCE, f"{key}.source")
                ),
            }
        else:
            got = {
                "tcp": _bool(fact.get("tcp"), f"{key}.tcp"),
                "tlsverify": _bool(fact.get("tlsverify"), f"{key}.tlsverify"),
            }
        out[key] = {**got, "collected_utc": collected}
    return out


def _ns_labels(value: Any) -> Any:
    marker = _not_collected(value, "ns_labels")
    if marker is not None:
        return marker
    labels = _dict(value, "ns_labels")
    if len(labels) > _CAP_ITEMS:
        raise _Bad("ns_labels")
    # Only the Pod Security labels, the only ones the collector reads.
    return {
        _text(k, _LABEL, "ns_labels"): _text(v, _LABEL_VALUE, "ns_labels")
        for k, v in labels.items()
        if k.partition("/")[0] == "pod-security.kubernetes.io"
    }


_LISTS = {
    "containers": _container,
    "ports": _port,
    "excluded_containers": _excluded,
    "services": _service,
    "netpols": _netpol,
    "roles": _role,
    "ingress": _ingress,
    "volumes": _volume,
}


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def store(session: Session, survey: dict, digest: str) -> None:
    """Replace the one row. Written directly, as the breached-list import is."""
    value = {"survey": survey, "sha256": digest, "uploaded_at": utcnow().isoformat()}
    session.execute(
        insert(SystemConfig)
        .values(
            key=KEY,
            value=value,
            description="Deployment Survey: the latest upload",
            config_type="reporting",
        )
        .on_conflict_do_update(index_elements=["key"], set_={"value": value})
    )


def stored(session: Session) -> Optional[dict]:
    row = session.get(SystemConfig, KEY)
    value = dict(row.value or {}) if row else {}
    return value if isinstance(value.get("survey"), dict) else None


def summary(row: Optional[dict]) -> dict[str, Any]:
    """Where the stored survey is from, for the read endpoint."""
    if row is None:
        return {"present": False}
    survey = row["survey"]
    return {
        "present": True,
        "collected_utc": survey.get("collected_utc"),
        "uploaded_at": row.get("uploaded_at"),
        "mode": survey.get("mode"),
        "host": survey.get("host"),
        "cluster": survey.get("cluster"),
        "namespace": survey.get("namespace"),
        "vigil_version": survey.get("vigil_version"),
        "elevated": survey.get("elevated"),
        "wsl2": survey.get("wsl2"),
        "stale": survey.get("vigil_version") != __version__,
        "sha256": row.get("sha256"),
    }
