import sys
from pathlib import Path

# Spawned as ``python3 core/integrations/<vendor>/tool.py`` with a narrowed env,
# so the repo root is not on sys.path and PYTHONPATH is not forwarded. Add it
# here so the ``core.*`` imports below resolve; otherwise they fail at spawn.
_REPO_ROOT = str(Path(__file__).resolve().parents[3])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import asyncio
import copy
import hashlib
import json
import logging
import re
from datetime import datetime, timezone

import httpx
import mcp.types as types

from core.integrations._base.config import missing, resolve
from core.integrations._base.stdio import serve_stdio, tool_server
from core.integrations._base.tls import tls_verify
from core.integrations.tetragon.descriptor import TETRAGON

logger = logging.getLogger(__name__)

# Pinned: the facts in docs/tetragon.md were measured on this release.
VERSION = "v1.8.0"
API = "/apis/cilium.io/v1alpha1"
# Vigil's mark on the one kind of object it writes; anything without it is
# never written over or deleted.
MANAGED_BY = "app.kubernetes.io/managed-by"
VIGIL = "vigil"
ANNOTATION = "vigil.deeptempo.ai/"
# Measured on v1.8.0: a policy with no policy-mode option enforces.
MODE = "policy-mode"
# Actions that act on a process: without one, enforce mode changes nothing.
ENFORCING = frozenset({"Sigkill", "Override", "Signal", "NotifyEnforcer"})
REQUIRED = ("server_url", "token", "policies")
# The workload's controller, tried in this order; a pod's own labels last.
CONTROLLERS = (
    ("Deployment", "/apis/apps/v1", "deployments"),
    ("StatefulSet", "/apis/apps/v1", "statefulsets"),
    ("DaemonSet", "/apis/apps/v1", "daemonsets"),
    ("ReplicaSet", "/apis/apps/v1", "replicasets"),
    ("Job", "/apis/batch/v1", "jobs"),
)

_LABEL = re.compile(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?")
_SUBDOMAIN = re.compile(r"[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?")


def result(data):
    return [types.TextContent(type="text", text=json.dumps(data, indent=2))]


def listed(config) -> list:
    return [p for p in re.split(r"[\s,]+", str(config.get("policies") or "")) if p]


def workload_of(value) -> tuple[tuple[str, str] | None, str | None]:
    text = str(value or "").strip()
    if text.count("/") != 1:
        return None, f"workload {text!r} is not <namespace>/<name>"
    ns, name = text.split("/")
    if not _LABEL.fullmatch(ns):
        return None, f"namespace {ns!r} is not a DNS-1123 label"
    if not _SUBDOMAIN.fullmatch(name):
        return None, f"name {name!r} is not a DNS-1123 subdomain"
    return (ns, name), None


def copy_name(policy: str, name: str) -> str:
    """``vigil-<policy>-<name>-<hash>``: readable, and the hash keeps two
    pairs that join to the same text apart."""
    digest = hashlib.sha256(f"{policy}\n{name}".encode()).hexdigest()[:8]
    head = f"vigil-{policy}-{name}"[:240].rstrip("-.")
    return f"{head}-{digest}"


def containment_of(value) -> tuple[tuple[str, str] | None, str | None]:
    """``<namespace>/<object>`` as the contain answered it."""
    text = str(value or "").strip()
    parts, why = workload_of(text)
    if parts is None:
        return None, why.replace("workload", "containment", 1)
    if not parts[1].startswith("vigil-"):
        return None, f"{parts[1]!r} is not an object Vigil names"
    return parts, None


class Kube:
    # A contain makes up to ten requests inside the act's own 30 s.
    def __init__(self, config, timeout: float = 5):
        base = str(config["server_url"]).strip().rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"
        # resolve() returns every field, so verify_ssl is present-but-None when unset.
        verify = True if config.get("verify_ssl") is None else config.get("verify_ssl")
        self.client = httpx.Client(
            base_url=base,
            verify=tls_verify(verify, config.get("ca_cert_path")),
            timeout=timeout,
            headers={
                "Authorization": f"Bearer {config['token']}",
                "Accept": "application/json",
            },
        )

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.client.close()

    def get(self, path: str) -> tuple[dict | None, int, str | None]:
        """``(object, status, None)``; ``(None, status, why)`` on any other answer."""
        resp = self.client.get(path)
        if resp.status_code != 200:
            return None, resp.status_code, refusal(resp)
        try:
            obj = resp.json()
        except ValueError:
            obj = None
        if not isinstance(obj, dict):
            return None, 200, "the API server answered with no object"
        return obj, 200, None

    def send(self, method: str, path: str, body: dict) -> str | None:
        resp = self.client.request(
            method,
            path,
            content=json.dumps(body),
            headers={"Content-Type": "application/json"},
        )
        return None if resp.status_code in (200, 201, 202) else refusal(resp)


def refusal(resp: httpx.Response) -> str:
    """The API server's own Status message; it never echoes the token."""
    try:
        msg = str(resp.json().get("message") or "")
    except (ValueError, AttributeError):
        msg = ""
    if resp.status_code == 409:
        return (
            "the object changed since it was read (409 Conflict); nothing was written"
        )
    return f"the API server answered HTTP {resp.status_code}" + (
        f": {msg[:300]}" if msg else ""
    )


def ours(obj: dict) -> bool:
    return ((obj.get("metadata") or {}).get("labels") or {}).get(MANAGED_BY) == VIGIL


def mode_of(spec: dict) -> str:
    for opt in spec.get("options") or []:
        if isinstance(opt, dict) and opt.get("name") == MODE:
            return str(opt.get("value") or "")
    return "enforce"


def actions(node) -> set:
    """Every matchActions action anywhere in a spec."""
    found = set()
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "matchActions" and isinstance(value, list):
                found |= {a.get("action") for a in value if isinstance(a, dict)}
            else:
                found |= actions(value)
    elif isinstance(node, list):
        for item in node:
            found |= actions(item)
    return found


def setup_problem(policy: dict) -> str | None:
    """Why this listed policy cannot be copied to enforce, or None."""
    meta = policy.get("metadata") or {}
    what = f"{policy.get('kind')} {meta.get('name')!r}"
    if ours(policy):
        return f"{what} is one Vigil wrote, not one you listed"
    spec = policy.get("spec") or {}
    if mode_of(spec) != "monitor":
        return (
            f"{what} is not in monitor mode (set option {MODE}: monitor); "
            "Vigil enforces only a copy of an observing policy"
        )
    if not actions(spec) & ENFORCING:
        return (
            f"{what} holds no {', '.join(sorted(ENFORCING))} action, so enforcing "
            "it would stop nothing"
        )
    return None


def read_policy(kube: Kube, ns: str, name: str) -> tuple[dict | None, str | None]:
    """The listed policy: the cluster-wide TracingPolicy, else the
    TracingPolicyNamespaced of that name in the workload's namespace."""
    cluster, status, why = kube.get(f"{API}/tracingpolicies/{name}")
    if status != 404 and cluster is None:
        return None, f"TracingPolicy {name!r} could not be read ({why})"
    local, lstatus, lwhy = kube.get(
        f"{API}/namespaces/{ns}/tracingpoliciesnamespaced/{name}"
    )
    if lstatus != 404 and local is None:
        return None, f"TracingPolicyNamespaced {ns}/{name} could not be read ({lwhy})"
    if cluster and local and not ours(local):
        return None, (
            f"both TracingPolicy {name!r} and TracingPolicyNamespaced {ns}/{name} "
            "exist; Vigil will not guess which you listed"
        )
    if cluster or local:
        return cluster or local, None
    return None, f"no TracingPolicy {name!r} or TracingPolicyNamespaced {ns}/{name}"


def selects(selector) -> bool:
    """An empty selector would select every pod in the namespace."""
    return isinstance(selector, dict) and bool(
        selector.get("matchLabels") or selector.get("matchExpressions")
    )


def selector_of(
    kube: Kube, ns: str, name: str
) -> tuple[dict | None, str | None, str | None]:
    """``(selector, kind, None)``: the controller's selector, or a pod's labels."""
    found = []
    for kind, group, plural in CONTROLLERS:
        obj, status, why = kube.get(f"{group}/namespaces/{ns}/{plural}/{name}")
        if obj is not None:
            found.append((kind, (obj.get("spec") or {}).get("selector")))
        elif status != 404:
            return None, None, f"{kind} {ns}/{name} could not be read ({why})"
    if not found:
        pod, status, why = kube.get(f"/api/v1/namespaces/{ns}/pods/{name}")
        if pod is None:
            if status == 404:
                return (
                    None,
                    None,
                    f"no Deployment, StatefulSet, DaemonSet, ReplicaSet, Job or Pod {ns}/{name}",
                )
            return None, None, f"Pod {ns}/{name} could not be read ({why})"
        labels = (pod.get("metadata") or {}).get("labels") or {}
        found.append(("Pod", {"matchLabels": labels} if labels else None))
    if len(found) > 1:
        return (
            None,
            None,
            f"{ns}/{name} names a {' and a '.join(k for k, _ in found)}; Vigil will not guess",
        )
    kind, selector = found[0]
    if not selects(selector):
        return None, None, f"{kind} {ns}/{name} has no labels to select its pods by"
    return selector, kind, None


def contain(config, args) -> dict:
    parts, why = workload_of(args.get("workload"))
    if parts is None:
        return {"error": why, "state": "failed"}
    ns, name = parts
    policy = str(args.get("policy") or "").strip()
    allowed = listed(config)
    if policy not in allowed:
        return {
            "error": f"policy {policy!r} is not one Vigil may enforce "
            f"(listed: {', '.join(allowed)})",
            "state": "failed",
            "policy": policy,
        }
    obj_name = copy_name(policy, name)
    answer = {"workload": f"{ns}/{name}", "policy": policy}
    with Kube(config) as kube:
        source, why = read_policy(kube, ns, policy)
        if source is None:
            return {"error": why, "state": "failed", **answer}
        problem = setup_problem(source)
        if problem:
            return {"error": f"refused: {problem}", "state": "failed", **answer}
        selector, kind, why = selector_of(kube, ns, name)
        if selector is None:
            return {"error": why, "state": "failed", **answer}
        spec = copy.deepcopy(source.get("spec") or {})
        spec["options"] = [
            o
            for o in spec.get("options") or []
            if not (isinstance(o, dict) and o.get("name") == MODE)
        ] + [{"name": MODE, "value": "enforce"}]
        spec["podSelector"] = selector
        src_meta = source["metadata"]
        body = {
            "apiVersion": "cilium.io/v1alpha1",
            "kind": "TracingPolicyNamespaced",
            "metadata": {
                "name": obj_name,
                "namespace": ns,
                "labels": {MANAGED_BY: VIGIL},
                "annotations": {
                    f"{ANNOTATION}workload": f"{ns}/{name}",
                    f"{ANNOTATION}workload-kind": kind,
                    f"{ANNOTATION}policy": policy,
                    f"{ANNOTATION}source": f"{source.get('kind')}/{src_meta.get('name')}"
                    f"@{src_meta.get('resourceVersion')}",
                    f"{ANNOTATION}note": str(args.get("note") or "")[:200],
                    f"{ANNOTATION}at": datetime.now(timezone.utc).strftime(
                        "%Y-%m-%dT%H:%M:%SZ"
                    ),
                },
            },
            "spec": spec,
        }
        path = f"{API}/namespaces/{ns}/tracingpoliciesnamespaced"
        existing, status, why = kube.get(f"{path}/{obj_name}")
        if existing is not None:
            if not ours(existing):
                return {
                    "error": f"refused: {ns}/{obj_name} exists and is not Vigil's",
                    "state": "failed",
                    **answer,
                }
            # Written again on the version read; a 409 is the answer, not retried.
            body["metadata"]["resourceVersion"] = existing["metadata"][
                "resourceVersion"
            ]
            why = kube.send("PUT", f"{path}/{obj_name}", body)
        elif status == 404:
            why = kube.send("POST", path, body)
        if why:
            return {"error": why, "state": "failed", **answer}
    return {
        "success": True,
        "state": "requested",
        **answer,
        "containment": f"{ns}/{obj_name}",
        "workload_kind": kind,
        "pod_selector": selector,
        "message": f"{policy} written in enforce mode for {kind} {ns}/{name} as "
        f"TracingPolicyNamespaced {ns}/{obj_name}",
    }


def _ours_at(
    kube: Kube, ns: str, obj_name: str
) -> tuple[dict | None, dict, str | None, int]:
    """Vigil's object ``ns/obj_name``: ``(object, answer, why, status)``."""
    answer = {"containment": f"{ns}/{obj_name}"}
    obj, status, why = kube.get(
        f"{API}/namespaces/{ns}/tracingpoliciesnamespaced/{obj_name}"
    )
    if obj is not None and not ours(obj):
        return None, answer, f"refused: {ns}/{obj_name} is not Vigil's", 200
    if obj is not None:
        notes = obj["metadata"].get("annotations") or {}
        answer.update(
            workload=notes.get(f"{ANNOTATION}workload"),
            policy=notes.get(f"{ANNOTATION}policy"),
        )
    return obj, answer, why, status


def read(config, args) -> dict:
    parts, why = containment_of(args.get("containment"))
    if parts is None:
        return {"error": why, "state": "failed"}
    with Kube(config) as kube:
        obj, answer, why, status = _ours_at(kube, *parts)
    if obj is None:
        if status == 404:
            return {"success": True, "state": "gone", **answer}
        return {"error": why, "state": "failed", **answer}
    spec = obj.get("spec") or {}
    mode = mode_of(spec)
    # The API server is all Vigil can read: v1.8.0 reports no per-node load
    # state on the object (docs/tetragon.md), so stored in enforce mode with a
    # selector is as far as "contained" can honestly go.
    if mode != "enforce" or not selects(spec.get("podSelector")):
        # A state, not a call error, so Vigil reads it as failed.
        return {
            "reason": f"{answer['containment']} is no longer in enforce mode with a "
            "pod selector",
            "state": "failed",
            "mode": mode,
            **answer,
        }
    return {
        "success": True,
        "state": "contained",
        **answer,
        "mode": mode,
        "pod_selector": spec["podSelector"],
        "generation": obj["metadata"].get("generation"),
    }


def release(config, args) -> dict:
    """By the workload and policy the act ran with, so the copy's name is
    known even when the contain's answer was lost. The list is not checked:
    a policy taken off it since can still be released."""
    parts, why = workload_of(args.get("workload"))
    policy = str(args.get("policy") or "").strip()
    if parts is None or not _SUBDOMAIN.fullmatch(policy):
        return {"error": why or f"policy {policy!r} is not a name", "state": "failed"}
    ns, name = parts
    with Kube(config) as kube:
        obj, answer, why, status = _ours_at(kube, ns, copy_name(policy, name))
        if obj is None:
            if status == 404:
                return {
                    "success": True,
                    "state": "released",
                    "object_present": False,
                    **answer,
                    "message": f"{answer['containment']} was already gone",
                }
            return {"error": why, "state": "failed", **answer}
        meta = obj["metadata"]
        # Only the object read, as read: never one written over or relabelled since.
        why = kube.send(
            "DELETE",
            f"{API}/namespaces/{ns}/tracingpoliciesnamespaced/{meta['name']}",
            {
                "preconditions": {
                    "uid": meta["uid"],
                    "resourceVersion": meta["resourceVersion"],
                }
            },
        )
    if why:
        return {"error": why, "state": "failed", **answer}
    return {
        "success": True,
        "state": "released",
        "object_present": True,
        **answer,
        "message": f"{answer['containment']} deleted; {answer.get('policy')} observes "
        f"{answer.get('workload')} again",
    }


async def handle_list_tools():
    containment = {
        "type": "object",
        "properties": {
            "containment": {
                "type": "string",
                "description": "<namespace>/<object> as tg_contain_workload answered it",
            }
        },
        "required": ["containment"],
    }
    workload = {
        "type": "string",
        "description": "<namespace>/<name>: a Deployment, StatefulSet, "
        "DaemonSet, ReplicaSet, Job or Pod",
    }
    return [
        types.Tool(
            name="tg_contain_workload",
            description=(
                f"Enforce one listed Tetragon ({VERSION}) policy on one Kubernetes "
                "workload: write a Vigil-labelled TracingPolicyNamespaced in its "
                "namespace, a copy of the policy's spec in enforce mode whose "
                "podSelector is the workload controller's selector (or the pod's "
                "labels). Refuses an unlisted policy, one not in monitor mode, or "
                "one with no enforcing action. Answers 'requested' with "
                "containment, the object to read."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "workload": workload,
                    "policy": {
                        "type": "string",
                        "description": "A policy name listed in Settings",
                    },
                    "note": {"type": "string"},
                },
                "required": ["workload", "policy", "note"],
            },
        ),
        types.Tool(
            name="tg_read_containment",
            description=(
                "Read Vigil's copy: 'contained' while it is stored in enforce mode "
                "with a pod selector, 'gone' once it no longer exists, 'failed' "
                "otherwise. Tetragon reports no load state through the API server."
            ),
            inputSchema=containment,
        ),
        types.Tool(
            name="tg_release_workload",
            description=(
                "Delete Vigil's copy for this workload and policy, and only it, so "
                "the listed policy observes the workload again. Answers 'released' "
                "(also when it is already gone); refuses an object without Vigil's "
                "label."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "workload": workload,
                    "policy": {"type": "string"},
                    "note": {"type": "string"},
                },
                "required": ["workload", "policy"],
            },
        ),
    ]


_TOOLS = {
    "tg_contain_workload": contain,
    "tg_read_containment": read,
    "tg_release_workload": release,
}


async def handle_call_tool(name: str, arguments: dict | None):
    config = resolve(TETRAGON)
    absent = missing(config, *REQUIRED)
    if absent:
        return result(
            {
                "error": f"Tetragon not configured: missing {', '.join(absent)}",
                "state": "failed",
            }
        )
    tool = _TOOLS.get(name)
    if tool is None:
        return result({"error": f"Unknown tool: {name}"})
    try:
        return result(await asyncio.to_thread(tool, config, arguments or {}))
    except Exception as e:
        return result({"error": f"{type(e).__name__}: {e}", "state": "failed"})


server = tool_server("tetragon", handle_list_tools, handle_call_tool)


async def main():
    await serve_stdio(server)


if __name__ == "__main__":
    asyncio.run(main())
