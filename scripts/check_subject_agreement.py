#!/usr/bin/env python3
# Gates that the three copies of the subject rule agree on what a start may name as a
# subject (epic #6271, Decision 2): Python (core/workflows/hypothesis_subjects.py), the
# hunt harness (parseSubject in services/agent/plugins/hunt/entities.ts) and the console
# run form (clients/web/src/screens/workflows/subjects.ts). A start refused by one and
# accepted by another is either a run that dies at huntSpec after it was queued, or a
# subject the form blocks that the server would have taken.
#
# It RUNS all three on the same inputs and compares what they did, in both directions:
# accepted or refused, the reason when refused, and the key when accepted (Python and
# harness). It holds inputs only, never expected answers, so a rule changed in all three
# passes without editing this file. Only moving an entry point (below, and in the
# driver) needs an edit here.
#
# Needs `npm ci` in services/agent (for tsx). Run from anywhere.

from __future__ import annotations

import importlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AGENT = ROOT / "services" / "agent"
DRIVER = ROOT / "scripts" / "subject_agreement_driver.mts"
sys.path.insert(0, str(ROOT))

# Python's entry points, by module. The harness's and the console's are in the driver.
ENTRY_POINTS = {
    "core.workflows.hypothesis_subjects": ["subject_refusal"],
    "core.memory.entity_keys": ["normalise_key"],
}

SHOWN = 10
SHA224, SHA256, SHA512 = "a" * 56, "b" * 64, "c" * 128

# (rule, inputs). The rule names what a mismatch on these inputs points at.
SUBJECTS: list[tuple[str, str]] = []


def subject(rule: str, *inputs: str) -> None:
    SUBJECTS.extend((rule, i) for i in inputs)


subject(
    "domain and email: any dotted value, no TLD check",
    "domain:dc01.ad.example", "email:svc@dc01.ad.example", "domain:evil.invalid", "domain:backup.zip",
    "domain:Evil[.]Example[.]com", "email:bob[at]example.invalid", "domain:a.b", "domain:nodot", "email:nobody",
    "domain:com", "email:bob@example", "domain:\"\"", "domain:.",
)
subject(
    "hash: 32, 40, 56, 64, 96 or 128 hex characters",
    f"hash:{'a' * 32}", f"hash:{'a' * 40}", f"hash:{SHA224}", f"hash:{SHA256}", f"hash:{'d' * 96}", f"hash:{SHA512}",
    f"hash:{'A' * 64}", f"hash:{'a' * 33}", f"hash:{'a' * 31}", f"hash:{'a' * 129}", f"hash:{'g' * 32}", "hash:abc123",
)
subject(
    "ip: an address, no wildcards",
    "ip:10.0.0.1", "ip:10.0.0.*", "ip:10.0.*.*", "ip:::1", "ip:2001:DB8::1", "ip:fe80::1%eth0", "ip:203.0.113.999",
    "ip:1.2.3", "ip:not-an-ip", "ip:1[.]2[.]3[.]4",
    "ip:fe80::1%eth_0", "ip:fe80::1%eth 0", "ip:fe80::1%é", "ip:fe80::1%a:b", "ip:fe80::1%", "ip:1.2.3.4%eth0", "ip:10.0.0.0/24", "ip:::ffff:1.2.3.4", "ip:01.2.3.4",
)
subject(
    "placeholders refused for every type",
    "host:-", "host:null", "user:null", "ip:-", "domain:-", "hash:null", "url:-", "process:NULL", "host:", "host: ", "host:\ufeff",
)
subject(
    "type: known list, split on the first colon",
    "host:dc01", "HOST:DC01", " host : dc01 ", "mutex:Global\\Foo", "tool:ip", "tool:vigil", "ipp:1.2.3.4",
    "dc01.ad.example", "nocolon", ":x", "", ":", "url:https://x.com:8080/a:b", "ip:::1",
)
subject(
    "every other known type: accepted",
    "user:Alice@CORP", "arn:NULL", "aws_key:Null", "user:NULL", "process:/usr/bin/python3", "process:C:\\Windows\\cmd.exe", "agent:Svc/Hunt",
    "arn:arn:aws:iam::123456789012:role/Admin", "aws_key:AKIAIOSFODNN7EXAMPLE", "url:hxxp://evil[.]com/a",
    "gcp_resource://storage.googleapis.com/projects/_/buckets/Payroll", "gcp_resource:NULL", "GCP_RESOURCE:Null",
    "azure_resource:/subscriptions/0000AAAA-1111-2222-3333-444455556666/resourceGroups/RG/", "AZURE_RESOURCE:NULL",
    "azure_resource:Null/", "azure_resource:/", "azure_resource:-//",
    "workload:Payments/Checkout", "WORKLOAD:NULL", "workload:Null", "workload:-",
)
subject(
    "edge trim and defang before the rule",
    *(f"{kind}:{c}{value}{c}" for c in ("\ufeff", "\x1c", "\x85", "\xa0", "\u3000", " ", "\t")
      for kind, value in (("host", "dc01"), ("host", ""), ("ip", "10.0.0.1"), ("domain", "dc01.ad.example"))),
)


def run_harness(payload: dict) -> dict:
    exe = AGENT / "node_modules" / ".bin" / "tsx"
    if not exe.exists():
        sys.exit(f"subject agreement: {exe} is missing; run `npm ci` in services/agent first")
    done = subprocess.run(
        [str(exe), str(DRIVER)], cwd=AGENT, input=json.dumps(payload), capture_output=True, text=True,
    )
    try:
        return json.loads(done.stdout)
    except ValueError:
        sys.exit(f"subject agreement: the harness driver failed to run\n{done.stdout}\n{done.stderr}")


def load_python() -> tuple[dict, list[str]]:
    found: dict = {}
    missing: list[str] = []
    for module, names in ENTRY_POINTS.items():
        try:
            mod = importlib.import_module(module)
        except Exception as error:  # a moved or broken module is reported by name
            missing.append(f"{', '.join(names)} ({module} would not import: {error})")
            continue
        for name in names:
            if hasattr(mod, name):
                found[name] = getattr(mod, name)
            else:
                missing.append(f"{name} ({module})")
    return found, missing


def main() -> int:
    py, py_missing = load_python()
    ts = run_harness({"subjects": [i for _, i in SUBJECTS]})
    versions = f"node {ts['node']}, python {sys.version.split()[0]}"
    if ts["missing"] or py_missing:
        print("subject agreement: an entry point the check reaches a copy through has moved\n")
        for name in ts["missing"]:
            print(f"  harness / console: {name}")
        for name in py_missing:
            print(f"  python: {name}")
        print("\nUpdate the entry point in scripts/check_subject_agreement.py (Python) or")
        print("scripts/subject_agreement_driver.mts (harness, console) to where it lives now.")
        return 1

    failures: list[tuple[str, str]] = []
    for (rule, raw), harness, console in zip(SUBJECTS, ts["harness"], ts["console"]):
        refused = py["subject_refusal"](raw)
        python = {"refused": refused} if refused else {"key": py["normalise_key"](raw)}
        # The console only says whether and why, so it is held to that.
        same_key = harness.get("key") == python.get("key")
        if harness.get("refused") != python.get("refused") or not same_key or console.get("refused") != python.get("refused"):
            failures.append((rule, f"  [{rule}] {raw!r}\n      python : {python}\n      harness: {harness}\n      console: {console}"))

    if failures:
        print(f"subject agreement: FAIL, {len(failures)} disagreement(s) between the three copies ({versions})\n")
        shown: dict[str, int] = {}
        for rule, report in failures:
            shown[rule] = shown.get(rule, 0) + 1
            if shown[rule] <= SHOWN:
                print(report)
        for rule, count in shown.items():
            if count > SHOWN:
                print(f"  [{rule}] ... and {count - SHOWN} more inputs")
        print(
            "\nPython (core/workflows/hypothesis_subjects.py), the harness (parseSubject in"
            "\nservices/agent/plugins/hunt/entities.ts) and the console"
            "\n(clients/web/src/screens/workflows/subjects.ts) must accept and refuse the same"
            "\nsubjects, with the same reason. Make the same change in each."
        )
        return 1

    print(f"subject agreement: ok ({len(SUBJECTS)} subjects; {versions})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
