"""The pack lifecycle (F6): every way the active pack changes besides a plain load.

Built on loader.py (check, persist) and, like it, a set of functions with
everything as a parameter: no env, no clock, no config, no decision log, no engine.
Each operation returns an Outcome: refusal codes, or the `pack_event` dicts
(decision-record.schema.json) for the caller to record.

    start()               bundled seed/upgrade, then the add-on supplied with the install
    import_pack()         admin import, to the slot the file declares; a withdrawn
                          version needs `override`
    remove_addon()        the stored add-on is deleted
    revert()              last-known-good becomes active
    switch_to_bundled()   the release's bundled pack becomes active
    pack_state()          the API's PackState (minus suppression_7d), the one place it is computed

Every pack is held to pack_check, on start, revert and switch as on import; a stored
pack is not re-hashed against anything. The add-on (slot: addon, loader.py's addon.json)
has its own lineage and no last-known-good or revert: an older one goes back by remove,
then import. Its `addon_withdrawn` list (state.json) holds the versions start must not
load from the supplied file (see `_standing`). On disk, next to loader.py's active.json /
last-known-good.json / addon.json, under <data_dir>/packs/ (0600):
    state.json            withdrawn, addon_withdrawn, and per-pack provenance (source, imported_by,
                          activated_at) keyed by the sha256 of the pack file
A pre-2.0 install may leave a trust-root.dsse.json there, a revoked_notice in
state.json and a medic.signed-pack/v1 active file: the first two are ignored, and the
last reads as no active pack, so the bundled pack seeds.

Provenance is keyed by file hash, so after a crash between a swap and its state write an
entry that no longer matches is simply not found: source is then derived by comparing the
file with the bundled bytes, imported_by is null, and activated_at is the file's mtime.
Every write is temp -> fsync -> replace -> fsync-dir. State is written before the swap it
describes, so every crash point leaves a loadable active pack and loses no withdrawn entry.
A crash in switch_to_bundled between the swap and the last-known-good unlink leaves that
(unwithdrawn, still checked) file as a revert target. A crash between the state write and the swap of a revert/switch leaves the still-active
pack listed as withdrawn; _load_state() ignores withdrawn entries matching the active pack
and every operation re-reads state before it swaps, so the entry never comes back.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import yaml

from services.medic.contracts.pack_check import MAX_PACK_BYTES, Lineage, _ts, check_pack
from services.medic.packs import loader
from services.medic.packs.loader import (
    ACTIVE,
    ADDON,
    LAST_KNOWN_GOOD,
    _fsync_dir,
    _write_temp,
    catalog_entries,
    load_pack,
    packs_dir,
    persist_addon,
    read_active,
    read_addon,
    read_last_known_good,
    rule_ids,
    vet_pack,
)

log = logging.getLogger("services.medic")

STATE_FILE = "state.json"
TOLERATED = frozenset({"P-EXPIRED", "P-VIGIL"})  # all the bundled pack may be let off
WITHDRAWN_CAP = 50
_REF = ("id", "channel", "version")
# Lifecycle refusal codes (#2026 adds them to the OpenAPI refusal codes).
WITHDRAWN = "P-WITHDRAWN"
NO_TARGET = "P-NO-TARGET"
NO_ACTIVE = "P-NO-ACTIVE"
BUNDLED_ACTIVE = "P-BUNDLED-ACTIVE"
RULE_CLASH = "P-RULE-CLASH"
NOT_ADDON = "P-NOT-ADDON"  # a supplied file that isn't `slot: addon`
NO_ADDON = "P-NO-ADDON"
SIGNED_PACK = "medic.signed-pack/v1"  # pre-2.0 active file: read as no active pack


@dataclass
class Outcome:
    errors: list[tuple[str, str]] = field(default_factory=list)  # (code, message)
    events: list[dict] = field(default_factory=list)  # pack_event dicts, in order
    supplied: dict | None = (
        None  # start(): the supplied add-on file's facts (None: none)
    )

    @property
    def ok(self) -> bool:
        return not self.errors

    @property
    def codes(self) -> list[str]:
        return [c for c, _ in self.errors]


# ---- small helpers -------------------------------------------------------------


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _iso(t: datetime) -> str:
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sv(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))


def _ref(lin: Lineage | dict) -> dict:
    g = (lambda k: lin[k]) if isinstance(lin, dict) else (lambda k: getattr(lin, k))
    return {"id": g("id"), "channel": g("channel"), "version": g("version")}


def _refuse_all(errors: list[tuple[str, str]]) -> Outcome:
    for code, msg in errors:
        log.warning("pack lifecycle refused %s: %s", code, msg)
    return Outcome(errors=errors)


def _refuse(code: str, msg: str) -> Outcome:
    return _refuse_all([(code, msg)])


def _dir(data_dir: Path) -> Path:
    d = packs_dir(data_dir)
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    return d


def _replace(d: Path, name: str, data: bytes) -> None:
    """Durably put `data` at d/name: the old file is whole until the rename."""
    tmp = _write_temp(d, data)
    try:
        os.replace(tmp, d / name)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    _fsync_dir(d)


def _skipped(
    pack: dict, rules: list[str], reason: str = "needs_engine_minor", **slot
) -> list[dict]:
    return [
        {"event": "rule_skipped", "pack": pack, **slot, "rule": r, "reason": reason}
        for r in rules
    ]


def is_addon(data: bytes) -> bool:
    """Whether a pack file declares `slot: addon` (anything unreadable: base)."""
    try:
        return json.loads(data)["manifest"]["pack"].get("slot") == "addon"
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return False


# ---- state file ----------------------------------------------------------------


def _read_state(data_dir: Path) -> tuple[dict, bool]:
    """state.json as a dict, and whether it could be read (absent is readable)."""
    try:
        raw = json.loads((packs_dir(data_dir) / STATE_FILE).read_bytes())
    except FileNotFoundError:
        return {}, True
    except (OSError, ValueError, RecursionError):
        return {}, False
    if not isinstance(raw, dict):
        return {}, False
    held = raw.get("addon_withdrawn", [])  # holds of the wrong shape are lost holds
    return raw, isinstance(held, list) and len(_refs(held)) == len(held)


def _refs(raw: object) -> list[dict]:
    # an entry without a channel (an old state file) can match nothing: dropped
    return [
        w
        for w in (raw if isinstance(raw, list) else [])
        if isinstance(w, dict) and all(isinstance(w.get(k), str) for k in _REF)
    ]


def _load_state(data_dir: Path) -> dict:
    raw, readable = _read_state(data_dir)
    if not readable:
        log.error("pack state file unreadable; starting from empty state")
    st = {
        **raw,  # keys this version doesn't read (a pre-2.0 revoked_notice) are kept
        "withdrawn": _refs(raw.get("withdrawn")),
        "addon_withdrawn": _refs(raw.get("addon_withdrawn")),
        "packs": raw["packs"] if isinstance(raw.get("packs"), dict) else {},
    }
    active = read_active(data_dir)
    if active:  # see the module docstring: the active pack is never withdrawn
        st["withdrawn"] = [w for w in st["withdrawn"] if w != _ref(active.lineage)]
    return st


def _save_state(data_dir: Path, st: dict, *also_keep: bytes) -> None:
    """Persist; provenance is kept only for the files on disk now and `also_keep`."""
    keep = {
        _sha(s.data)
        for s in (
            read_active(data_dir),
            read_last_known_good(data_dir),
            read_addon(data_dir),
        )
        if s
    }
    keep |= {_sha(b) for b in also_keep}
    out = {**st, "packs": {k: v for k, v in st["packs"].items() if k in keep}}
    out["withdrawn"] = out["withdrawn"][-WITHDRAWN_CAP:]
    out["addon_withdrawn"] = out["addon_withdrawn"][-WITHDRAWN_CAP:]
    _replace(_dir(data_dir), STATE_FILE, json.dumps(out, indent=2).encode())


def _withdraw(st: dict, lin: Lineage) -> None:
    ref = _ref(lin)
    st["withdrawn"] = [w for w in st["withdrawn"] if w != ref] + [ref]


def _hold(st: dict, ref: dict) -> None:
    """The add-on version `ref` is held back: start won't load it from the supplied file."""
    st["addon_withdrawn"] = [w for w in st["addon_withdrawn"] if w != ref] + [ref]


def _provenance(data: bytes, st: dict, bundled: bytes | None, path: Path) -> dict:
    e = st["packs"].get(_sha(data))
    if e:
        return e
    try:  # no matching entry (crash, or never recorded): derive it
        at = _iso(datetime.fromtimestamp(path.stat().st_mtime, UTC))
    except OSError:
        at = "1970-01-01T00:00:00Z"
    src = "bundled" if bundled is not None and data == bundled else "admin_import"
    return {"source": src, "imported_by": None, "activated_at": at}


# ---- startup: seed, upgrade ------------------------------------------------------


def start(
    *,
    data_dir: Path,
    bundled: bytes | None,
    vigil_version: str,
    now: datetime,
    supplied: bytes | None = None,
) -> Outcome:
    """Run once at startup. Errors are why the bundled pack was not seeded or
    upgraded; the active pack, or only the watcher.* rules, keep running. Then the
    add-on file supplied with the install (None: none), which never adds an error."""
    d = _dir(data_dir)
    for tmp in d.glob(".pack.*"):  # temp files a crash left behind
        tmp.unlink(missing_ok=True)
    if _is_signed_pack(d / ACTIVE):
        log.warning("active pack is a pre-2.0 signed pack; read as no active pack")
    unreadable = not _read_state(data_dir)[1]  # before a save replaces it
    out = Outcome()
    _seed_or_upgrade(data_dir, bundled, out, vigil_version=vigil_version, now=now)
    for code in dict.fromkeys(out.codes):  # once per code
        msg = next(m for c, m in out.errors if c == code)
        log.error("bundled pack not seeded: %s %s", code, msg)
    if supplied is not None:
        try:
            _supplied_addon(
                data_dir, supplied, out, unreadable=unreadable,
                vigil_version=vigil_version, now=now,
            )  # fmt: skip
        except Exception as exc:  # noqa: BLE001 (a bad file never stops Medic)
            log.error("supplied add-on pack not loaded: %s", type(exc).__name__)
    return out


def _is_signed_pack(path: Path) -> bool:
    try:
        doc = json.loads(path.read_bytes())
    except (OSError, ValueError, RecursionError):
        return False
    return isinstance(doc, dict) and doc.get("format") == SIGNED_PACK


def _seed_or_upgrade(data_dir, bundled, out, *, vigil_version, now) -> None:
    if bundled is None:
        return
    active = read_active(data_dir)
    st = _load_state(data_dir)
    if active:
        b = loader._lineage(bundled)
        if (
            b is None
            or (b.id, b.channel) != (active.lineage.id, active.lineage.channel)
            or _sv(b.version) <= _sv(active.lineage.version)
        ):
            return  # lower, equal, other pack: the active pack stays
        if _ref(b) in st["withdrawn"]:
            log.info("bundled %s is withdrawn on this site; not upgrading", _ref(b))
            return
    res = load_pack(
        bundled, data_dir=data_dir, vigil_version=vigil_version, now=now,
        tolerate=TOLERATED,
    )  # fmt: skip
    if not res.ok:
        out.errors += res.errors
        return
    for code, msg in res.tolerated:
        log.warning("bundled pack installed despite %s: %s", code, msg)
    st["packs"][_sha(bundled)] = {
        "source": "bundled",
        "imported_by": None,
        "activated_at": _iso(now),
    }
    _save_state(data_dir, st)
    out.events += _activated(res, "bundled")


def _activated(
    res: loader.LoadResult, source: str, by: str | None = None
) -> list[dict]:
    i = res.imported
    pack = {"id": i["id"], "channel": i["channel"], "version": i["version"]}
    ev = {"event": "imported", "pack": pack, "previous": i["previous"] and _ref(i["previous"]),
          "source": source, "sha256": i["sha256"], "publisher": i["publisher"]}  # fmt: skip
    if by is not None:
        ev["by"] = by
    return [ev, *_skipped(pack, res.rule_skipped)]


def _standing(sup: dict, stored: loader.StoredPack | None, *, base: bool,
              held: list[dict], broken: bool, unreadable: bool = False) -> str:  # fmt: skip
    """What becomes of the supplied file at the next start, given the slot as it is.
    `stored`: the add-on if readable; `unreadable`: a stored file has no readable
    manifest (any valid file replaces it, a held-back version too); `broken`: it
    is readable but fails its checks (P-*)."""
    if sup["refused"]:
        return "refused"
    if not base:
        return "no_base"
    ref = sup["pack"]
    if stored is not None and sup["sha256"] == _sha(stored.data):
        return "same"
    if unreadable:
        return "loads_next_start"
    if ref in held:
        return "held_back"
    if stored is None:
        return "loads_next_start"
    if (stored.lineage.id, stored.lineage.channel) != (ref["id"], ref["channel"]):
        return "other_line"
    have, got = _sv(stored.lineage.version), _sv(ref["version"])
    if got > have or (got == have and broken):
        return "loads_next_start"
    return "different" if got == have else "older"


def _supplied_addon(
    data_dir: Path, data: bytes, out: Outcome, *, unreadable: bool,
    vigil_version: str, now: datetime,
) -> None:  # fmt: skip
    """Load the supplied add-on file into the slot when `_standing` says so. Checked
    like the base pack at start (expired or out of range runs); a refusal is logged
    once per code and changes nothing. State is written before the file, so an
    interrupted start never leaves an add-on without its origin."""
    base = read_active(data_dir)
    errors, res = vet_pack(
        data, vigil_version=vigil_version, now=now, lineage=None,
        tolerate=TOLERATED, base_catalog=catalog_entries(base and base.data),
    )  # fmt: skip
    lin = loader._lineage(data)
    reached = lin is not None and not _PRE_IDENTITY.intersection(c for c, _ in errors)
    sup = out.supplied = {
        "pack": _ref(lin) if reached else None,  # only a schema-checked identity
        "sha256": _sha(data) if 0 < len(data) <= MAX_PACK_BYTES else None,
        "refused": [],
        "removals_unreadable": unreadable,
    }
    if base is None:  # as an import is refused then; the file is not judged yet
        errors = [e for e in errors if e[0] in _PRE_IDENTITY]
    elif not errors:
        pack = res.manifest["pack"]
        if pack.get("slot") != "addon":
            errors = [(NOT_ADDON, "the file does not declare slot: addon")]
        elif pack["id"] == base.lineage.id:
            errors = [(RULE_CLASH, f"add-on id {pack['id']} is the base pack's")]
    if errors:
        sup["refused"] = list(dict.fromkeys(c for c, _ in errors))[:32]
        for code in sup["refused"]:
            log.error("supplied add-on pack not loaded: %s %s", code,
                      next(m for c, m in errors if c == code))  # fmt: skip
        return
    if base is None:
        log.warning("supplied add-on pack not loaded: no usable base pack")
        return
    stored, st = read_addon(data_dir), _load_state(data_dir)
    bad, _ = (
        vet_pack(stored.data, vigil_version=vigil_version, now=now, lineage=None,
                 tolerate=TOLERATED, base_catalog=catalog_entries(base.data))
        if stored else ([], None)
    )  # fmt: skip
    gone = (
        stored is None and (packs_dir(data_dir) / ADDON).exists()
    )  # no readable manifest
    if _standing(sup, stored, base=True, held=st["addon_withdrawn"], broken=bool(bad),
                 unreadable=gone) != "loads_next_start":  # fmt: skip
        return
    ref = _ref(pack)
    st["packs"][sup["sha256"]] = {
        "source": "bundled",
        "imported_by": None,
        "activated_at": _iso(now),
    }
    try:
        _save_state(data_dir, st, data)
        persist_addon(data_dir, data)
    except OSError as exc:  # a full disk: the stored add-on, if any, stays
        log.error("supplied add-on pack not stored: %s", type(exc).__name__)
        return
    log.info("add-on supplied with the install loaded %s/%s %s", ref["id"], ref["channel"], ref["version"])  # fmt: skip
    ev = {"event": "imported", "pack": ref, "slot": "addon",
          "previous": stored and _ref(stored.lineage), "source": "bundled",
          "sha256": sup["sha256"], "publisher": pack["publisher"]}  # fmt: skip
    out.events += [ev, *_skipped(ref, res.skipped_rules, slot="addon")]


# ---- admin operations ------------------------------------------------------------


def import_pack(
    data: bytes,
    *,
    data_dir: Path,
    vigil_version: str,
    now: datetime,
    by: str,
    override: bool = False,
    supplied: dict | None = None,
) -> Outcome:
    """Admin import. A version on `withdrawn` is refused unless `override`; so is a
    pack of another (id, channel) than the active one (P-LINEAGE, from the check).
    `override` does nothing else: an older version on the same line is P-DOWNGRADE.
    A file declaring `slot: addon` goes to the add-on slot instead (_import_addon)."""
    if is_addon(data):
        return _import_addon(
            data, data_dir=data_dir, vigil_version=vigil_version, now=now, by=by,
            override=override, supplied=supplied,
        )  # fmt: skip
    st = _load_state(data_dir)
    lin = loader._lineage(data)
    withdrawn = lin is not None and _ref(lin) in st["withdrawn"]
    previous = read_active(data_dir)
    line_change = (
        lin is not None
        and previous is not None
        and (lin.id, lin.channel) != (previous.lineage.id, previous.lineage.channel)
    )
    if withdrawn and not override:
        return _refuse(
            WITHDRAWN,
            f"{lin.id} {lin.version} was withdrawn here; override to re-import",
        )
    res = load_pack(
        data, data_dir=data_dir, vigil_version=vigil_version, now=now,
        override_lineage=withdrawn or (line_change and override),
    )  # fmt: skip
    if not res.ok:
        return Outcome(errors=res.errors)
    st["packs"][_sha(data)] = {
        "source": "admin_import",
        "imported_by": by,
        "activated_at": _iso(now),
    }
    if withdrawn:
        st["withdrawn"].remove(_ref(lin))
    _save_state(data_dir, st)
    events = _activated(res, "admin_import", by)
    if withdrawn or line_change:  # (override is set: it was refused or P-LINEAGE else)
        # `override` has no `source`, and `previous` is required (never null) there.
        ev = events[0]
        events[0] = {
            "event": "override",
            "pack": ev["pack"],
            "previous": ev["previous"],
            "sha256": ev["sha256"],
            "publisher": ev["publisher"],
            "by": by,
        }
    return Outcome(events=events)


def _import_addon(
    data: bytes,
    *,
    data_dir: Path,
    vigil_version: str,
    now: datetime,
    by: str,
    override: bool,
    supplied: dict | None,
) -> Outcome:
    """The add-on replaces the stored add-on, its only lineage; its log signals reach
    the active base pack's catalog; no rule id (nor its pack id) may be the base's.
    `supplied`: the file Medic read at its last start (see `_standing`)."""
    stored, base = read_addon(data_dir), read_active(data_dir)
    if base is None:
        return _refuse(NO_ACTIVE, "no active pack to run an add-on beside")
    lin = loader._lineage(data)
    if lin is not None and lin.id == base.lineage.id:
        # Asked before lineage, so a stored add-on never turns this into a
        # P-LINEAGE that `override` would then walk into the clash.
        return _refuse(RULE_CLASH, f"add-on id {lin.id} is the base pack's")
    line_change = (
        lin is not None
        and stored is not None
        and (lin.id, lin.channel) != (stored.lineage.id, stored.lineage.channel)
    )
    errors, res = vet_pack(
        data, vigil_version=vigil_version, now=now,
        lineage=stored.lineage if stored else None,
        override_lineage=line_change and override,
        base_catalog=catalog_entries(base.data),
    )  # fmt: skip
    if errors:
        return _refuse_all(errors)
    pack = res.manifest["pack"]
    clash = sorted(set(res.rules) & rule_ids(base.data))
    if clash:
        return _refuse(RULE_CLASH, f"the base pack also has rule(s) {clash}")
    st = _load_state(data_dir)
    ref = _ref(pack)
    st["addon_withdrawn"] = [w for w in st["addon_withdrawn"] if w != ref]
    if line_change:  # an override counts as removing the add-on it replaces
        _hold(st, _ref(stored.lineage))
    sup = supplied and not supplied["refused"] and supplied["pack"]
    if (
        sup
        and (sup["id"], sup["channel"]) == (ref["id"], ref["channel"])
        and _sv(ref["version"]) < _sv(sup["version"])
    ):  # older than the file: hold the file's version too
        _hold(st, sup)
    st["packs"][_sha(data)] = {
        "source": "admin_import",
        "imported_by": by,
        "activated_at": _iso(now),
    }
    _save_state(data_dir, st, data)  # state first: a crash never loses a hold
    persist_addon(data_dir, data)
    log.info("add-on imported %s %s/%s", pack["version"], pack["id"], pack["channel"])
    head = {"pack": ref, "slot": "addon",
            "previous": stored and _ref(stored.lineage)}  # fmt: skip
    common = {"sha256": _sha(data), "publisher": pack["publisher"], "by": by}
    if line_change:  # (override is set: P-LINEAGE else)
        ev = {"event": "override", **head, **common}
    else:
        ev = {"event": "imported", **head, "source": "admin_import", **common}
    return Outcome(events=[ev, *_skipped(ref, res.skipped_rules, slot="addon")])


def remove_addon(*, data_dir: Path, by: str, **_: object) -> Outcome:
    """The stored add-on is deleted: the base pack runs alone from the next tick. Its
    version is held back, so a start doesn't load it again from the supplied file."""
    stored = read_addon(data_dir)
    if stored is None:
        return _refuse(NO_ADDON, "no add-on pack is stored")
    try:
        publisher = json.loads(stored.data)["manifest"]["pack"]["publisher"]
    except (ValueError, KeyError, TypeError, RecursionError):
        publisher = "unknown"  # a hand-edited file: the event still needs an id
    st = _load_state(data_dir)
    _hold(st, _ref(stored.lineage))
    _save_state(data_dir, st)  # state first: a crash never loses the hold
    d = packs_dir(data_dir)
    (d / ADDON).unlink(missing_ok=True)
    _fsync_dir(d)
    _save_state(data_dir, st)  # its provenance goes with it
    log.info("add-on removed: %s", _ref(stored.lineage))
    ev = {"event": "removed", "pack": _ref(stored.lineage), "slot": "addon",
          "sha256": _sha(stored.data), "publisher": publisher, "by": by}  # fmt: skip
    return Outcome(events=[ev])


def revert(
    *,
    data_dir: Path,
    bundled: bytes | None,
    vigil_version: str,
    now: datetime,
    by: str,
) -> Outcome:
    """Last-known-good becomes active (re-checked with pack_check, strictly);
    the version reverted away from is withdrawn; last-known-good is left empty."""
    active, target = read_active(data_dir), read_last_known_good(data_dir)
    if active is None:
        return _refuse(NO_ACTIVE, "no active pack to revert from")
    if (
        target is None or target.data == active.data
    ):  # (a crashed import can leave a copy)
        return _refuse(NO_TARGET, "no last-known-good pack to revert to")
    errors, res = vet_pack(
        target.data, vigil_version=vigil_version, now=now, lineage=None,
        override_lineage=True,
    )  # fmt: skip
    if errors:
        return _refuse_all(errors)
    st = _load_state(data_dir)
    _withdraw(st, active.lineage)
    prov = _provenance(target.data, st, bundled, packs_dir(data_dir) / LAST_KNOWN_GOOD)
    st["packs"][_sha(target.data)] = {**prov, "activated_at": _iso(now)}
    _save_state(data_dir, st)  # state first
    d = packs_dir(data_dir)
    os.replace(
        d / LAST_KNOWN_GOOD, d / ACTIVE
    )  # one rename: always a loadable active pack
    _fsync_dir(d)
    return _switched(res, target.data, active, by)


def switch_to_bundled(
    *,
    data_dir: Path,
    bundled: bytes | None,
    vigil_version: str,
    now: datetime,
    by: str,
) -> Outcome:
    """The bundled pack becomes active (re-checked, with its exception); the version
    switched away from is withdrawn; last-known-good is left empty."""
    active = read_active(data_dir)
    if bundled is None:
        return _refuse(NO_TARGET, "this release has no bundled pack")
    if active is None:
        return _refuse(NO_ACTIVE, "no active pack to switch from")
    if active.data == bundled:
        return _refuse(BUNDLED_ACTIVE, "the bundled pack is already active")
    errors, res = vet_pack(
        bundled, vigil_version=vigil_version, now=now, lineage=None,
        override_lineage=True, tolerate=TOLERATED,
    )  # fmt: skip
    if errors:
        return _refuse_all(errors)
    st = _load_state(data_dir)
    _withdraw(st, active.lineage)
    st["packs"][_sha(bundled)] = {
        "source": "bundled",
        "imported_by": None,
        "activated_at": _iso(now),
    }
    _save_state(data_dir, st, bundled)  # state first
    d = packs_dir(data_dir)
    _replace(d, ACTIVE, bundled)
    (d / LAST_KNOWN_GOOD).unlink(missing_ok=True)
    _fsync_dir(d)
    return _switched(res, bundled, active, by)


def _switched(res, data: bytes, outgoing: loader.StoredPack, by: str) -> Outcome:
    pack = _ref(res.manifest["pack"])
    ev = {
        "event": "reverted",
        "pack": pack,
        "previous": _ref(outgoing.lineage),
        "sha256": _sha(data),
        "publisher": res.manifest["pack"]["publisher"],
        "by": by,
    }
    log.info("pack reverted: %s -> %s", ev["previous"], pack)
    return Outcome(events=[ev, *_skipped(pack, res.skipped_rules)])


# ---- PackState -------------------------------------------------------------------


# Reached the identity checks; anything stopping earlier never decides P-EXPIRED.
_PRE_IDENTITY = frozenset({"P-SIZE", "P-JSON", "P-SCHEMA", "P-FILES", "P-HASH"})
_CHECKED_CAP = 4  # active, previous, bundled, add-on
# (sha256, vigil_version) -> the facts check_pack decides without the clock.
_checked: dict[tuple[str, str], tuple[dict, datetime | None]] = {}


def _checked_facts(data: bytes, sha: str, vigil_version: str, now: datetime):
    """check_pack once per pack's bytes: keyed on content, so import, activate,
    rollback and withdraw need no clearing. `expires` stays a time, not a code."""
    key = (sha, vigil_version)
    hit = _checked.get(key)
    if hit is None:
        m = json.loads(data)["manifest"]
        res = check_pack(data, vigil_version=vigil_version, now=now)
        reached = not _PRE_IDENTITY.intersection(res.codes)
        base = {
            "pack": m["pack"],
            "vigil": m["vigil"],
            "in_vigil_range": "P-VIGIL" not in res.codes,
            "rules_skipped": len(res.skipped_rules),
        }
        hit = (base, _ts(m["pack"]["expires_at"]) if reached else None)
        while len(_checked) >= _CHECKED_CAP:
            _checked.pop(next(iter(_checked)))
        _checked[key] = hit
    return hit


def _facts(data: bytes, prov: dict, vigil_version: str, now: datetime) -> dict | None:
    """PackFacts from a stored file; stale is derived now (check_pack's P-EXPIRED)."""
    try:
        sha = _sha(data)
        base, expires = _checked_facts(data, sha, vigil_version, now)
        return {
            "pack": {**base["pack"]},
            "sha256": sha,
            "vigil": {**base["vigil"]},
            "source": prov["source"],
            "imported_by": prov["imported_by"],
            "activated_at": prov["activated_at"],
            "stale": expires is not None and expires <= now,
            "in_vigil_range": base["in_vigil_range"],
            "rules_skipped": base["rules_skipped"],
        }
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        log.error("stored pack file has no readable manifest")
        return None


def pack_state(
    *,
    data_dir: Path,
    bundled: bytes | None,
    vigil_version: str,
    now: datetime,
    addon_refused: Iterable[str] = (),
    supplied: dict | None = None,
) -> dict:
    """PackState from medic-api.openapi.yaml, without `suppression_7d` (a decision-store
    read, the API's). `bundled` is null while it is the active pack; its activated_at is
    the pack's created_at, as it has not been activated. `addon_refused`: the codes that
    kept the stored add-on out of the last load (the loader's, not recomputed here).
    `supplied`: the supplied add-on file's facts from the last start (`start`'s
    Outcome), set against the slot as it is now; the file is not read again."""
    st = _load_state(data_dir)
    d = packs_dir(data_dir)

    def stored(sp: loader.StoredPack | None, name: str) -> dict | None:
        if sp is None:
            return None
        return _facts(
            sp.data, _provenance(sp.data, st, bundled, d / name), vigil_version, now
        )

    active = read_active(data_dir)
    bundled_facts = None
    if bundled is not None and not (active and active.data == bundled):
        lin = loader._lineage(bundled)
        if lin:
            prov = {"source": "bundled", "imported_by": None, "activated_at": ""}
            bundled_facts = _facts(bundled, prov, vigil_version, now)
            if bundled_facts:
                bundled_facts["activated_at"] = bundled_facts["pack"]["created_at"]
    addon = read_addon(data_dir)
    addon_facts = stored(addon, ADDON)
    if addon_facts and active:  # plus its rules the base shadows
        try:
            shadowed = rule_ids(addon.data) & rule_ids(active.data)
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError,
                yaml.YAMLError):  # fmt: skip
            shadowed = set()
        addon_facts["rules_skipped"] += len(shadowed)
    refused = list(dict.fromkeys(addon_refused))[:32]
    return {
        "active": stored(active, ACTIVE),
        "previous": stored(read_last_known_good(data_dir), LAST_KNOWN_GOOD),
        "bundled": bundled_facts,
        "addon": addon_facts,
        "addon_refused": refused,
        "supplied_addon": supplied
        and {
            "pack": supplied["pack"],
            "sha256": supplied["sha256"],
            "status": _standing(
                supplied,
                addon,
                base=active is not None and NO_ACTIVE not in refused,
                held=st["addon_withdrawn"],
                broken=bool(refused),
                unreadable=addon is None
                and bool(refused),  # (addon_refused, no add-on)
            ),
            "refused": supplied["refused"],
            "removals_unreadable": supplied["removals_unreadable"],
        },
        "withdrawn": st["withdrawn"][-WITHDRAWN_CAP:],
    }
