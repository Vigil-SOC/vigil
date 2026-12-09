"""Upgrade windows (semantics.md §7): while one is open, pending can't promote.

A window opens when the `version` signal changes, or when restart markers for two or
more Vigil services fall within 5 min of each other (a counter epoch change, a
`…started_at` change, an `…uptime_seconds` drop). A restart Medic recorded is not a
marker: `note_recorded` covers that service for the next 5 min, and an epoch that
starts with `medic-restart:` is the same fact on a vector. A `version` change still
opens a window. The window lasts 15 min after the last such marker, but a chain of
windows (each marker before the window it extends has closed) holds for at most 60
min after the chain's first marker, sensor-blind included (⚑ S4b2-6). Everything
here is persisted state: the last value of each marker series, each service's newest
restart, the window's end and its chain's start, and a recorded restart's time.
"""

from __future__ import annotations

import re

from services.medic.engine.history import RETIRE_S, gkey

_CONTAINER_ID_EPOCH = re.compile(r"^container:[0-9a-f]{12}(?::[0-9]+)?$")

WINDOW_S = 900  # 15 min after the last restart (§7, ⚑ 4)
CAP_S = 3600  # a chain of windows holds no longer than this after its first marker
TOGETHER_S = 300  # restarts of 2+ services within 5 min of each other
NOT_VIGIL = {"medic", "medic-gateway", "host"}  # their restarts aren't an upgrade
# A vector stamps this on the epoch of a restart Medic recorded.
MEDIC_EPOCH = "medic-restart:"


class UpgradeWatch:
    def __init__(self, state: dict | None) -> None:
        state = state or {}
        self.until: float | None = state.get("until")  # the chain's uncapped end
        self.since: float | None = state.get("since")  # the chain's first marker
        if self.until is not None and self.since is None:  # state from before the cap
            self.since = self.until - WINDOW_S
        self.marks: dict[str, list] = state.get("marks", {})  # series -> [t, value]
        self.restarts: dict[str, float] = state.get("restarts", {})  # service -> t
        # service -> when Medic recorded a restart; markers until +TOGETHER_S don't count
        self.excused: dict[str, float] = state.get("excused", {})

    def state(self) -> dict:
        # Copy `excused`: note_recorded replaces the dict from the API thread.
        return {"until": self.until, "since": self.since} | {
            "marks": self.marks,
            "restarts": self.restarts,
            "excused": dict(self.excused),
        }

    def note_recorded(self, service: str, t: float) -> None:
        """A restart Medic just recorded is not a marker (§7)."""
        self.excused = {**self.excused, service: t}

    def restore_excuse(self, service: str, previous: float | None) -> None:
        """Drop an excuse for a restart that did not happen."""
        nxt = dict(self.excused)
        if previous is None:
            nxt.pop(service, None)
        else:
            nxt[service] = previous
        self.excused = nxt

    def prune(self, now: float) -> None:
        """Drop marks not read for RETIRE_S: churning label values (container ids)
        would otherwise grow them forever. Not the rule horizon: a sensor blind for
        longer but under RETIRE_S must still see its new value open a window."""
        self.marks = {s: m for s, m in self.marks.items() if m[0] >= now - RETIRE_S}
        self.excused = {s: t for s, t in self.excused.items() if now - t <= TOGETHER_S}

    @property
    def end(self) -> float | None:
        """When the hold ends: 15 min after the last marker, capped (§7)."""
        if self.until is None:
            return None
        return min(self.until, self.since + CAP_S)

    def active(self, now: float) -> bool:
        return self.end is not None and now < self.end

    def observe(self, obs: dict, t: float) -> None:
        if obs["kind"] != "sample" or obs["outcome"] != "ok":
            return
        restarted = False
        if obs.get("epoch") is not None:
            # One signal can be many containers. Key the epoch by who produced
            # it, or their different start times read as a restart every poll.
            target = obs["target"]
            who = f"{target['service']}|{target.get('instance', '')}"
            series = f"epoch|{obs['signal']}|{who}"
            before = self.marks.get(series)
            epoch = obs["epoch"]
            changed = self._changed(series, t, epoch)
            # Legacy containers epochs were container:<StartedAt> or container:unknown;
            # upgrading Medic alone switches to container:<id> without restarting
            # containers. Baseline that format shift and let started_at detect restarts.
            migrated = (
                obs["signal"] == "containers"
                and isinstance(epoch, str)
                and bool(_CONTAINER_ID_EPOCH.fullmatch(epoch))
                and before is not None
                and isinstance(before[1], str)
                and not _CONTAINER_ID_EPOCH.fullmatch(before[1])
            )
            if changed and not migrated:
                restarted = True
        for v in obs.get("values", []):
            if v.get("state") != "present":
                continue
            series = f"{obs['signal']}|{v['key']}|{gkey(v.get('labels', {}))}"
            value = v["value"]
            if obs["signal"] == "version":
                if self._changed(series, t, value):
                    self._open(t)
            elif v["key"].endswith("started_at"):
                restarted |= self._changed(series, t, value)
            elif v["key"].endswith("uptime_seconds") and _number(value):
                before = self.marks.get(series)
                restarted |= self._changed(series, t, value) and value < before[1]
        service = obs["target"]["service"]
        medic = str(obs.get("epoch") or "").startswith(MEDIC_EPOCH)
        noted = self.excused.get(service)
        if (
            restarted
            and not medic
            and service not in NOT_VIGIL
            and not (noted is not None and 0 <= t - noted <= TOGETHER_S)
        ):
            self._restart(service, t)

    def _changed(self, series: str, t: float, value) -> bool:
        """Record the newest value; a late read (older than the newest) is ignored."""
        before = self.marks.get(series)
        if before is not None and t <= before[0]:
            return False
        self.marks[series] = [t, value]
        return before is not None and before[1] != value

    def _restart(self, service: str, t: float) -> None:
        self.restarts[service] = max(t, self.restarts.get(service, t))
        if any(
            s != service and abs(t - u) <= TOGETHER_S for s, u in self.restarts.items()
        ):
            self._open(t)

    def _open(self, t: float) -> None:
        if self.until is None or t >= self.until:  # the last window closed: new chain
            self.since = t
        else:  # a late marker in a live chain: the cap counts from the earliest
            self.since = min(self.since, t)
        self.until = max(self.until or t, t + WINDOW_S)


def _number(v) -> bool:
    return isinstance(v, int | float) and not isinstance(v, bool)
