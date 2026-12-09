"""The source profile decides capabilities from data, for every install shape."""

from datetime import timedelta

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from findings_synthetic import (
    NOW,
    finding,
    insert_findings,
    loglm_only,
    mixed,
    needs_pg,
    probe,
    siem_edr,
)

from core.findings import source_profile as sp
from core.findings.arrival_counts import is_evidence_source


def _profile(findings, enabled=(), window="30d"):
    bounds = sp.window_bounds(window, NOW)
    rows = sp.rows_from_findings(findings, bounds)
    return sp.build_profile(window, rows, set(enabled), bool(rows), bounds)


def test_scoring_model_alone_has_scores_and_ips_but_no_hosts_or_users():
    profile = _profile(loglm_only())
    caps = profile["capabilities"]
    assert caps["anomaly_scores"] is True
    assert caps["ip_entities"] is True
    assert caps["source_evidence"] is True
    assert caps["host_entities"] is False
    assert caps["user_entities"] is False
    assert caps["rule_detections"] is False
    [source] = profile["sources"]
    assert source["data_source"] == "loglm"
    assert source["findings"] == 5
    assert source["scored_share"] == 1.0
    assert profile["has_any_source"] is True


def test_rule_sources_alone_have_hosts_users_and_rules_but_no_scores():
    profile = _profile(siem_edr())
    caps = profile["capabilities"]
    assert caps["anomaly_scores"] is False
    assert caps["host_entities"] is True
    assert caps["user_entities"] is True
    assert caps["rule_detections"] is True
    assert caps["source_evidence"] is False
    by_name = {s["data_source"]: s for s in profile["sources"]}
    assert set(by_name) == {"edr_b", "siem_a"}
    assert by_name["siem_a"]["scored_share"] == 0.0


def test_all_three_sources_carry_every_capability_they_send():
    profile = _profile(mixed())
    caps = profile["capabilities"]
    for name in (
        "anomaly_scores",
        "host_entities",
        "user_entities",
        "ip_entities",
        "source_evidence",
        "rule_detections",
    ):
        assert caps[name] is True, name
    assert caps["mitre_techniques"] is False
    assert [s["data_source"] for s in profile["sources"]] == [
        "edr_b",
        "loglm",
        "siem_a",
    ]


def test_probe_is_never_a_source():
    profile = _profile([*probe(), *siem_edr()])
    assert "probe" not in {s["data_source"] for s in profile["sources"]}
    # the probe's score and rule do not switch capabilities on
    assert profile["capabilities"]["anomaly_scores"] is False
    assert not is_evidence_source("probe")
    assert not is_evidence_source(" Probe ")
    assert is_evidence_source("siem_a")


def test_probe_alone_is_not_a_connected_source():
    profile = _profile(probe())
    assert profile["sources"] == []
    assert profile["has_any_source"] is False


def test_an_enabled_source_with_no_findings_is_still_connected():
    profile = _profile([], enabled={"loglm", "probe"})
    assert profile["has_any_source"] is True
    assert profile["sources"] == [
        {
            "data_source": "loglm",
            "findings": 0,
            "last_seen": None,
            "scored_share": None,
            "enabled": True,
        }
    ]


def test_findings_outside_the_window_do_not_count():
    old = [{**f, "created_at": NOW - timedelta(days=40)} for f in siem_edr()]
    profile = _profile(old, window="30d")
    assert profile["sources"] == []
    assert _profile(old, window="90d")["capabilities"]["host_entities"] is True
    assert _profile(old, window="all")["window_start"] is None


def test_scores_from_before_the_window_keep_the_scoring_capability():
    old = [{**f, "created_at": NOW - timedelta(days=40)} for f in loglm_only()]
    bounds = sp.window_bounds("30d", NOW)
    rows = sp.rows_from_findings(old, bounds)
    assert rows == []
    assert (
        sp.build_profile("30d", rows, set(), True, bounds)["capabilities"][
            "anomaly_scores"
        ]
        is False
    )
    kept = sp.build_profile("30d", rows, set(), True, bounds, scored_ever=True)
    assert kept["capabilities"]["anomaly_scores"] is True
    # the window's own numbers stay the window's
    assert kept["sources"] == []


def _evidence(kind, status="available", **payload):
    return {
        "version": 1,
        "telemetry_kind": kind,
        "status": status,
        "provenance": "embedded",
        **payload,
    }


@pytest.mark.parametrize(
    "evidence, exportable",
    [
        (_evidence("dns", records=[{"query": "a.example.com"}]), True),
        (_evidence("http_session", records=[{"path": "/login"}]), True),
        (_evidence("generic_log", raw_text="line"), True),
        (_evidence("generic_log", status="not_in_artifact"), False),
        (_evidence("dns", records=[]), False),
    ],
)
def test_source_evidence_is_any_kind_with_records(evidence, exportable):
    rows = [finding("siem-9", "siem_a", context={"source_evidence": evidence})]
    caps = _profile(rows)["capabilities"]
    assert caps["source_evidence"] is exportable


def test_last_seen_is_iso_utc():
    profile = _profile(siem_edr())
    assert profile["sources"][0]["last_seen"].endswith("Z")


def test_integrations_that_never_send_findings_are_not_sources(monkeypatch):
    from core.integrations._base import descriptor

    class _Descriptor:
        def __init__(self, category):
            self.category = category

    kinds = {
        "ti_feed": "Threat Intelligence",
        "siem_a": "SIEM",
        "metrics_out": "Observability",
    }
    monkeypatch.setattr(
        descriptor,
        "get_descriptor",
        lambda name: _Descriptor(kinds[name]) if name in kinds else None,
    )
    assert sp._sends_findings("siem_a") is True
    assert sp._sends_findings("ti_feed") is False
    # a metrics endpoint Vigil serves is not a source of findings
    assert sp._sends_findings("metrics_out") is False
    # an extension with no descriptor may send findings
    assert sp._sends_findings("loglm") is True


def test_endpoint_needs_findings_read_only(monkeypatch):
    from core.api.v1 import source_profile_router as router_module

    gate = router_module.router.dependencies[0].dependency
    assert gate.permission == "findings.read"
    monkeypatch.setattr(
        router_module,
        "source_profile",
        lambda window: _profile(siem_edr(), window=window),
    )
    app = FastAPI()
    app.include_router(router_module.router, prefix="/api/v1/source-profile")
    app.dependency_overrides[gate] = lambda: None
    client = TestClient(app)
    body = client.get("/api/v1/source-profile?window=7d").json()
    assert body["window"] == "7d"
    assert set(body["capabilities"]) == set(sp.CAPABILITIES)
    assert client.get("/api/v1/source-profile?window=5y").status_code == 422


# --- Against Postgres --------------------------------------------------------


@needs_pg
def test_sql_rows_match_the_python_rules(pg):
    data = [*mixed(), *probe()]
    insert_findings(pg, data)
    bounds = sp.window_bounds("30d", NOW)
    by_sql = {r["data_source"]: r for r in sp.source_rows(bounds)}
    by_python = {r["data_source"]: r for r in sp.rows_from_findings(data, bounds)}
    assert set(by_sql) == set(by_python) == {"edr_b", "loglm", "siem_a"}
    for name, row in by_python.items():
        for key in ("findings", "scored", *sp.CAPABILITIES[1:]):
            assert by_sql[name][key] == row[key], (name, key)


@needs_pg
def test_sql_source_evidence_matches_the_python_rules(pg):
    data = [
        finding(
            "siem-dns",
            "siem_a",
            context={
                "source_evidence": _evidence(
                    "dns", records=[{"query": "a.example.com"}]
                )
            },
        ),
        finding(
            "edr-none",
            "edr_b",
            context={"source_evidence": _evidence("generic_log", "redacted")},
        ),
    ]
    insert_findings(pg, data)
    bounds = sp.window_bounds("30d", NOW)
    by_sql = {r["data_source"]: r["source_evidence"] for r in sp.source_rows(bounds)}
    by_python = {
        r["data_source"]: r["source_evidence"]
        for r in sp.rows_from_findings(data, bounds)
    }
    assert by_sql == by_python == {"siem_a": 1, "edr_b": 0}


@needs_pg
def test_sql_scores_ever_outlive_the_window(pg, monkeypatch):
    monkeypatch.setattr(sp, "enabled_sources", lambda: set())
    old = [{**f, "created_at": NOW - timedelta(days=40)} for f in loglm_only()]
    insert_findings(pg, [*old, *probe()])
    assert sp.any_scored_finding() is True
    profile = sp.source_profile("30d", now=NOW)
    assert profile["capabilities"]["anomaly_scores"] is True
    assert profile["sources"] == []


@needs_pg
def test_sql_a_probe_score_is_not_score_history(pg):
    insert_findings(pg, [*probe(), *siem_edr()])
    assert sp.any_scored_finding() is False


@needs_pg
def test_sql_mitre_capability(pg):
    from core.storage.models import FindingMitrePrediction

    insert_findings(pg, siem_edr())
    with pg() as session:
        session.add(
            FindingMitrePrediction(
                finding_id="siem-1", technique_id="T1110", confidence=0.9
            )
        )
        session.commit()
    [row] = [
        r
        for r in sp.source_rows(sp.window_bounds("30d", NOW))
        if r["data_source"] == "siem_a"
    ]
    assert row["mitre_techniques"] == 1


@needs_pg
def test_arrivals_leave_probe_out(pg):
    from core.findings.arrival_counts import arrivals_today_by_source

    insert_findings(pg, [*probe(), *siem_edr()])
    names = {row["data_source"] for row in arrivals_today_by_source(None)}
    assert names == {"edr_b", "siem_a"}


@needs_pg
def test_has_any_source_counts_an_enabled_integration(pg, monkeypatch):
    monkeypatch.setattr(
        "core.config.load_integrations_config",
        lambda: {"enabled_integrations": ["loglm"], "integrations": {}},
    )
    assert sp.enabled_sources() == {"loglm"}
    assert sp.has_any_source() is True
    monkeypatch.setattr(
        "core.config.load_integrations_config",
        lambda: {"enabled_integrations": [], "integrations": {}},
    )
    insert_findings(pg, probe())
    assert sp.has_any_source() is False


@pytest.mark.parametrize("window", sorted(sp.PROFILE_WINDOWS))
def test_every_window_has_bounds_or_none(window):
    bounds = sp.window_bounds(window, NOW)
    assert (bounds is None) == (window == "all")
