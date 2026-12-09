"""CSV exports: every digit, no formulas, no row cap, a cap on concurrency, an audit entry."""

import csv
import io
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from findings_synthetic import (
    NOW,
    finding,
    flow_evidence,
    insert_findings,
    mixed,
    needs_pg,
)

from core.reporting import exports as ex

# --- Cells -------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [0.1, 0.012345678901234567, 1 / 3, 2.220446049250313e-16, 0.9999999999999999],
)
def test_floats_survive_a_round_trip(value):
    assert float(ex.csv_cell(value)) == value


def test_times_are_iso_utc():
    assert ex.csv_cell(datetime(2026, 1, 2, 3, 4, 5)) == "2026-01-02T03:04:05Z"
    aware = datetime(2026, 1, 2, 5, 4, 5, tzinfo=timezone(timedelta(hours=2)))
    assert ex.csv_cell(aware) == "2026-01-02T03:04:05Z"


@pytest.mark.parametrize(
    "text, expected",
    [
        ("=HYPERLINK(1)", " =HYPERLINK(1)"),
        ("+1+2", " +1+2"),
        ("-cmd|' /C calc'!A0", " -cmd|' /C calc'!A0"),
        ("@SUM(A1)", " @SUM(A1)"),
        ("\tleading tab", " \tleading tab"),
        ("-1.5", "-1.5"),
        ("+3", "+3"),
        ("-2e-5", "-2e-5"),
        ("plain", "plain"),
        ("", ""),
    ],
)
def test_formulas_are_defused_and_numbers_left_alone(text, expected):
    assert ex.csv_cell(text) == expected


def test_lists_and_objects():
    assert ex.csv_cell(["web-01.example.com", "web-02.example.com"]) == (
        "web-01.example.com;web-02.example.com"
    )
    assert ex.csv_cell({"a": 1}) == '{"a": 1}'
    assert ex.csv_cell([{"a": 1}]) == '[{"a": 1}]'
    assert ex.csv_cell(None) == ""
    assert ex.csv_cell(True) == "true"
    assert ex.csv_cell(float("nan")) == ""


def test_negative_number_in_a_list_cell_is_not_a_formula():
    assert ex.csv_cell([-1, 2]) == " -1;2"  # "-1;2" is not one number


def test_header_bom_and_quoting():
    table = ex.Table(["a", "=b"], iter([["x,y", 'say "hi"'], [None, 0.5]]))
    body = b"".join(chunk for chunk, _ in ex.csv_chunks(table, bom=True))
    text = body.decode("utf-8")
    assert text.startswith("﻿")
    rows = list(csv.reader(io.StringIO(text.lstrip("﻿"))))
    assert rows == [["a", " =b"], ["x,y", 'say "hi"'], ["", "0.5"]]


# --- Paging ------------------------------------------------------------------


def _fake_fetch(total: int, calls: list):
    def fetch(after, limit, offset):
        calls.append((after, limit, offset))
        first = 0 if after is None else after[0] + 1
        first += offset
        return [(i,) for i in range(first, min(first + limit, total))]

    return fetch


def test_pages_run_past_a_thousand_rows():
    calls = []
    rows = [
        row
        for page in ex.keyset_pages(_fake_fetch(2501, calls), key=lambda r: r)
        for row in page
    ]
    assert len(rows) == 2501
    assert rows[-1] == (2500,)
    assert calls[1][0] == (999,)  # keyset, not offset, after the first page
    assert all(offset == 0 for _, _, offset in calls)


def test_offset_applies_to_the_first_page_only():
    calls = []
    rows = [
        r
        for p in ex.keyset_pages(
            _fake_fetch(30, calls), key=lambda r: r, offset=25, page_size=4
        )
        for r in p
    ]
    assert rows == [(25,), (26,), (27,), (28,), (29,)]
    assert [offset for _, _, offset in calls] == [25, 0]


def test_preview_reports_more_rows():
    table = ex.Table(["n"], iter([[i] for i in range(5)]))
    page = ex.preview("findings", table, start=0, rows=3)
    assert page["rows"] == [["0"], ["1"], ["2"]]
    assert page["returned"] == 3 and page["has_more"] is True
    last = ex.preview("findings", ex.Table(["n"], iter([[1]])), start=10, rows=3)
    assert last["has_more"] is False and last["start"] == 10


# --- Filters -----------------------------------------------------------------


def _sql(clauses):
    from sqlalchemy import and_
    from sqlalchemy.dialects import postgresql

    return str(
        and_(*clauses).compile(
            dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True}
        )
    )


def test_score_range_keeps_unscored_by_default():
    sql = _sql([ex.score_range(0.2, 0.8, True)])
    assert "IS NULL" in sql and ">= 0.2" in sql and "<= 0.8" in sql
    assert "IS NULL" not in _sql([ex.score_range(0.2, None, False)])
    assert ex.score_range(None, None, True) is None
    assert "IS NOT NULL" in _sql([ex.score_range(None, None, False)])


def test_finding_filters_audit_fields():
    filters = ex.FindingFilters(
        data_source="siem_a", min_anomaly_score=0.5, start=datetime(2026, 1, 1)
    )
    assert filters.audit() == {
        "data_source": "siem_a",
        "min_anomaly_score": 0.5,
        "include_unscored": True,
        "start": "2026-01-01T00:00:00Z",
        "exclusions": "include",
    }


# --- Evidence ----------------------------------------------------------------


def test_evidence_columns_come_from_the_records():
    items = [
        {
            "finding_id": "f1",
            "data_source": "scorer_x",
            "finding_created_at": NOW,
            "telemetry_kind": "generic_log",
            "schema_id": "generic-log.v1",
            "record_index": 0,
            "record": {
                "event": "login",
                "finding_id": "inner",
                "host": "a.example.com",
            },
        },
        {
            "finding_id": "f2",
            "data_source": "scorer_x",
            "finding_created_at": NOW,
            "telemetry_kind": "generic_log",
            "schema_id": "generic-log.v1",
            "record_index": 0,
            "record": {"status": 401},
        },
    ]
    columns = ex.evidence_columns(iter(items))
    assert columns == [
        *ex.EVIDENCE_BASE_COLUMNS,
        "event",
        "record.finding_id",
        "host",
        "status",
    ]
    assert ex.evidence_row(items[0], columns)[-4:] == [
        "login",
        "inner",
        "a.example.com",
        None,
    ]


def _envelope(kind, records):
    return {
        "version": 1,
        "telemetry_kind": kind,
        "status": "available",
        "provenance": "embedded",
        "records": records,
    }


def test_every_evidence_preview_page_has_the_whole_exports_columns(monkeypatch):
    # flows first, then DNS: page two's records have other fields than page one's
    stored = [
        ("f1", _envelope("netflow", [{"src_ip": "192.0.2.10", "bytes": 1200}])),
        ("f2", _envelope("netflow", [{"src_ip": "192.0.2.11", "bytes": 64}])),
        ("f3", _envelope("dns", [{"query": "a.example.com", "rcode": "NXDOMAIN"}])),
    ]
    findings = [
        {
            "finding_id": fid,
            "data_source": "scorer_x",
            "created_at": NOW,
            "evidence": evidence,
        }
        for fid, evidence in stored
    ]

    def fetch(filters):
        def page(after, limit, offset):
            return findings[offset : offset + limit] if after is None else []

        return page

    monkeypatch.setattr(ex, "fetch_evidence", fetch)
    whole = ex.evidence_table(ex.FindingFilters()).columns
    pages = [
        ex.preview(
            "evidence", ex.evidence_preview_table(ex.FindingFilters(), s, 2), s, 2
        )
        for s in (0, 2)
    ]
    assert [p["columns"] for p in pages] == [whole, whole]
    assert whole[6:] == ["src_ip", "bytes", "query", "rcode"]
    assert [p["returned"] for p in pages] == [2, 1]
    assert pages[0]["has_more"] is True and pages[1]["has_more"] is False
    # the DNS row on page two lines up under the same columns as page one
    query = whole.index("query")
    assert pages[1]["rows"][0][query] == "a.example.com"
    assert pages[0]["rows"][0][query] == ""


def test_excluded_ip_view_is_the_findings_lists():
    assert "ip_exclusions" not in _sql(ex.FindingFilters().criteria())
    assert "ip_exclusions" in _sql(ex.FindingFilters(exclusions="hide").criteria())
    assert "ip_exclusions" in _sql(ex.FindingFilters(exclusions="only").criteria())
    assert ex.FindingFilters(exclusions="hide").audit()["exclusions"] == "hide"


def test_evidence_records_skip_invalid_and_keep_raw_text():
    assert ex.evidence_records({"status": "redacted"}) == []
    raw = {
        "version": 1,
        "telemetry_kind": "generic_log",
        "status": "available",
        "provenance": "embedded",
        "raw_text": "line",
    }
    [item] = ex.evidence_records(raw)
    assert item["_record"] == {"raw_text": "line"}
    assert len(ex.evidence_records(flow_evidence(3))) == 3


# --- Routes ------------------------------------------------------------------


class _User:
    principal_id = "principal-test"


@pytest.fixture
def client(monkeypatch):
    from core.api.v1 import exports_router as router_module

    audits = []
    monkeypatch.setattr(router_module, "record_export", lambda **kw: audits.append(kw))
    monkeypatch.setattr(
        router_module,
        "findings_table",
        lambda filters, offset=0: ex.Table(
            ["finding_id", "anomaly_score", "title"],
            iter(
                [f"f{i}", 0.1 + i * 1e-17 if i else 0.30000000000000004, "=1+1"]
                for i in range(offset, 2500)
            ),
        ),
    )
    monkeypatch.setattr(router_module, "SLOTS", ex.ExportSlots(2))
    app = FastAPI()
    app.include_router(router_module.router, prefix="/api/v1/exports")
    app.dependency_overrides[router_module._FINDINGS_READ] = lambda: _User()
    app.dependency_overrides[router_module._CASES_READ] = lambda: _User()
    test_client = TestClient(app)
    test_client.audits = audits
    test_client.module = router_module
    return test_client


def test_findings_csv_streams_every_row_with_full_precision(client):
    response = client.get("/api/v1/exports/findings.csv?bom=1&min_anomaly_score=0.5")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert response.headers["content-disposition"] == (
        'attachment; filename="vigil-findings.csv"'
    )
    text = response.content.decode("utf-8")
    assert text.startswith("﻿")
    rows = list(csv.reader(io.StringIO(text.lstrip("﻿"))))
    assert rows[0] == ["finding_id", "anomaly_score", "title"]
    assert len(rows) == 1 + 2500
    assert rows[1] == ["f0", "0.30000000000000004", " =1+1"]
    [audit] = client.audits
    assert audit["dataset"] == "findings" and audit["kind"] == "csv"
    assert audit["rows"] == 2500 and audit["outcome"] == "done"
    assert audit["actor"] == "principal-test"
    assert audit["filters"]["min_anomaly_score"] == 0.5
    assert audit["filters"]["include_unscored"] is True


def test_saturated_exports_answer_503_with_retry_after(client):
    slots = client.module.SLOTS
    assert slots.try_acquire() and slots.try_acquire()
    try:
        response = client.get("/api/v1/exports/findings.csv")
        assert response.status_code == 503
        assert response.headers["retry-after"] == "15"
        assert client.get("/api/v1/exports/findings/preview").status_code == 503
    finally:
        slots.release()
        slots.release()
    assert client.get("/api/v1/exports/findings.csv").status_code == 200
    assert client.audits[-1]["outcome"] == "done"


def test_a_finished_export_gives_its_slot_back(client):
    for _ in range(5):  # more than the two slots
        assert client.get("/api/v1/exports/findings.csv").status_code == 200
    assert len(client.audits) == 5


def test_preview_pages_and_audits_only_copies(client):
    page = client.get("/api/v1/exports/findings/preview?rows=50&start=100").json()
    assert page["dataset"] == "findings"
    assert page["start"] == 100 and page["returned"] == 50 and page["has_more"]
    assert page["rows"][0][0] == "f100"
    assert page["rows"][0][2] == "=1+1"  # JSON cells are not defused
    assert client.audits == []
    copied = client.get("/api/v1/exports/findings/preview?rows=10000&start=0").json()
    assert copied["returned"] == 2500 and copied["has_more"] is False
    assert client.audits[-1]["kind"] == "preview"
    assert client.get("/api/v1/exports/findings/preview?rows=10001").status_code == 422


def test_the_excluded_ip_view_reaches_the_export_and_its_preview(client, monkeypatch):
    seen = []

    def table(filters, offset=0):
        seen.append(filters.exclusions)
        return ex.Table(["finding_id"], iter([]))

    monkeypatch.setattr(client.module, "findings_table", table)
    assert client.get("/api/v1/exports/findings.csv?exclusions=hide").status_code == 200
    assert client.audits[-1]["filters"]["exclusions"] == "hide"
    assert (
        client.get("/api/v1/exports/findings/preview?exclusions=only").status_code
        == 200
    )
    assert client.get("/api/v1/exports/findings.csv").status_code == 200
    assert seen == ["hide", "only", "include"]
    assert client.get("/api/v1/exports/findings.csv?exclusions=all").status_code == 422


def test_bad_windows_are_refused(client):
    response = client.get(
        "/api/v1/exports/findings.csv?from=2026-02-01T00:00:00Z&to=2026-01-01T00:00:00Z"
    )
    assert response.status_code == 422


def test_each_dataset_names_its_permission():
    from core.api.v1 import exports_router as router_module

    permissions = {}
    for route in router_module.router.routes:
        for dependency in route.dependant.dependencies:
            permission = getattr(dependency.call, "permission", None)
            if permission:
                permissions[route.path] = permission
    assert permissions == {
        "/findings.csv": "findings.read",
        "/findings/preview": "findings.read",
        "/evidence.csv": "findings.read",
        "/evidence/preview": "findings.read",
        "/cases.csv": "cases.read",
        "/cases/preview": "cases.read",
        "/case-metrics.csv": "cases.read",
        "/case-metrics/preview": "cases.read",
    }


def test_audit_never_fails_an_export(monkeypatch):
    from core.auth import trail_events

    def boom(*args, **kwargs):
        raise RuntimeError("trail unavailable")

    monkeypatch.setattr(trail_events, "safety", boom)
    ex.record_export(
        actor=None, dataset="findings", kind="csv", rows=1, outcome="done", filters={}
    )


def test_audit_entry_reads_as_a_sentence():
    from core.audit.words import sentence

    assert (
        sentence({"action": "data.export", "object": "findings", "rows": 12})
        == "Exported 12 findings rows"
    )
    assert sentence(
        {
            "action": "data.export",
            "object": "case-metrics",
            "kind": "preview",
            "rows": 3,
            "outcome": "cancelled",
        }
    ) == ("Copied 3 case-metrics rows (cancelled)")


# --- Against Postgres --------------------------------------------------------


@needs_pg
def test_sql_findings_export_has_no_row_cap(pg):
    rows = [
        finding(
            f"bulk-{i:05d}",
            "scorer_x",
            score=None if i % 7 == 0 else (i % 1000) / 1000 + 1e-13,
            minutes_ago=3000 - i,
            context={"hostnames": ["web-01.example.com"], "src_ip": "192.0.2.10"},
        )
        for i in range(2345)
    ]
    insert_findings(pg, rows)
    table = ex.findings_table(ex.FindingFilters())
    out = list(table.rows)
    assert len(out) == 2345
    index = {c: i for i, c in enumerate(ex.FINDING_COLUMNS)}
    by_id = {row[index["finding_id"]]: row for row in out}
    sample = by_id["bulk-00001"]
    assert sample[index["anomaly_score"]] == rows[1]["anomaly_score"]
    assert (
        float(ex.csv_cell(sample[index["anomaly_score"]])) == rows[1]["anomaly_score"]
    )
    assert sample[index["hostnames"]] == ["web-01.example.com"]
    assert sample[index["state"]] == "open"
    # oldest first, by created_at then id
    assert out[0][index["finding_id"]] == "bulk-00000"
    floored = list(ex.findings_table(ex.FindingFilters(min_anomaly_score=0.9)).rows)
    unscored = sum(1 for r in rows if r["anomaly_score"] is None)
    high = sum(1 for r in rows if (r["anomaly_score"] or 0) >= 0.9)
    assert len(floored) == unscored + high
    strict = ex.FindingFilters(min_anomaly_score=0.9, include_unscored=False)
    assert len(list(ex.findings_table(strict).rows)) == high


@needs_pg
def test_sql_evidence_and_preview(pg):
    insert_findings(pg, mixed())
    table = ex.evidence_table(ex.FindingFilters())
    assert table.columns[:6] == list(ex.EVIDENCE_BASE_COLUMNS)
    assert {"src_ip", "dst_ip", "dst_port", "bytes"} <= set(table.columns)
    assert len(list(table.rows)) == 5 * 2
    page = ex.preview(
        "evidence", ex.evidence_preview_table(ex.FindingFilters(), 3, 4), 3, 4
    )
    assert page["returned"] == 4 and page["has_more"] is True


@needs_pg
def test_sql_exports_apply_the_excluded_ip_view(pg):
    from core.storage.models import IpExclusion

    insert_findings(
        pg,
        [
            finding("near", "siem_a", context={"src_ip": "192.0.2.10"}),
            finding("far", "siem_a", context={"src_ip": "203.0.113.9"}),
            finding("none", "siem_a"),
        ],
    )
    with pg() as session:
        session.add(
            IpExclusion(
                exclusion_id="ex-1",
                ip="203.0.113.9",
                reason="scanner",
                created_by="principal-test",
            )
        )
        session.commit()

    def ids(view):
        rows = ex.findings_table(ex.FindingFilters(exclusions=view)).rows
        return sorted(row[0] for row in rows)

    assert ids("include") == ["far", "near", "none"]
    assert ids("hide") == ["near", "none"]
    assert ids("only") == ["far"]


@needs_pg
def test_sql_cases_and_case_metrics(pg):
    from core.auth.permissions import CaseReader
    from core.storage.models import Case, Team

    with pg() as session:
        session.add(Team(team_id="team-1", name="Team one", is_default=True))
        session.flush()
        session.add_all(
            [
                Case(
                    case_id="case-open",
                    title="Open",
                    status="open",
                    priority="high",
                    team_id="team-1",
                    created_at=NOW - timedelta(hours=5),
                    updated_at=NOW - timedelta(hours=4),
                    activities=[{"timestamp": (NOW - timedelta(hours=4)).isoformat()}],
                ),
                Case(
                    case_id="case-closed",
                    title="=Closed",
                    status="closed",
                    priority="low",
                    team_id="team-1",
                    created_at=NOW - timedelta(hours=3),
                    updated_at=NOW - timedelta(hours=1),
                ),
                Case(
                    case_id="case-restricted",
                    title="Restricted",
                    status="open",
                    priority="low",
                    team_id="team-1",
                    created_at=NOW - timedelta(hours=2),
                    updated_at=NOW - timedelta(hours=2),
                    reader_principal_ids=["someone-else"],
                ),
            ]
        )
        session.commit()
    reader = CaseReader("principal-test", team_ids=frozenset())
    cases = ex.cases_table(ex.CaseFilters(reader=reader))
    ids = [row[0] for row in cases.rows]
    assert ids == ["case-open", "case-closed"]
    metrics = list(ex.case_metrics_table(ex.CaseFilters(reader=reader)).rows)
    index = {c: i for i, c in enumerate(ex.CASE_METRIC_COLUMNS)}
    opened = metrics[0]
    assert opened[index["time_to_detect_seconds"]] == 3600.0
    assert opened[index["time_to_resolve_seconds"]] is None
    closed = metrics[1]
    assert closed[index["time_to_resolve_seconds"]] == 7200.0
