"""Findings analytics: sources and entities over the findings the total counts."""

from datetime import timedelta

from findings_synthetic import NOW, finding, insert_findings, needs_pg, probe, siem_edr

from core.reporting import analytics_service as an


def test_entities_rank_within_their_type():
    rows = [
        ("critical", "host", "web-01.example.com", 2),
        ("low", "host", "web-02.example.com", 1),
        ("high", "user", "jdoe", 1),
        ("medium", "ip", "192.0.2.10", 3),
        ("low", "ip", None, 4),
        ("low", "user", "  ", 4),
    ]
    ranked = an.rank_entities(rows, limit=1)
    assert [(e["type"], e["entity"]) for e in ranked] == [
        ("host", "web-01.example.com"),
        ("ip", "192.0.2.10"),
        ("user", "jdoe"),
    ]
    assert ranked[0]["riskScore"] == 20 and ranked[0]["count"] == 2


def test_the_same_name_as_two_types_stays_two_entities():
    ranked = an.rank_entities(
        [("high", "host", "admin", 1), ("high", "user", "admin", 1)], limit=5
    )
    assert sorted(e["type"] for e in ranked) == ["host", "user"]


# --- Against Postgres --------------------------------------------------------


def _window():
    return NOW - timedelta(days=1), NOW


@needs_pg
def test_sql_hosts_from_lists_and_scalars_users_apart(pg):
    insert_findings(
        pg,
        [
            *siem_edr(),
            finding(
                "edr-2",
                "edr_b",
                severity="high",
                context={
                    "hostnames": ["web-01.example.com", "db-01.example.com"],
                    # the same host under a second key counts once
                    "hostname": "web-01.example.com",
                    "usernames": ["svc-backup"],
                },
            ),
            *probe(),
        ],
    )
    with pg() as session:
        entities = an.get_affected_entities(session, *_window())
    by_key = {(e["type"], e["entity"]): e for e in entities}
    assert by_key[("host", "web-01.example.com")]["count"] == 2
    assert by_key[("host", "db-01.example.com")]["count"] == 1
    assert by_key[("host", "laptop-7.example.com")]["count"] == 1
    assert {e["entity"] for e in entities if e["type"] == "user"} == {
        "analyst@example.com",
        "jdoe",
        "svc-backup",
    }
    assert not any(e["type"] == "host" and e["entity"] == "jdoe" for e in entities)


@needs_pg
def test_sql_sources_leave_the_probe_out_and_are_not_capped(pg):
    insert_findings(
        pg,
        [
            *probe(),
            *siem_edr(),
            *(finding(f"s{i}", f"source_{i:02d}") for i in range(11)),
        ],
    )
    with pg() as session:
        top = an.get_top_alert_sources(session, *_window())
        distinct = an.count_distinct_sources(session, *_window())
    assert "probe" not in {s["name"] for s in top}
    assert len(top) == 10
    assert top[0] == {"name": "siem_a", "count": 2}
    assert distinct == 13
