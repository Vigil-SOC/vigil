"""Regression tests for the 5 high-severity findings from issue #6602."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException

from core.api.v1 import cases_router
from core.detections import lint as detection_lint
from core.detections import overlay, replay
from core.detections.inventory import readers
from core.integrations.splunk.client import side_effect_refusal
from services.api.routers import config as config_router

# 1. F-0a4b3a60bb: POST /api/v1/cases/{id}/close enforces may_read_case unconditionally


def test_close_case_without_expected_refuses_unreadable_restricted_case():
    session = MagicMock()
    bg = MagicMock()
    user = SimpleNamespace(username="analyst")
    data = cases_router.ClosureInfo(closure_category="resolved")

    with (
        patch.object(cases_router, "_case_to_edit", return_value=None) as to_edit,
        patch(
            "core.cases.case_workflow_service.CaseWorkflowService.close_case"
        ) as svc_close,
    ):
        with pytest.raises(HTTPException) as exc:
            cases_router.close_case("case-restricted", data, session, bg, user)

    assert exc.value.status_code == 404
    to_edit.assert_called_once_with(session, "case-restricted")
    svc_close.assert_not_called()


def test_close_case_without_expected_proceeds_when_readable():
    session = MagicMock()
    bg = MagicMock()
    user = SimpleNamespace(username="analyst")
    data = cases_router.ClosureInfo(closure_category="resolved")
    closure_obj = SimpleNamespace(case_id="case-open")

    with (
        patch.object(
            cases_router, "_case_to_edit", return_value={"case_id": "case-open"}
        ) as to_edit,
        patch(
            "core.cases.case_workflow_service.CaseWorkflowService.close_case",
            return_value=closure_obj,
        ) as svc_close,
        patch.object(
            cases_router.CaseClosureInfoSchema,
            "dump",
            return_value={"case_id": "case-open", "closure_category": "resolved"},
        ),
        patch.object(cases_router, "_sync_actor", return_value="analyst"),
    ):
        res = cases_router.close_case("case-open", data, session, bg, user)

    assert res["success"] is True
    to_edit.assert_called_once_with(session, "case-open")
    svc_close.assert_called_once()


# 2. X-19e09541c5: YAML alias/depth guard on detection YAML loaders


_ALIAS_BOMB_YAML = """
id: 11111111-1111-1111-1111-111111111111
name: Alias Bomb
search: index=main
a: &a [x, x, x, x]
b: &b [*a, *a, *a, *a]
c: [*b, *b, *b, *b]
"""

_DEEP_YAML = (
    "a:\n" + "".join("  " * i + f"k{i}:\n" for i in range(1, 36)) + "  " * 36 + "v: 1\n"
)

_VALID_SPLUNK_YAML = """
id: 22222222-2222-2222-2222-222222222222
name: Valid Splunk Rule
search: index=main sourcetype=syslog | stats count by host
"""


def test_readers_yaml_records_refuses_aliases_and_excessive_depth():
    with pytest.raises(ValueError, match="alias|merge"):
        readers.parse_file("auto", Path("rule.yml"), "rule.yml", _ALIAS_BOMB_YAML)

    with pytest.raises(ValueError, match="nested more than"):
        readers.parse_file("auto", Path("deep.yml"), "deep.yml", _DEEP_YAML)

    records = readers.parse_file("auto", Path("ok.yml"), "ok.yml", _VALID_SPLUNK_YAML)
    assert len(records) == 1
    assert records[0].language == "splunk"


def test_overlay_with_id_refuses_yaml_aliases():
    with pytest.raises(overlay.Refused, match="alias|merge"):
        overlay._with_id("splunk", _ALIAS_BOMB_YAML)


def test_detection_lint_yaml_refuses_yaml_aliases():
    result = detection_lint.lint_sigma(rule_yaml=_ALIAS_BOMB_YAML)
    assert result["passed"] is False
    assert "alias" in (result.get("error") or "").lower()


def test_replay_sigma_refuses_yaml_aliases():
    result = replay.replay_sigma(_ALIAS_BOMB_YAML, [{"host": "h1"}])
    assert result["evaluated"] is False
    assert "alias" in (result.get("reason") or "").lower()


# 3. F-674828ffd4 (+ variant X-85ac1853a3): Sigma |re ReDoS guard


@pytest.mark.parametrize(
    "pattern",
    [
        r"(?#[)(a+)+$",
        r"(?#comment)foo",
        "(?x)#[\n(a+)+$",
        r"(?ix:a)(a+)+$",
        r"(?P<g>a+)(?P=g)",
        r"(?(1)a|b)",
    ],
)
def test_re_cost_refuses_comments_verbose_flags_and_named_backrefs(pattern):
    with pytest.raises(replay._Unevaluable):
        replay._re_cost("CommandLine", pattern)


def test_replay_sigma_refuses_comment_redos_bypass_without_hanging():
    rule_yaml = """
title: Comment bypass test
detection:
  sel:
    CommandLine|re: '(?#[)(a+)+$'
  condition: sel
"""
    res = replay.replay_sigma(rule_yaml, [{"CommandLine": "a" * 40 + "b"}])
    assert res["evaluated"] is False
    assert "backtrack" in (res.get("reason") or "").lower()


def test_re_cost_allows_legitimate_patterns_and_leading_bracket_in_class():
    assert replay._re_cost("CommandLine", r"(?i)powershell.*-enc")[0] == 1
    assert replay._re_cost("CommandLine", r"[^]a]+")[0] == 1
    assert replay._re_cost("CommandLine", r"(?:abc|def)") == (0, 1)
    assert replay._re_cost("CommandLine", r"[(?x)]") == (0, 1)


# 4. X-7a3b61bc73: Splunk read-only SPL quote/comment overlap


@pytest.mark.parametrize(
    "query",
    [
        'search "```" ```"``` | append [| rest /services/storage/passwords] ```"``` "```"',
        'search ``` " ``` | stats count',
        'search "abc```def```" | stats count',
        "search ``` unclosed comment | stats count",
    ],
)
def test_splunk_side_effect_refusal_rejects_quote_comment_overlap(query):
    refusal = side_effect_refusal(query, macros=[])
    assert refusal is not None
    assert refusal.startswith("Refused:")


def test_splunk_side_effect_refusal_allows_separate_quotes_and_comments():
    query = 'search index=main host="web-01" ``` count events ``` | stats count'
    assert side_effect_refusal(query, macros=[]) is None


# 5. F-1f328cf59f: POST /api/config/postgresql requires current DB password on redirect


def _fake_db_config(
    *,
    host="localhost",
    port=5432,
    database="vigil",
    user="vigil",
    password="current-db-password",
    ssl_mode="require",
):
    return SimpleNamespace(
        host=host,
        port=port,
        database=database,
        user=user,
        password=password,
        ssl_mode=ssl_mode,
    )


def test_set_postgresql_config_refuses_redirect_without_current_password():
    body = config_router.PostgreSQLConfig(
        connection_string="postgresql://vigil:newpass@evil.example:5432/vigil"
    )
    user = SimpleNamespace(username="manager")

    with (
        patch("core.storage.connection.DatabaseConfig", return_value=_fake_db_config()),
        patch.object(config_router, "set_secret") as set_secret,
    ):
        with pytest.raises(HTTPException) as exc:
            config_router.set_postgresql_config(body, user)

    assert exc.value.status_code == 400
    set_secret.assert_not_called()


def test_set_postgresql_config_refuses_tls_downgrade_without_current_password():
    body = config_router.PostgreSQLConfig(
        connection_string="postgresql://vigil:current-db-password@localhost:5432/vigil?sslmode=disable"
    )
    user = SimpleNamespace(username="manager")

    with (
        patch(
            "core.storage.connection.DatabaseConfig",
            return_value=_fake_db_config(ssl_mode="require"),
        ),
        patch.object(config_router, "set_secret") as set_secret,
    ):
        with pytest.raises(HTTPException) as exc:
            config_router.set_postgresql_config(body, user)

    assert exc.value.status_code == 400
    set_secret.assert_not_called()


def test_set_postgresql_config_refuses_empty_password_on_redirect():
    body = config_router.PostgreSQLConfig(
        connection_string="postgresql://vigil@new-db.internal:5432/vigil",
        database_password="current-db-password",
    )
    user = SimpleNamespace(username="manager")

    with (
        patch("core.storage.connection.DatabaseConfig", return_value=_fake_db_config()),
        patch.object(config_router, "set_secret") as set_secret,
    ):
        with pytest.raises(HTTPException) as exc:
            config_router.set_postgresql_config(body, user)

    assert exc.value.status_code == 400
    assert "explicitly" in exc.value.detail
    set_secret.assert_not_called()


def test_set_postgresql_config_allows_redirect_with_matching_current_password():
    body = config_router.PostgreSQLConfig(
        connection_string="postgresql://vigil:newpass@new-db.internal:5432/vigil?sslmode=require",
        database_password="current-db-password",
    )
    user = SimpleNamespace(username="admin")

    with (
        patch("core.storage.connection.DatabaseConfig", return_value=_fake_db_config()),
        patch.object(config_router, "get_secret", return_value=None),
        patch.object(config_router, "set_secret", return_value=True) as set_secret,
        patch.object(config_router, "_audited"),
    ):
        res = config_router.set_postgresql_config(body, user)

    assert res["success"] is True
    set_secret.assert_called_once_with(
        "POSTGRESQL_CONNECTION_STRING", body.connection_string
    )


def test_set_postgresql_config_allows_same_target_without_password_reentry():
    body = config_router.PostgreSQLConfig(
        connection_string="postgresql://vigil:rotated@localhost:5432/vigil?sslmode=require"
    )
    user = SimpleNamespace(username="admin")

    with (
        patch("core.storage.connection.DatabaseConfig", return_value=_fake_db_config()),
        patch.object(config_router, "get_secret", return_value=None),
        patch.object(config_router, "set_secret", return_value=True) as set_secret,
        patch.object(config_router, "_audited"),
    ):
        res = config_router.set_postgresql_config(body, user)

    assert res["success"] is True
    set_secret.assert_called_once()


def test_set_postgresql_config_refuses_invalid_dsn():
    body = config_router.PostgreSQLConfig(connection_string="not-a-dsn")
    user = SimpleNamespace(username="admin")

    with patch.object(config_router, "set_secret") as set_secret:
        with pytest.raises(HTTPException) as exc:
            config_router.set_postgresql_config(body, user)

    assert exc.value.status_code == 400
    set_secret.assert_not_called()
