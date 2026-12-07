"""Hybrid Analysis hash search: GET on the API's own host, reading ``reports``."""

import json
from unittest.mock import MagicMock, patch

import pytest

from core.integrations.hybrid_analysis import API
from core.integrations.hybrid_analysis import tool
from services.daemon import sandbox_submitter
from services.daemon.sandbox_submitter import SandboxSubmitter

SHA = "a" * 64


def _answer(body, status=200):
    resp = MagicMock()
    resp.status_code = status
    resp.headers = {}
    resp.json.return_value = body
    return resp


def test_api_host_is_not_the_redirecting_www_host():
    assert API == "https://hybrid-analysis.com/api/v2"


async def _search(body):
    with (
        patch.object(tool, "resolve", return_value={"api_key": "k"}),
        patch.object(tool.httpx, "get", return_value=_answer(body)) as get,
        patch.object(tool.httpx, "post") as post,
    ):
        content = await tool.handle_call_tool("ha_search_hash", {"hash": SHA})
    return json.loads(content[0].text), get, post


@pytest.mark.asyncio
async def test_tool_searches_with_get_and_reads_reports():
    reports = [{"id": f"r{n}", "state": "SUCCESS"} for n in range(7)]
    out, get, post = await _search({"sha256s": [SHA], "reports": reports})

    post.assert_not_called()
    (url,), kwargs = get.call_args
    assert url == f"{API}/search/hash"
    assert kwargs["params"] == {"hash": SHA}
    assert "data" not in kwargs
    assert kwargs["headers"]["api-key"] == "k"
    assert out == {"hash": SHA, "found": True, "results": reports[:5]}


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [{"reports": []}, {"reports": None}, {}])
async def test_tool_reports_no_match_as_not_found(body):
    out, _, _ = await _search(body)
    assert out == {"hash": SHA, "found": False, "results": []}


async def _submit(body, status=200):
    with (
        patch.object(
            sandbox_submitter, "get_integration_config", return_value={"api_key": "k"}
        ),
        patch.object(sandbox_submitter, "vendor_cooling_down", return_value=False),
        patch.object(
            sandbox_submitter.httpx, "get", return_value=_answer(body, status)
        ) as get,
        patch.object(sandbox_submitter.httpx, "post") as post,
    ):
        out = await SandboxSubmitter()._submit_hybrid(SHA)
    return out, get, post


@pytest.mark.asyncio
async def test_submitter_searches_with_get_and_prefers_a_finished_report():
    out, get, post = await _submit(
        {
            "reports": [
                {"id": "running", "state": "IN_PROGRESS"},
                {"id": "done", "state": "SUCCESS"},
            ]
        }
    )

    post.assert_not_called()
    (url,), kwargs = get.call_args
    assert url == f"{API}/search/hash"
    assert kwargs["params"] == {"hash": SHA}
    assert out == {"status": "cached", "task_id": "done"}


@pytest.mark.asyncio
async def test_submitter_takes_the_first_report_when_none_has_finished():
    out, _, _ = await _submit({"reports": [{"id": "first", "state": "IN_PROGRESS"}]})
    assert out == {"status": "cached", "task_id": "first"}


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [{"reports": []}, {}])
async def test_submitter_reports_no_match_as_unknown(body):
    out, _, _ = await _submit(body)
    assert out["status"] == "unknown"


@pytest.mark.asyncio
async def test_submitter_reports_a_refused_key_as_an_error():
    with patch("services.daemon.vendor_errors.record_vendor_error"):
        out, _, _ = await _submit({}, status=403)
    assert out == {"status": "error", "error": "http_403"}


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [410, 500, 503])
async def test_submitter_reports_a_failed_search_as_an_error_and_counts_it(status):
    with patch.object(sandbox_submitter, "record_vendor_error") as record:
        out, _, _ = await _submit({}, status=status)
    assert out == {"status": "error", "error": f"http_{status}"}
    record.assert_called_once_with("hybrid_analysis", status)


@pytest.mark.asyncio
async def test_submitter_keeps_not_found_as_unknown():
    with patch.object(sandbox_submitter, "record_vendor_error") as record:
        out, _, _ = await _submit({}, status=404)
    assert out == {"status": "unknown"}
    record.assert_not_called()
