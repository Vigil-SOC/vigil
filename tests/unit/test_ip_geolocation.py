import json
from unittest.mock import patch
from urllib.parse import quote, quote_plus

import httpx
import pytest

from core.integrations.ip_geolocation import tool

IP = "8.8.8.8"
KEY = "test +/key"


@pytest.mark.asyncio
async def test_single_and_batch():
    fields = {
        "country": "Example",
        "regionName": "North",
        "city": "Example City",
        "lat": 0,
        "lon": 1,
        "isp": "Example ISP",
        "org": "Example Customer",
        "as": "AS64500 Example Networks",
        "asname": "EXAMPLE",
        "proxy": True,
        "hosting": False,
        "mobile": False,
    }
    expected = {"ip": IP, **fields}
    expected["region"] = expected.pop("regionName")
    response = httpx.Response(200, json={"status": "success", **fields})
    with (
        patch.object(tool, "get_config", return_value={"api_key": KEY}),
        patch.object(tool.httpx, "get", return_value=response) as get,
    ):
        single = await tool.handle_call_tool("geolocate_ip", {"ip": IP})
        get.assert_called_once()
        (url,), kwargs = get.call_args
        assert url == f"https://pro.ip-api.com/json/{IP}"
        assert kwargs["params"]["key"] == KEY
        assert set(kwargs["params"]["fields"].split(",")) == {"status", *fields}
        batch = await tool.handle_call_tool(
            "geolocate_batch", {"ips": ["10.0.0.1"] + [IP] * 10}
        )
    assert json.loads(single[0].text) == expected
    assert json.loads(batch[0].text) == {
        "count": 10,
        "results": [{"ip": "10.0.0.1", "error": "non-public address"}] + [expected] * 9,
    }
    assert get.call_count == 10


def test_missing_fields_and_false_are_distinct():
    response = httpx.Response(200, json={"status": "success", "proxy": False})
    with patch.object(tool.httpx, "get", return_value=response):
        result = tool.lookup_ip("2606:4700:4700::1111", KEY)
    assert result["proxy"] is False
    for field in ("hosting", "mobile", "as", "asname"):
        assert result[field] is None


@pytest.mark.parametrize(
    "ip",
    [
        "localhost",
        "127.0.0.1",
        "100.64.0.1",
        "10.0.0.1",
        "224.0.0.1",
        "fe80::1",
        "::1",
        "2606:4700:4700::1111%eth0",
    ],
)
def test_refused_locally(ip):
    with patch.object(tool.httpx, "get") as get:
        assert "error" in tool.lookup_ip(ip, KEY)
    get.assert_not_called()


@pytest.mark.parametrize("status", [200, 403])
def test_provider_failure(status):
    response = httpx.Response(status, json={"status": "fail", "message": KEY})
    with patch.object(tool.httpx, "get", return_value=response):
        assert tool.lookup_ip(IP, KEY) == {"ip": IP, "error": "Lookup failed"}


def test_transport_error_redacts_key():
    error = httpx.ConnectError(f"{KEY} {quote(KEY, safe='')} {quote_plus(KEY)}")
    with patch.object(tool.httpx, "get", side_effect=error):
        assert tool.lookup_ip(IP, KEY)["error"] == "redacted redacted redacted"
