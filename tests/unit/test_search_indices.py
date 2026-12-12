"""Search index validation shared by Elastic and OpenSearch."""

from unittest.mock import patch

import httpx
import pytest

from core.integrations._base.search_params import validate_index
from core.integrations.opensearch.client import OpenSearchService
from core.integrations.opensearch.ingestion import OpenSearchIngestion


@pytest.mark.asyncio
async def test_default_opensearch_poll_reads_findings():
    host = "https://opensearch.invalid"
    hit = {"_id": "finding-1", "_index": ".opensearch-sap-cloudtrail-findings-000001"}

    def respond(request):
        assert request.method == "POST"
        assert request.url.path == "/.opensearch-sap-*-findings-*/_search"
        return httpx.Response(200, json={"hits": {"hits": [hit]}})

    async with httpx.AsyncClient(
        base_url=host, transport=httpx.MockTransport(respond)
    ) as http:
        with (
            patch("core.ingestion.siem_ingestion_service.IngestionService"),
            patch(
                "core.integrations.opensearch.ingestion.resolve",
                return_value={"opensearch_url": host},
            ),
            patch.object(OpenSearchService, "_build_client", return_value=http),
        ):
            assert await OpenSearchIngestion().fetch_alerts() == [hit]


@pytest.mark.parametrize(
    "index",
    [
        ".opensearch-sap-cloudtrail-findings-000001",
        ".alerts-security.alerts-default",
        ".internal.alerts-security.alerts-default-*",
        ".siem-signals-default",
        "remote:logs-*,logs-local",
        "*,-.*",
    ],
)
def test_searchable_indices(index):
    assert validate_index(index) == index


@pytest.mark.parametrize(
    "index",
    [
        ".opensearch-sap-*",
        ".opensearch-sap-detectors-config",
        ".opensearch-sap-custom-rules-config",
        ".opensearch-sap--findings-*",
        ".opensearch-sap-cloudtrail-findings-",
        ".security",
        ".opendistro_security",
        ".kibana",
        "remote:.security",
        ".kibana::data",
        "remote:.opendistro_security::data",
        ".opensearch-sap-*-findings-*,.security",
        "_cat",
    ],
)
def test_protected_indices_and_endpoints_are_refused(index):
    with pytest.raises(ValueError):
        validate_index(index)
