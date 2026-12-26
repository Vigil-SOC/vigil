"""
AWS Security Hub Ingestion Service - Ingest findings from AWS Security Hub.

Fetches security findings from AWS Security Hub and converts them to the standard finding format.
"""

import logging
import uuid
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from core.ingestion.siem_ingestion_service import SIEMIngestionService
from core.integrations._base.config import resolve
from core.integrations._base.ids import (
    EXTERNAL_ID_MAX,
    FINDING_ID_MAX,
    fit_id,
    instance_prefix,
)
from core.integrations.aws_security_hub.descriptor import AWS_SECURITY_HUB
from core.time import utcnow

logger = logging.getLogger(__name__)


class AWSSecurityHubIngestion(SIEMIngestionService):
    """AWS Security Hub ingestion service."""

    def __init__(self, integration_id: Optional[str] = None):
        """Initialize AWS Security Hub ingestion."""
        super().__init__(integration_id)
        self.siem_name = "AWS Security Hub"
        self.config = resolve(AWS_SECURITY_HUB, integration_id=integration_id)

    async def fetch_alerts(
        self,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        limit: int = 100,
        oldest_first: bool = False,
    ) -> List[Dict[str, Any]]:
        """
        Fetch findings from AWS Security Hub.

        Args:
            start_time: Start time for finding query
            end_time: End time for finding query
            limit: Maximum number of findings to fetch
            oldest_first: Sort by ``CreatedAt`` ascending, so a batch that
                fills ``limit`` is a contiguous oldest-first prefix of the
                window. Federation asks for this; the default keeps the API's
                own order for the daemon poller.

        Returns:
            List of raw finding dictionaries
        """
        try:
            from botocore.exceptions import ClientError

            from core.integrations.aws_security_hub import client as hub

            client = hub.session(self.config, self.integration_id).client(
                "securityhub", region_name=hub.region(self.config)
            )

            # Set time range
            if not start_time:
                start_time = utcnow() - timedelta(hours=24)
            if not end_time:
                end_time = utcnow()

            # Build filters
            filters = {
                "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
                "WorkflowStatus": [{"Value": "NEW", "Comparison": "EQUALS"}],
                "CreatedAt": [
                    {
                        "Start": start_time.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                        "End": end_time.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                    }
                ],
            }

            # Fetch findings
            findings = []
            paginator = client.get_paginator("get_findings")

            page_args: Dict[str, Any] = {
                "Filters": filters,
                "MaxResults": min(limit, 100),
            }
            if oldest_first:
                page_args["SortCriteria"] = [{"Field": "CreatedAt", "SortOrder": "asc"}]

            for page in paginator.paginate(**page_args):
                findings.extend(page["Findings"])
                if len(findings) >= limit:
                    break

            findings = findings[:limit]

            logger.info(f"Fetched {len(findings)} findings from AWS Security Hub")
            return findings

        except ImportError as e:
            # Raise, not []: an empty poll would be recorded as a success. This
            # clause must stay first: ClientError is unbound if the import failed.
            msg = "boto3 not installed. Install: pip install boto3"
            logger.error(msg)
            raise RuntimeError(msg) from e
        except ClientError as e:
            logger.error(f"AWS Security Hub API error: {e}")
            # Raise, not []: federation must record the failure and keep its cursor.
            raise
        except Exception as e:
            logger.error(f"Error fetching AWS Security Hub findings: {e}")
            raise

    def transform_alert_to_finding(
        self, alert: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """
        Transform AWS Security Hub finding to standard finding format.

        Args:
            alert: Raw finding from AWS Security Hub

        Returns:
            Finding dictionary
        """
        try:
            # Extract finding ID
            source_id = str(alert.get("Id") or uuid.uuid4().hex[:12])
            finding_id = fit_id(
                instance_prefix("aws-sh-", self.integration_id),
                source_id,
                FINDING_ID_MAX,
            )

            # Extract severity
            severity_label = alert.get("Severity", {}).get("Label", "MEDIUM")
            severity = self.normalize_severity(severity_label)

            # Extract resources
            resources = alert.get("Resources", [])
            resource_ids = [r.get("Id", "") for r in resources]

            # Resource ARNs as Entity Keys, exactly as spelled; any other
            # resource ID stays only in raw_data (source_evidence).
            arns = list(
                dict.fromkeys(
                    i
                    for i in resource_ids
                    if isinstance(i, str) and i.startswith("arn:")
                )
            )

            # GuardDuty's Types[0] is its finding type, so intake can join a brute
            # force from many IPs on one resource. Other products' Types[0] is a
            # category (a standard, "CVE"), which would over-merge: none is kept.
            product_arn = str(alert.get("ProductArn") or "")
            types = alert.get("Types") or []
            guardduty_type = (
                types[0]
                if (
                    alert.get("ProductName") == "GuardDuty"
                    or product_arn.endswith("/product/aws/guardduty")
                )
                and isinstance(types, list)
                and types
                and isinstance(types[0], str)
                and types[0].strip()
                else None
            )

            # Extract MITRE ATT&CK info
            threat_intel = alert.get("ThreatIntelIndicators", [])
            tactics = []
            techniques = []

            for indicator in threat_intel:
                if "Category" in indicator:
                    tactics.append(indicator["Category"])

            # Build finding
            finding = {
                "finding_id": finding_id,
                # Same value the federation backfill derives for ids that fit.
                "external_id": fit_id("", f"aws-sh-{source_id}", EXTERNAL_ID_MAX),
                "title": alert.get("Title", "AWS Security Hub Finding"),
                "description": alert.get("Description", ""),
                "severity": severity,
                "data_source": self.integration_id or "aws_security_hub",
                "timestamp": alert.get("CreatedAt", utcnow().isoformat()),
                "raw_data": alert,
                "metadata": {
                    "aws_account_id": alert.get("AwsAccountId"),
                    "generator_id": alert.get("GeneratorId"),
                    "product_arn": alert.get("ProductArn"),
                    "product_name": alert.get("ProductName"),
                    "company_name": alert.get("CompanyName"),
                    "region": alert.get("Region"),
                    "resources": resource_ids,
                    "compliance": alert.get("Compliance", {}),
                    "workflow_state": alert.get("WorkflowState"),
                    "record_state": alert.get("RecordState"),
                },
                "entity_context": {
                    "arns": arns,
                    **({"guardduty_type": guardduty_type} if guardduty_type else {}),
                },
                "mitre_attack": {
                    "tactics": tactics,
                    "techniques": techniques,
                },
            }

            return finding

        except Exception as e:
            logger.error(f"Error transforming AWS Security Hub finding: {e}")
            return None
