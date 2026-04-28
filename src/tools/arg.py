"""
Azure Resource Graph helpers for Microsoft Defender security alerts.
"""
from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional

from azure.mgmt.resourcegraph.models import QueryRequest

from .config import get_azure_config

logger = logging.getLogger(__name__)


def query_security_alerts(
    severity_filter: Optional[List[str]] = None,
    status_filter: Optional[List[str]] = None,
    lookback_minutes: int = 60,
    limit: int = 100,
    subscriptions: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Query Defender security alerts from Azure Resource Graph and normalize records.

    Returns:
        {
            "query": <kql>,
            "count": <int>,
            "data": [normalized_alert, ...]
        }
    """
    severities = severity_filter or ["Medium", "High"]
    statuses = status_filter or ["New", "InProgress"]
    safe_limit = max(1, min(limit, 1000))
    safe_lookback = max(1, lookback_minutes)

    severity_list = ",".join(f"'{_escape_kql(item)}'" for item in severities)
    status_list = ",".join(f"'{_escape_kql(item)}'" for item in statuses)

    query = f"""
    securityresources
    | where type =~ 'microsoft.security/locations/alerts'
    | extend Severity = tostring(properties.Severity)
    | extend AlertStatus = tostring(properties.Status)
    | extend TimeGenerated = todatetime(properties.TimeGeneratedUtc)
    | where Severity in ({severity_list})
    | where AlertStatus in ({status_list})
    | where TimeGenerated >= ago({safe_lookback}m)
    | project id, name, subscriptionId, resourceGroup, properties, TimeGenerated
    | order by TimeGenerated desc
    | limit {safe_limit}
    """

    config = get_azure_config()
    request_kwargs: Dict[str, Any] = {"query": query}

    target_subs = subscriptions or _read_subscriptions_from_env()
    if target_subs:
        request_kwargs["subscriptions"] = target_subs

    request = QueryRequest(**request_kwargs)
    response = config.resource_graph_client.resources(request)
    rows = list(response.data or [])

    normalized = normalize_security_alert_rows(rows)
    return {"query": query, "count": len(normalized), "data": normalized}


def normalize_security_alert_rows(rows: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Normalize ARG alert rows to a stable structure keyed by SystemAlertId."""
    normalized: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        record = normalize_security_alert_record(row)
        alert_id = record["system_alert_id"]
        existing = normalized.get(alert_id)
        if not existing:
            normalized[alert_id] = record
            continue
        if record.get("time_generated_dt") and existing.get("time_generated_dt"):
            if record["time_generated_dt"] > existing["time_generated_dt"]:
                normalized[alert_id] = record
        elif record.get("time_generated_dt") and not existing.get("time_generated_dt"):
            normalized[alert_id] = record
    return list(normalized.values())


def normalize_security_alert_record(row: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize one ARG alert row with extracted entities/resources."""
    properties = row.get("properties", {}) or {}
    entities = properties.get("Entities", []) or []
    resource_identifiers = properties.get("ResourceIdentifiers", []) or []

    system_alert_id = str(properties.get("SystemAlertId") or row.get("name") or row.get("id") or "")
    time_generated = properties.get("TimeGeneratedUtc")
    parsed_time = _parse_timestamp(time_generated)

    resource_ids = _extract_resource_ids(entities, resource_identifiers)

    return {
        "id": row.get("id", ""),
        "name": row.get("name", ""),
        "subscription_id": row.get("subscriptionId", ""),
        "resource_group": row.get("resourceGroup", ""),
        "system_alert_id": system_alert_id,
        "alert_type": properties.get("AlertType", ""),
        "display_name": properties.get("AlertDisplayName", ""),
        "severity": properties.get("Severity", ""),
        "status": properties.get("Status", ""),
        "description": properties.get("Description", ""),
        "compromised_entity": properties.get("CompromisedEntity", ""),
        "time_generated": time_generated,
        "time_generated_dt": parsed_time,
        "resource_ids": resource_ids,
        "entities": entities,
        "resource_identifiers": resource_identifiers,
        "remediation_steps": properties.get("RemediationSteps", []),
        "extended_properties": properties.get("ExtendedProperties", {}) or {},
        "raw": row,
    }


def _extract_resource_ids(entities: List[Any], resource_identifiers: List[Any]) -> List[str]:
    resource_ids: List[str] = []

    for entity in entities:
        if not isinstance(entity, dict):
            continue
        candidate = entity.get("ResourceId") or entity.get("resourceId")
        if isinstance(candidate, str) and candidate.strip():
            resource_ids.append(candidate.strip())

    for item in resource_identifiers:
        if not isinstance(item, dict):
            continue
        candidate = item.get("AzureResourceId") or item.get("azureResourceId") or item.get("ResourceId")
        if isinstance(candidate, str) and candidate.strip():
            resource_ids.append(candidate.strip())

    # De-duplicate while preserving order.
    unique: List[str] = []
    seen = set()
    for rid in resource_ids:
        key = rid.lower()
        if key in seen:
            continue
        seen.add(key)
        unique.append(rid)
    return unique


def _parse_timestamp(value: Any) -> Optional[datetime]:
    if not value or not isinstance(value, str):
        return None
    candidate = value.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _read_subscriptions_from_env() -> Optional[List[str]]:
    raw = os.getenv("ARG_SUBSCRIPTION_IDS", "").strip()
    if not raw:
        return None
    subs = [item.strip() for item in raw.split(",") if item.strip()]
    return subs or None


def _escape_kql(value: str) -> str:
    return value.replace("'", "''")


__all__ = [
    "query_security_alerts",
    "normalize_security_alert_rows",
    "normalize_security_alert_record",
]
