"""
ARG-first alert ingestion and triage pipeline.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from src.graph.checkpointer import OperationalStore
from src.tools.arg import query_security_alerts
from src.tools.defender import analyze_resource_with_context

logger = logging.getLogger(__name__)

ACTIVE_STATUSES = {"New", "InProgress"}
SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}


@dataclass
class PollConfig:
    severity_filter: List[str]
    status_filter: List[str]
    lookback_minutes: int
    limit: int


class AlertPipeline:
    """Coordinates ingestion, enrichment, assessment, and persistence."""

    def __init__(self, store: Optional[OperationalStore] = None):
        self.store = store or OperationalStore()

    def poll_alerts(
        self,
        severity_filter: Optional[List[str]] = None,
        status_filter: Optional[List[str]] = None,
        lookback_minutes: int = 60,
        limit: int = 50,
    ) -> Dict[str, Any]:
        config = PollConfig(
            severity_filter=severity_filter or ["Medium", "High"],
            status_filter=status_filter or ["New", "InProgress"],
            lookback_minutes=max(1, lookback_minutes),
            limit=max(1, min(limit, 1000)),
        )
        run_id = self.store.start_ingestion_run(
            {
                "severity_filter": config.severity_filter,
                "status_filter": config.status_filter,
                "lookback_minutes": config.lookback_minutes,
                "limit": config.limit,
            }
        )

        total = 0
        processed = 0
        skipped = 0
        errors: List[str] = []
        alert_ids: List[str] = []

        try:
            queried = query_security_alerts(
                severity_filter=config.severity_filter,
                status_filter=config.status_filter,
                lookback_minutes=config.lookback_minutes,
                limit=config.limit,
            )
            alerts = queried.get("data", [])
            total = len(alerts)

            for alert in alerts:
                self.store.save_alert_raw(run_id, alert)
                alert_id = alert.get("system_alert_id", "")
                if not alert_id:
                    skipped += 1
                    continue

                is_active = alert.get("status") in ACTIVE_STATUSES
                if is_active and self.store.is_alert_already_active(alert_id, config.lookback_minutes):
                    skipped += 1
                    continue

                try:
                    assessment = self._assess_alert(alert)
                    self.store.save_investigation_snapshot(
                        alert=alert,
                        assessment=assessment,
                    )
                    processed += 1
                    alert_ids.append(alert_id)
                except Exception as exc:  # pragma: no cover - best-effort resilience
                    logger.exception("Assessment failed for alert %s", alert_id)
                    errors.append(f"{alert_id}: {exc}")

            status = "completed_with_errors" if errors else "completed"
            self.store.complete_ingestion_run(
                run_id=run_id,
                status=status,
                total_alerts=total,
                processed_alerts=processed,
                skipped_alerts=skipped,
                error_message="; ".join(errors) if errors else None,
            )
            return {
                "run_id": run_id,
                "status": status,
                "total_alerts": total,
                "processed_alerts": processed,
                "skipped_alerts": skipped,
                "errors": errors,
                "alert_ids": alert_ids,
            }
        except Exception as exc:
            self.store.complete_ingestion_run(
                run_id=run_id,
                status="failed",
                total_alerts=total,
                processed_alerts=processed,
                skipped_alerts=skipped,
                error_message=str(exc),
            )
            raise

    def _assess_alert(self, alert: Dict[str, Any]) -> Dict[str, Any]:
        resource_assessments: List[Dict[str, Any]] = []
        all_evidence: List[str] = []
        all_rationale: List[str] = []
        highest_risk_level = "Low"
        has_public_exposure = False
        has_prod = False
        max_cvss = _extract_max_cvss(alert.get("extended_properties", {}))
        likely_false_positive = True

        resource_ids = alert.get("resource_ids", [])[:10]
        for resource_id in resource_ids:
            try:
                context = analyze_resource_with_context(resource_id)
                nsg = context.get("nsg_analysis", {}) or {}
                fp = context.get("false_positive_assessment", {}) or {}
                risk = context.get("risk_analysis", {}) or {}

                public_exposure = bool(
                    nsg.get("has_critical_exposure") or nsg.get("has_standard_exposure")
                )
                environment = str(context.get("environment", "PROD")).upper()
                risk_level = str(risk.get("risk_level") or "Unknown")
                risk_score = float(risk.get("risk_score", 0) or 0)

                has_public_exposure = has_public_exposure or public_exposure
                has_prod = has_prod or environment == "PROD"
                likely_false_positive = likely_false_positive and bool(fp.get("has_indicators", False))
                highest_risk_level = _max_risk_level(highest_risk_level, risk_level)

                evidence = []
                if public_exposure:
                    evidence.append("NSG indicates internet-exposed ingress")
                if environment == "PROD":
                    evidence.append("Resource classified as production")
                if fp.get("indicators"):
                    evidence.append(f"FP indicators: {', '.join(fp['indicators'])}")
                if risk_level and risk_level != "Unknown":
                    evidence.append(f"Risk analysis level={risk_level}, score={risk_score:.1f}")

                assessment = {
                    "resource_id": resource_id,
                    "resource_name": context.get("resource_name", resource_id.split("/")[-1]),
                    "resource_type": context.get("resource_info", {}).get("type", ""),
                    "environment": environment,
                    "vm_state": context.get("vm_state", "n/a"),
                    "has_public_exposure": public_exposure,
                    "has_critical_exposure": bool(nsg.get("has_critical_exposure")),
                    "risk_score": risk_score,
                    "risk_level": risk_level,
                    "false_positive_likely": bool(fp.get("has_indicators", False) and not public_exposure),
                    "verdict_hint": fp.get("recommendation", ""),
                    "evidence": evidence,
                }
                resource_assessments.append(assessment)
                all_evidence.extend(evidence)
            except Exception as exc:
                resource_assessments.append(
                    {
                        "resource_id": resource_id,
                        "error": str(exc),
                        "false_positive_likely": False,
                    }
                )
                likely_false_positive = False
                all_evidence.append(f"Resource enrichment failed for {resource_id}: {exc}")

        severity = str(alert.get("severity", "Medium"))
        severity_rank = SEVERITY_RANK.get(severity, 2)

        if has_public_exposure:
            urgency = "Critical"
            verdict = "needs_patching"
            all_rationale.append("Public exposure detected, treat as critical.")
            likely_false_positive = False
        elif severity_rank >= 3 and has_prod and max_cvss >= 7.0:
            urgency = "Urgent"
            verdict = "needs_patching"
            all_rationale.append("High severity + PROD + high CVSS, prioritize immediate remediation.")
            likely_false_positive = False
        elif likely_false_positive:
            urgency = "Low"
            verdict = "likely_false_positive_patch_recommended"
            all_rationale.append(
                "No public exposure and mitigating indicators found; likely false positive, still patch."
            )
        else:
            urgency = "Medium"
            verdict = "needs_review_patch_recommended"
            all_rationale.append("Mixed indicators detected; patching recommended after analyst review.")

        assessment_result = {
            "verdict": verdict,
            "urgency": urgency,
            "likely_false_positive": likely_false_positive,
            "highest_resource_risk_level": highest_risk_level,
            "max_cvss": max_cvss,
            "rationale": all_rationale,
            "evidence": all_evidence,
            "resource_count": len(resource_assessments),
        }

        self.store.save_resource_assessments(alert["system_alert_id"], resource_assessments)
        self.store.create_or_update_action(
            alert_id=alert["system_alert_id"],
            action_payload={
                "alert_id": alert["system_alert_id"],
                "display_name": alert.get("display_name", ""),
                "urgency": urgency,
                "verdict": verdict,
            },
            approval_state="pending",
            jira_status="deferred_permissions",
        )
        return {"assessment_result": assessment_result, "resource_assessments": resource_assessments}


def _max_risk_level(left: str, right: str) -> str:
    left_rank = SEVERITY_RANK.get(left, 0)
    right_rank = SEVERITY_RANK.get(right, 0)
    return left if left_rank >= right_rank else right


def _extract_max_cvss(extended_properties: Dict[str, Any]) -> float:
    if not isinstance(extended_properties, dict):
        return 0.0
    candidates: List[float] = []
    for key, value in extended_properties.items():
        key_l = str(key).lower()
        if "cvss" not in key_l:
            continue
        candidates.extend(_extract_numbers(value))
    return max(candidates) if candidates else 0.0


def _extract_numbers(value: Any) -> List[float]:
    if value is None:
        return []
    if isinstance(value, (int, float)):
        return [float(value)]
    if isinstance(value, list):
        out: List[float] = []
        for item in value:
            out.extend(_extract_numbers(item))
        return out
    if isinstance(value, dict):
        out: List[float] = []
        for item in value.values():
            out.extend(_extract_numbers(item))
        return out
    if isinstance(value, str):
        return [float(match) for match in re.findall(r"\b(?:10(?:\.0+)?|[0-9](?:\.[0-9]+)?)\b", value)]
    return []
