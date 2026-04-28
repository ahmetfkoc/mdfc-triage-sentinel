"""
Attack Path Pipeline - Primary triage pipeline for MDFC attack paths.

Polls attack paths tenant-wide, analyzes each for false positives using:
  - VM power state (stopped VM = no immediate risk)
  - NSG exposure (SSH/RDP/SQL ports publicly accessible)
  - CVSS score + attack vector (Network vs Local vulnerability)
  - Historical DB context (repeated FP for this resource)

Results are persisted to attack_path_analyses and resource_analysis_history tables.
"""
import logging
import os
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from langchain_core.messages import HumanMessage, SystemMessage

from src.graph.checkpointer import OperationalStore
from src.tools.azure import get_vm_power_state
from src.tools.defender import (
    ATTACK_VECTOR_PRIORITY,
    _get_vulnerability_priority_label,
    analyze_attack_path_insights,
    analyze_nsg_exposure,
    calculate_resource_risk_score,
    calculate_risk_modifier,
    detect_environment,
    generate_impact_explanation,
    get_attack_path_details,
    get_attack_paths,
    get_cve_details_for_resource,
)

logger = logging.getLogger(__name__)

# Management ports that indicate elevated risk if exposed
_MANAGEMENT_PORTS = {"22", "3389", "1433", "3306"}


def _is_vm(resource_id: str) -> bool:
    return "virtualmachines" in resource_id.lower()


def _classify_resource_type(resource_id: str) -> str:
    """
    Return a human-readable resource type label from a resource ID.

    Uses case-insensitive substring matching on the provider/type segment.
    """
    rid = resource_id.lower()
    if "microsoft.compute/virtualmachines" in rid:
        return "VirtualMachine"
    if "microsoft.network/networkinterfaces" in rid:
        return "NetworkInterface"
    if "microsoft.network/publicipaddresses" in rid:
        return "PublicIP"
    if "microsoft.storage/storageaccounts" in rid:
        return "StorageAccount"
    if "microsoft.keyvault/vaults" in rid:
        return "KeyVault"
    if "microsoft.containerservice/managedclusters" in rid:
        return "AKSCluster"
    if "microsoft.sql/servers" in rid:
        return "SQLServer"
    if "microsoft.containerregistry/registries" in rid:
        return "ContainerRegistry"
    return "Other"


def _is_publicly_exposed(nsg: Dict[str, Any]) -> bool:
    return bool(nsg.get("has_critical_exposure") or nsg.get("has_standard_exposure"))


def _has_management_port_exposure(nsg: Dict[str, Any]) -> bool:
    critical_ports = set(nsg.get("critical_ports") or [])
    return bool(critical_ports & _MANAGEMENT_PORTS)


def _summarize_exposed_ports(nsg: Dict[str, Any]) -> List[str]:
    return list(set((nsg.get("critical_ports") or []) + (nsg.get("standard_ports") or [])))


def _build_attack_path_portal_url(
    attack_path_type: str,
    display_name: str,
    attack_path_id: str,
) -> str:
    """Build a stable Azure portal URL for the attack path."""
    if not attack_path_type or not display_name or not attack_path_id:
        return ""
    return (
        "https://portal.azure.com/#view/Microsoft_Azure_Security/AttackPathType.ReactView/"
        f"attackPathType/{quote(str(attack_path_type), safe='')}/"
        f"attackPathTypeName/{quote(str(display_name), safe='')}/"
        f"attackPathId/{quote(str(attack_path_id), safe='')}"
    )


def _report_risk_sentence(path_analysis: Dict[str, Any], active_resources: List[Dict[str, Any]]) -> str:
    exposed = path_analysis.get("internet_exposed")
    cvss = float(path_analysis.get("max_cvss_score") or 0.0)
    prod_count = sum(1 for resource in active_resources if resource.get("environment") == "PROD")
    verdict = path_analysis.get("overall_verdict", "Needs Review")

    parts = [f"Tool verdict: {verdict}."]
    if exposed:
        parts.append("The path includes internet-exposed access that could be used for initial compromise.")
    if cvss >= 7.0:
        parts.append(f"The attack path includes high-severity vulnerabilities up to CVSS {cvss:.1f}.")
    if prod_count:
        parts.append(f"{prod_count} in-scope resource(s) are classified as production.")
    return " ".join(parts)


def _report_consequence_sentence(active_resources: List[Dict[str, Any]]) -> str:
    if not active_resources:
        return "No in-scope resources require remediation based on the current subscription scope."

    exposed_names = [
        resource.get("resource_name") or resource.get("resource_id", "")
        for resource in active_resources
        if resource.get("has_critical_exposure") or resource.get("has_standard_exposure")
    ]
    stopped_names = [
        resource.get("resource_name") or resource.get("resource_id", "")
        for resource in active_resources
        if resource.get("vm_state") in ("stopped", "deallocated")
    ]

    parts = [
        "If left unresolved, an attacker could use the path for unauthorized access, lateral movement, or workload compromise."
    ]
    if exposed_names:
        parts.append(f"Internet-exposed resources include {', '.join(exposed_names[:3])}.")
    if stopped_names:
        parts.append(
            f"Stopped but vulnerable systems include {', '.join(stopped_names[:3])}; they still need patching before restart."
        )
    return " ".join(parts)


def determine_fp_verdict(
    environment: str,
    vm_state: str,
    nsg_analysis: Dict[str, Any],
    cvss_score: float,
    attack_vector: str,
    history: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[str, str, List[str]]:
    """
    Determine risk verdict for a VirtualMachine resource in an attack path.

    Priority rules (in order):

    CRITICAL — ports open to 0.0.0.0/0 (no IP restriction) with active CVEs:
      PROD + unrestricted exposure + CVSS ≥ 7.0  →  Critical - Network Accessible (Unrestricted)
      PROD + unrestricted exposure (any CVSS)    →  Critical - Patch Required
      DEV  + unrestricted exposure               →  Patch Recommended - Dev Environment

    IP-RESTRICTED ports (specific CIDR like 12.107.x.x/32) — treated as not exposed,
    fall through to attack vector / CVSS logic below.

    VM STOPPED (not exposed) — real vulnerability, reduced immediate risk:
      CVSS ≥ 7.0  →  Patch Required - VM Stopped (Patch Before Restart)
      CVSS < 7.0  →  Patch Recommended - VM Stopped (Patch Before Restart)

    NO EXPOSURE, VM RUNNING — severity driven by attack vector + CVSS:
      Network vector + CVSS ≥ 7.0  →  Patch Required (Network Reachable)       [Medium]
      Network vector + CVSS < 7.0  →  Patch Recommended (Network Reachable)    [Low-Medium]
      Local vector  + CVSS ≥ 7.0  →  Patch Recommended (Local - Lower Priority) [Low]
      Local vector  + CVSS < 7.0  →  Low Priority - Local Vector Only            [Low]
      DEV + non-Network            →  Likely False Positive - Dev Environment
      Default                      →  Needs Review

    A stopped VM is NOT a false positive — the vulnerability is real.
    Notify the responsible team to patch before the VM is restarted.

    Returns:
        (verdict, confidence, risk_notes)
    """
    risk_notes: List[str] = []
    publicly_exposed = _is_publicly_exposed(nsg_analysis)
    vm_stopped = vm_state in ("stopped", "deallocated")

    # Gather contextual notes
    if environment == "DEV":
        risk_notes.append("Development environment")
    if vm_stopped:
        risk_notes.append(
            f"VM is {vm_state} — vulnerability is real but not immediately exploitable; "
            "notify responsible team to patch before restart"
        )
    if not publicly_exposed:
        risk_notes.append("No internet exposure detected")

    # Historical pattern note
    if history:
        low_risk_verdicts = [
            h for h in history
            if "False Positive" in h.get("verdict", "") or "Patch Recommended" in h.get("verdict", "")
        ]
        if len(low_risk_verdicts) >= len(history) * 0.75:
            risk_notes.append(
                f"Historically low-risk in {len(low_risk_verdicts)}/{len(history)} prior analyses"
            )

    # --- Unrestricted internet exposure (0.0.0.0/0) ---
    # Only ports open to ANY source are critical — IP-restricted ports are not a risk.
    if publicly_exposed:
        if vm_stopped:
            return "Critical - Patch Required (VM Currently Stopped)", "High", risk_notes
        if environment == "DEV":
            return "Patch Recommended - Dev Environment (Unrestricted Port)", "Medium", risk_notes
        if cvss_score >= 7.0:
            return "Critical - Network Accessible (Unrestricted)", "High", risk_notes
        return "Critical - Patch Required", "High", risk_notes

    # --- VM stopped, not exposed ---
    if vm_stopped:
        if cvss_score >= 7.0:
            return "Patch Required - VM Stopped (Patch Before Restart)", "Medium", risk_notes
        return "Patch Recommended - VM Stopped (Patch Before Restart)", "Low", risk_notes

    # --- No exposure, VM running — severity by attack vector + CVSS ---
    if environment == "DEV" and attack_vector not in ("Network",):
        return "Likely False Positive - Dev Environment", "Medium", risk_notes

    if attack_vector == "Network":
        if cvss_score >= 7.0:
            return "Patch Required (Network Reachable)", "Medium", risk_notes
        return "Patch Recommended (Network Reachable)", "Low", risk_notes

    if attack_vector == "Local":
        if cvss_score >= 7.0:
            return "Patch Recommended (Local - Lower Priority)", "Low", risk_notes
        return "Low Priority - Local Vector Only", "Low", risk_notes

    if attack_vector == "Adjacent":
        if cvss_score >= 7.0:
            return "Patch Recommended (Adjacent Network)", "Low", risk_notes

    # Default
    if len(risk_notes) >= 2:
        return "Likely False Positive - Patch Recommended", "Low", risk_notes
    return "Needs Review", "Low", risk_notes


def determine_resource_verdict(
    resource_type: str,
    environment: str,
    nsg_analysis: Dict[str, Any],
    cvss_score: float,
    attack_vector: str,
    vm_state: Optional[str] = None,
    history: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[str, str, List[str]]:
    """
    Dispatch to the correct verdict logic based on resource type.

    - VirtualMachine: full determine_fp_verdict logic (VM state, PROD/DEV, NSG, CVSS, vector)
    - NetworkInterface: NSG-focused — no VM state; checks port exposure directly
    - Other: simplified — environment + CVSS + vector only

    Returns (verdict, confidence, risk_notes).
    """
    if resource_type == "VirtualMachine":
        return determine_fp_verdict(
            environment=environment,
            vm_state=vm_state or "unknown",
            nsg_analysis=nsg_analysis,
            cvss_score=cvss_score,
            attack_vector=attack_vector,
            history=history,
        )

    if resource_type == "NetworkInterface":
        return _verdict_for_nic(environment, nsg_analysis, cvss_score, attack_vector)

    # StorageAccount, KeyVault, AKSCluster, SQLServer, ContainerRegistry, PublicIP, Other
    return _verdict_for_generic_resource(environment, nsg_analysis, cvss_score, attack_vector)


def _verdict_for_nic(
    environment: str,
    nsg_analysis: Dict[str, Any],
    cvss_score: float,
    attack_vector: str,
) -> Tuple[str, str, List[str]]:
    """
    Verdict logic for Network Interface resources.

    Only ports open to 0.0.0.0/0 (unrestricted) are flagged.
    Ports open to specific CIDRs are not a risk and are not flagged.
    """
    risk_notes: List[str] = []
    if environment == "DEV":
        risk_notes.append("Development environment")

    # has_critical/has_standard are only True for unrestricted (0.0.0.0/0) rules
    has_critical = bool(nsg_analysis.get("has_critical_exposure"))
    has_standard = bool(nsg_analysis.get("has_standard_exposure"))
    critical_ports = nsg_analysis.get("critical_ports") or []

    if has_critical:
        port_str = f"ports: {', '.join(critical_ports)}" if critical_ports else "critical ports"
        risk_notes.append(f"NIC NSG exposes management ports to internet — no IP restriction ({port_str})")
        confidence = "High" if environment == "PROD" else "Medium"
        return "NIC - Critical Port Exposed (Unrestricted)", confidence, risk_notes

    if has_standard:
        risk_notes.append("NIC NSG exposes standard ports (80/443) to internet — no IP restriction")
        return "NIC - Standard Port Exposed", "Medium", risk_notes

    if cvss_score >= 7.0 and attack_vector == "Network":
        risk_notes.append(f"Network-reachable vulnerability (CVSS {cvss_score})")
        return "NIC - Patch Required (Network Reachable)", "Low", risk_notes

    return "NIC - No Critical Exposure", "Low", risk_notes


def _verdict_for_generic_resource(
    environment: str,
    nsg_analysis: Dict[str, Any],
    cvss_score: float,
    attack_vector: str,
) -> Tuple[str, str, List[str]]:
    """Verdict logic for non-VM, non-NIC Azure resources."""
    risk_notes: List[str] = []
    if environment == "DEV":
        risk_notes.append("Development environment")

    internet_exposed = bool(
        nsg_analysis.get("has_critical_exposure") or nsg_analysis.get("has_standard_exposure")
    )

    if internet_exposed and cvss_score >= 7.0 and attack_vector == "Network":
        return "Critical - Patch Required", "High", risk_notes

    if cvss_score >= 7.0 and attack_vector == "Network":
        return "Patch Required (Network Reachable)", "High", risk_notes

    if cvss_score >= 7.0:
        return "Patch Recommended", "Medium", risk_notes

    return "Needs Review", "Low", risk_notes


class AttackPathPipeline:
    """On-demand attack path triage pipeline."""

    def __init__(self, store: Optional[OperationalStore] = None):
        self.store = store or OperationalStore()

    def analyze_attack_path(
        self,
        attack_path_id: str,
        limit_resources: int = 10,
        persist: bool = True,
        dedup_minutes: int = 60,
        force: bool = False,
    ) -> Dict[str, Any]:
        """
        Analyze a single attack path by ID.

        This is the primary interface: the user or agent picks one attack path
        and this method investigates it deeply — resource by resource.

        Deduplication: if the same path was analyzed within `dedup_minutes` and
        `force` is False, the stored result is returned immediately without
        re-querying Azure. Pass force=True to always re-analyze.

        Args:
            attack_path_id: The MDFC attack path ID to investigate.
            limit_resources: Max resources to analyze within the path.
            persist: Whether to store the result to the DB (default True).
            dedup_minutes: Skip re-analysis if analyzed within this window (default 60).
            force: Bypass deduplication and always re-analyze (default False).

        Returns:
            Dict with path_analysis and resource_analyses.
        """
        logger.info("Analyzing attack path: %s", attack_path_id)

        # Deduplication check
        if not force and dedup_minutes > 0:
            existing = self.store.get_attack_path_analysis(attack_path_id)
            if existing:
                analyzed_at_str = existing.get("analyzed_at")
                if analyzed_at_str:
                    try:
                        analyzed_at = datetime.fromisoformat(analyzed_at_str)
                        if analyzed_at.tzinfo is None:
                            analyzed_at = analyzed_at.replace(tzinfo=timezone.utc)
                        age_minutes = (
                            datetime.now(timezone.utc) - analyzed_at
                        ).total_seconds() / 60
                        if age_minutes < dedup_minutes:
                            logger.info(
                                "Path %s analyzed %.1f min ago — returning cached result (use force=True to override)",
                                attack_path_id,
                                age_minutes,
                            )
                            resources = existing.pop("resources", [])
                            analysis_payload = existing.pop("analysis_payload", None) or {}
                            path_analysis = dict(analysis_payload)
                            path_analysis.update(existing)
                            path_analysis["skipped_reason"] = "recently_analyzed"
                            path_analysis["age_minutes"] = round(age_minutes, 1)
                            return {
                                "path_analysis": path_analysis,
                                "resource_analyses": resources,
                                "report": self._build_report(path_analysis, resources),
                            }
                    except Exception:
                        pass  # parse error — proceed with fresh analysis

        path_details = get_attack_path_details(attack_path_id)
        if not path_details:
            raise ValueError(f"Attack path not found: {attack_path_id}")

        # Wrap in a minimal path dict so _analyze_path can work with it
        path_stub = {
            "attack_path_id": attack_path_id,
            "display_name": path_details.get("display_name", ""),
            "risk_level": path_details.get("risk_level", ""),
        }

        path_analysis, resource_analyses = self._analyze_path(path_stub)

        # Respect limit_resources
        resource_analyses = resource_analyses[:limit_resources]
        path_analysis["resource_count"] = len(resource_analyses)

        # Generate LLM reasoning narrative (falls back to rule-based if not configured)
        reasoning = self._generate_reasoning(path_analysis, resource_analyses)
        path_analysis["llm_reasoning"] = reasoning
        report = self._build_report(path_analysis, resource_analyses)

        if persist:
            run_id = uuid.uuid4().hex
            analyzed_at = datetime.now(timezone.utc).isoformat()
            path_analysis["run_id"] = run_id
            path_analysis["analyzed_at"] = analyzed_at
            for resource in resource_analyses:
                resource["analyzed_at"] = analyzed_at
            self.store.save_attack_path_analysis(run_id, path_analysis, resource_analyses)

        return {
            "path_analysis": path_analysis,
            "resource_analyses": resource_analyses,
            "report": report,
        }

    def list_attack_paths(
        self,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """
        Retrieve attack paths from MDFC without analyzing them.

        Use this to let the user browse and pick a path to investigate.
        Always queries tenant-wide (all accessible subscriptions).
        The KQL already filters to High/Critical severity.

        Args:
            limit: Cap on the number of results returned (default 100).

        Returns:
            Lightweight list of paths suitable for display.
        """
        paths = get_attack_paths()
        return [
            {
                "attack_path_id": p.get("attack_path_id") or p.get("id", ""),
                "display_name": p.get("display_name", ""),
                "risk_level": p.get("risk_level", ""),
            }
            for p in paths[:limit]
        ]

    def poll_attack_paths(
        self,
        limit: int = 50,
    ) -> Dict[str, Any]:
        """
        Fetch all High/Critical attack paths tenant-wide and analyze each.

        Attack paths are always queried tenant-wide (all accessible subscriptions).
        The KQL in get_attack_paths already filters to High/Critical severity.

        Args:
            limit: Cap on how many paths to analyze in this run (default 50).

        Returns:
            Run summary with verdict breakdown.
        """
        run_id = uuid.uuid4().hex

        logger.info("Attack path poll started: run_id=%s limit=%s", run_id, limit)

        total = 0
        processed = 0
        skipped = 0
        errors: List[str] = []
        verdict_summary: Dict[str, int] = {}

        try:
            all_paths = get_attack_paths()
            paths = all_paths[:limit]
            total = len(paths)
            logger.info("Retrieved %d attack paths", total)

            for path in paths:
                path_id = path.get("attack_path_id") or path.get("id", "")
                if not path_id:
                    skipped += 1
                    continue

                try:
                    path_analysis, resource_analyses = self._analyze_path(path)
                    self.store.save_attack_path_analysis(run_id, path_analysis, resource_analyses)

                    verdict = path_analysis.get("overall_verdict", "Unknown")
                    verdict_summary[verdict] = verdict_summary.get(verdict, 0) + 1
                    processed += 1

                    logger.info(
                        "Analyzed path %s: verdict=%s resources=%d",
                        path_id,
                        verdict,
                        len(resource_analyses),
                    )
                except Exception as exc:
                    logger.error("Failed to analyze path %s: %s", path_id, exc)
                    errors.append(f"{path_id}: {exc}")
                    skipped += 1

        except Exception as exc:
            logger.error("Attack path poll failed: %s", exc)
            errors.append(str(exc))

        result = {
            "run_id": run_id,
            "status": "completed" if not errors else "completed_with_errors",
            "total_paths": total,
            "processed_paths": processed,
            "skipped_paths": skipped,
            "verdict_summary": verdict_summary,
            "errors": errors,
        }
        logger.info("Attack path poll complete: %s", result)
        return result

    def _analyze_path(
        self, path: Dict[str, Any]
    ) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
        """
        Analyze a single attack path.

        Returns:
            (path_analysis, resource_analyses)
        """
        path_id = path.get("attack_path_id") or path.get("id", "")

        # Fetch full path details (includes entities and insights)
        path_details = get_attack_path_details(path_id) or path

        # Extract insights (CVSS, attack vector, internet exposure)
        insights = analyze_attack_path_insights(path_details)
        internet_exposed = insights.get("internet_exposed", False)
        has_vulnerabilities = insights.get("has_vulnerabilities", False)
        max_cvss = float(insights.get("max_cvss_score") or 0.0)
        primary_vector = insights.get("primary_attack_vector", "Unknown")

        # Extract affected resource IDs
        affected_resources = self._extract_resources(path_details)

        # Analyze each resource
        resource_analyses: List[Dict[str, Any]] = []
        for resource_id in affected_resources[:10]:  # cap per path
            try:
                resource_result = self._analyze_resource(
                    resource_id=resource_id,
                    path_id=path_id,
                    path_cvss=max_cvss,
                    path_vector=primary_vector,
                )
                resource_analyses.append(resource_result)
            except Exception as exc:
                logger.warning("Resource analysis failed %s: %s", resource_id, exc)
                resource_analyses.append({
                    "resource_id": resource_id,
                    "resource_name": resource_id.split("/")[-1],
                    "verdict": "Analysis Error",
                    "error": str(exc),
                })

        # Roll up overall verdict from resource-level verdicts
        overall_verdict, overall_confidence = self._rollup_verdict(resource_analyses)

        path_analysis = {
            "attack_path_id": path_id,
            "path_name": path_details.get("display_name") or path.get("display_name", ""),
            "description": path_details.get("description", ""),
            "attack_story": path_details.get("attack_story", ""),
            "attack_path_type": path_details.get("attack_path_type", ""),
            "remediation_steps": path_details.get("remediation_steps", ""),
            "risk_level": path_details.get("risk_level") or path.get("risk_level", ""),
            "internet_exposed": internet_exposed,
            "has_vulnerabilities": has_vulnerabilities,
            "max_cvss_score": max_cvss,
            "primary_attack_vector": primary_vector,
            "overall_verdict": overall_verdict,
            "overall_confidence": overall_confidence,
            "resource_count": len(resource_analyses),
        }

        return path_analysis, resource_analyses

    def _analyze_resource(
        self,
        resource_id: str,
        path_id: str,
        path_cvss: float,
        path_vector: str,
    ) -> Dict[str, Any]:
        """
        Analyze a single resource within an attack path.

        Behavior is resource-type-aware:
          - VirtualMachine: VM state + NSG + CVE + PROD/DEV verdict
          - NetworkInterface: NSG-focused — no VM state, NIC-specific verdict
          - Other (Storage, KeyVault, SQL, AKS, etc.): environment + CVSS + vector
        """
        resource_name = resource_id.split("/")[-1] if "/" in resource_id else resource_id
        resource_type = _classify_resource_type(resource_id)

        # Classify environment — subscription list is authoritative
        environment = detect_environment(resource_id)

        # EU subscriptions are out of scope — return immediately without analysis
        if environment == "IGNORED":
            logger.debug("Skipping EU resource: %s", resource_id)
            return {
                "resource_id": resource_id,
                "resource_name": resource_name,
                "resource_type": resource_type,
                "environment": "IGNORED",
                "verdict": "Ignored - EU Subscription (Out of Scope)",
                "confidence": "N/A",
                "skipped": True,
            }

        # VM state — only meaningful for VirtualMachine resources
        vm_state: Optional[str] = None
        if resource_type == "VirtualMachine":
            vm_state = get_vm_power_state(resource_id)

        nsg_analysis = analyze_nsg_exposure(resource_id)

        # CVE lookup — works for all resource types (subscription-level data)
        cve_details = get_cve_details_for_resource(resource_id, limit=20)

        if cve_details:
            top_cve = cve_details[0]
            cvss_score = top_cve["cvss_score"]
            attack_vector = top_cve["attack_vector"]
            for cve in cve_details[1:]:
                if ATTACK_VECTOR_PRIORITY.get(cve["attack_vector"], 0) > ATTACK_VECTOR_PRIORITY.get(attack_vector, 0):
                    attack_vector = cve["attack_vector"]
                    cvss_score = max(cvss_score, cve["cvss_score"])
        else:
            # No active CVEs found for this specific resource.
            # Do NOT inherit the path-level CVSS — that score belongs to other
            # resources in the attack path, not this one. Using it here would
            # cause a false "Network Reachable" verdict on a patched resource.
            cvss_score = 0.0
            attack_vector = "Unknown"

        # Risk score — pass vm_state only for VMs; "n/a" for other types
        risk_modifier, explanations = calculate_risk_modifier(
            environment, vm_state or "n/a", nsg_analysis
        )
        risk = calculate_resource_risk_score(resource_id, risk_modifier, explanations)
        vulnerability_priority = _get_vulnerability_priority_label(cvss_score, attack_vector)

        # Historical context for this resource
        history = self.store.get_resource_history(resource_id, limit=10)

        # Type-aware verdict
        verdict, confidence, risk_notes = determine_resource_verdict(
            resource_type=resource_type,
            environment=environment,
            nsg_analysis=nsg_analysis,
            cvss_score=cvss_score,
            attack_vector=attack_vector,
            vm_state=vm_state,
            history=history,
        )

        result: Dict[str, Any] = {
            "resource_id": resource_id,
            "resource_name": resource_name,
            "resource_type": resource_type,
            "environment": environment,
            "has_critical_exposure": bool(nsg_analysis.get("has_critical_exposure")),
            "has_standard_exposure": bool(nsg_analysis.get("has_standard_exposure")),
            "exposed_ports": _summarize_exposed_ports(nsg_analysis),
            "cvss_score": cvss_score,
            "attack_vector": attack_vector,
            "vulnerability_priority": vulnerability_priority,
            "risk_score": risk.get("risk_score"),
            "cve_count": len(cve_details),
            "top_cves": cve_details[:5],
            "verdict": verdict,
            "confidence": confidence,
            "risk_notes": risk_notes,
            "business_impact": generate_impact_explanation(
                environment, vm_state or "n/a", nsg_analysis
            ),
        }

        # Only include vm_state for VirtualMachine resources
        if resource_type == "VirtualMachine":
            result["vm_state"] = vm_state

        return result

    def _build_report(
        self,
        path_analysis: Dict[str, Any],
        resource_analyses: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Build the JSON report returned with the analyze response."""
        active_resources = [resource for resource in resource_analyses if not resource.get("skipped")]
        path_name = path_analysis.get("path_name") or path_analysis.get("attack_path_id", "")
        description = path_analysis.get("description") or ""
        issue_summary = (
            description
            or f"Attack path '{path_name}' links {len(resource_analyses)} resource(s) with a {path_analysis.get('risk_level', 'Unknown')} platform risk rating."
        )
        portal_url = _build_attack_path_portal_url(
            str(path_analysis.get("attack_path_type") or ""),
            str(path_analysis.get("path_name") or ""),
            str(path_analysis.get("attack_path_id") or ""),
        )

        affected_resources = [
            {
                "resource_id": resource.get("resource_id", ""),
                "resource_name": resource.get("resource_name"),
                "resource_type": resource.get("resource_type"),
                "environment": resource.get("environment"),
                "verdict": resource.get("verdict"),
                "business_impact": resource.get("business_impact"),
                "cvss_score": resource.get("cvss_score"),
                "attack_vector": resource.get("attack_vector"),
                "exposed_ports": resource.get("exposed_ports", []),
            }
            for resource in resource_analyses
        ]

        patch_targets: List[Dict[str, Any]] = []
        for resource in active_resources:
            findings = self._build_patch_findings(resource)
            if not findings:
                continue
            patch_targets.append(
                {
                    "resource_id": resource.get("resource_id", ""),
                    "resource_name": resource.get("resource_name"),
                    "resource_type": resource.get("resource_type"),
                    "environment": resource.get("environment"),
                    "verdict": resource.get("verdict"),
                    "findings": findings,
                }
            )

        return {
            "issue_summary": issue_summary,
            "security_risk": _report_risk_sentence(path_analysis, active_resources),
            "potential_consequences": _report_consequence_sentence(active_resources),
            "tool_verdict": {
                "verdict": path_analysis.get("overall_verdict"),
                "confidence": path_analysis.get("overall_confidence"),
                "reasoning": path_analysis.get("llm_reasoning"),
            },
            "attack_path_portal_url": portal_url,
            "affected_resources": affected_resources,
            "patch_targets": patch_targets,
        }

    @staticmethod
    def _build_patch_findings(resource: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Extract remediation findings for one resource."""
        top_cves = resource.get("top_cves") or []
        findings: List[Dict[str, Any]] = []

        for cve in top_cves:
            findings.append(
                {
                    "finding_id": cve.get("cve_id"),
                    "title": cve.get("cve_id") or "Active vulnerability finding",
                    "severity": cve.get("severity"),
                    "cvss_score": cve.get("cvss_score"),
                    "attack_vector": cve.get("attack_vector"),
                    "software_name": cve.get("software_name"),
                    "remediation": "Apply vendor patches or software updates for the affected package.",
                }
            )

        if findings:
            return findings

        cvss_score = float(resource.get("cvss_score") or 0.0)
        if cvss_score <= 0:
            return []

        return [
            {
                "finding_id": None,
                "title": resource.get("vulnerability_priority") or "Active vulnerability finding",
                "severity": resource.get("verdict"),
                "cvss_score": cvss_score,
                "attack_vector": resource.get("attack_vector"),
                "software_name": None,
                "remediation": "Review the active Defender vulnerability findings for this resource and apply the recommended patches.",
            }
        ]

    def _generate_reasoning(
        self,
        path_analysis: Dict[str, Any],
        resource_analyses: List[Dict[str, Any]],
    ) -> str:
        """
        Call the LLM to produce a plain-English reasoning narrative for the analysis.

        Falls back to a rule-based summary if LLM is not configured or fails.
        Only used for targeted single-path investigations, not bulk polls.
        """
        api_key = os.getenv("OPENAI_API_KEY", "")
        if not api_key:
            return self._fallback_reasoning(path_analysis, resource_analyses)

        try:
            from src.llm.client import get_llm_client
            llm = get_llm_client()

            resource_lines = []
            for r in resource_analyses:
                line = (
                    f"- {r.get('resource_name', r.get('resource_id', 'unknown'))} "
                    f"[{r.get('resource_type', 'Other')}]: "
                    f"env={r.get('environment', '?')}, "
                    f"vm_state={r.get('vm_state', 'n/a')}, "
                    f"exposure={'critical' if r.get('has_critical_exposure') else 'standard' if r.get('has_standard_exposure') else 'none'}, "
                    f"CVSS={r.get('cvss_score', 0)}, "
                    f"vector={r.get('attack_vector', '?')}, "
                    f"verdict={r.get('verdict', '?')}"
                )
                if r.get("fp_indicators"):
                    line += f", notes={'; '.join(r['fp_indicators'])}"
                resource_lines.append(line)

            system_prompt = (
                "You are a cloud security analyst reviewing Microsoft Defender for Cloud attack paths. "
                "Given the structured analysis below, write a concise 3-5 sentence plain-English summary "
                "for a security team. Focus on: what the actual risk is, whether action is urgently needed, "
                "and what the team should do. Do not repeat the raw numbers — interpret them. "
                "If a VM is stopped, emphasise that the vulnerability still needs patching before it restarts."
            )

            user_prompt = (
                f"Attack Path: {path_analysis.get('path_name', path_analysis.get('attack_path_id', ''))}\n"
                f"Risk Level: {path_analysis.get('risk_level', '')}\n"
                f"Internet Exposed: {path_analysis.get('internet_exposed', False)}\n"
                f"Max CVSS: {path_analysis.get('max_cvss_score', 0)}\n"
                f"Primary Attack Vector: {path_analysis.get('primary_attack_vector', 'Unknown')}\n"
                f"Overall Verdict: {path_analysis.get('overall_verdict', '')} "
                f"[confidence: {path_analysis.get('overall_confidence', '')}]\n\n"
                f"Resources analyzed:\n" + "\n".join(resource_lines)
            )

            response = llm.invoke([SystemMessage(content=system_prompt), HumanMessage(content=user_prompt)])
            reasoning = response.content.strip() if hasattr(response, "content") else str(response).strip()
            logger.info("LLM reasoning generated for path %s", path_analysis.get("attack_path_id"))
            return reasoning

        except Exception as exc:
            logger.warning("LLM reasoning failed, using fallback: %s", exc)
            return self._fallback_reasoning(path_analysis, resource_analyses)

    @staticmethod
    def _fallback_reasoning(
        path_analysis: Dict[str, Any],
        resource_analyses: List[Dict[str, Any]],
    ) -> str:
        """Rule-based summary when LLM is unavailable."""
        verdict = path_analysis.get("overall_verdict", "Unknown")
        path_name = path_analysis.get("path_name") or path_analysis.get("attack_path_id", "")
        resource_count = len(resource_analyses)
        cvss = path_analysis.get("max_cvss_score", 0)
        exposed = path_analysis.get("internet_exposed", False)

        stopped_vms = [
            r.get("resource_name", r.get("resource_id", ""))
            for r in resource_analyses
            if r.get("vm_state") in ("stopped", "deallocated")
        ]

        parts = [f"Attack path '{path_name}' affects {resource_count} resource(s)."]

        if "Critical" in verdict:
            parts.append(
                f"This is a critical finding — immediate action is required."
            )
        elif "Patch Required" in verdict:
            parts.append("Patching is required before these resources can be considered safe.")
        elif "False Positive" in verdict:
            parts.append(
                "Based on current context, this path is likely a false positive, "
                "but vulnerabilities should still be patched."
            )

        if exposed:
            parts.append("At least one resource is internet-exposed, increasing exploitation risk.")

        if cvss >= 7.0:
            parts.append(f"CVSS score of {cvss} indicates a high-severity vulnerability.")

        if stopped_vms:
            names = ", ".join(stopped_vms[:3])
            parts.append(
                f"VM(s) {names} are currently stopped but carry real vulnerabilities — "
                "the responsible team must be contacted to patch before restart."
            )

        return " ".join(parts)

    def _extract_resources(self, path_details: Dict[str, Any]) -> List[str]:
        """Extract affected resource IDs from a path details object."""
        affected = path_details.get("affected_resources", [])
        if affected:
            return [r for r in affected if isinstance(r, str)]

        # Fallback: parse entities
        entities = path_details.get("entities", [])
        resources: List[str] = []
        for entity in entities:
            if isinstance(entity, dict):
                rid = entity.get("entityIdentifiers", {}).get("azureResourceId", "")
                if rid:
                    resources.append(rid)
        return resources

    @staticmethod
    def _rollup_verdict(resource_analyses: List[Dict[str, Any]]) -> Tuple[str, str]:
        """Determine overall path verdict from per-resource verdicts.

        IGNORED resources (EU subscriptions) are excluded from the rollup —
        they do not affect the overall verdict.
        """
        if not resource_analyses:
            return "No Resources", "Low"

        # Exclude EU/IGNORED resources from verdict determination
        active = [r for r in resource_analyses if not r.get("skipped")]
        if not active:
            return "All Resources Ignored - Out of Scope", "N/A"

        verdicts = [r.get("verdict", "Needs Review") for r in active]

        # Most severe verdict wins (ordered Critical → Low)
        severity_order = [
            "Critical - Network Accessible (Unrestricted)",
            "Critical - Network Accessible",
            "Critical - Patch Required (VM Currently Stopped)",
            "Critical - Patch Required",
            "NIC - Critical Port Exposed (Unrestricted)",
            "Patch Recommended - Dev Environment (Unrestricted Port)",
            "Patch Required (Network Reachable)",
            "Patch Required - VM Stopped (Patch Before Restart)",
            "NIC - Standard Port Exposed",
            "NIC - Patch Required (Network Reachable)",
            "Patch Recommended (Network Reachable)",
            "Patch Recommended (Adjacent Network)",
            "Patch Recommended (Local - Lower Priority)",
            "Patch Recommended - VM Stopped (Patch Before Restart)",
            "NIC - No Critical Exposure",
            "Low Priority - Local Vector Only",
            "Needs Review",
            "Likely False Positive - Dev Environment",
            "Likely False Positive - Patch Recommended",
        ]

        # Map each resource's confidence to a numeric weight for aggregation
        confidence_rank = {"High": 3, "Medium": 2, "Low": 1, "N/A": 0}
        resource_confidences = [r.get("confidence", "Low") for r in active]
        avg_rank = sum(confidence_rank.get(c, 1) for c in resource_confidences) / len(resource_confidences)
        if avg_rank >= 2.5:
            overall_confidence = "High"
        elif avg_rank >= 1.5:
            overall_confidence = "Medium"
        else:
            overall_confidence = "Low"

        for candidate in severity_order:
            if candidate in verdicts:
                return candidate, overall_confidence

        # All analysis errors or unknown
        return verdicts[0], "Low"
