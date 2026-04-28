"""
Jira ticket creation service for MDFC attack path findings.

Creates structured Security Vulnerability tickets in the PSEC project
from attack path analysis results, with duplicate prevention via label search.
"""
import logging
import os
from typing import Any, Dict, List, Optional

from src.tools.jira import JiraManager

logger = logging.getLogger(__name__)


class AttackPathJiraService:
    """Creates Jira tickets for analyzed attack paths."""

    def __init__(self) -> None:
        self.jira = JiraManager()
        self.project_key = os.getenv("JIRA_PROJECT_KEY", "PSEC")
        self.assignee_email = os.getenv("JIRA_EMAIL", "")

    def create_ticket_for_attack_path(
        self,
        analysis_result: Dict[str, Any],
        force: bool = False,
    ) -> Dict[str, Any]:
        """
        Create a Jira Security Vulnerability ticket for an attack path.

        Skips creation if a ticket with the same AttackPath label already
        exists (duplicate prevention), unless force=True.

        Args:
            analysis_result: Dict returned by AttackPathPipeline.analyze_attack_path(),
                             containing keys: path_analysis, resource_analyses, report.
            force: If True, skip duplicate check and always create.

        Returns:
            {"status": "created"|"exists"|"error", "key": str, "url": str, "message": str}
        """
        path_analysis = analysis_result.get("path_analysis", {})
        report = analysis_result.get("report")

        attack_path_id = path_analysis.get("attack_path_id", "unknown")
        path_name = path_analysis.get("path_name") or attack_path_id
        risk_level = path_analysis.get("risk_level", "High")

        # Normalise report to a plain dict (may arrive as Pydantic model or dict)
        if report is not None and hasattr(report, "model_dump"):
            report = report.model_dump()

        # --- Duplicate check ---
        # Jira labels cannot contain spaces — no space after colon
        attack_path_label = f"AttackPath:{attack_path_id}"
        if not force:
            existing = self.jira.search_issue_by_label(attack_path_label, self.project_key)
            if existing:
                logger.info(
                    "Ticket already exists for attack path %s: %s",
                    attack_path_id,
                    existing["key"],
                )
                return {
                    "status": "exists",
                    "key": existing["key"],
                    "url": existing["url"],
                    "message": f"Ticket {existing['key']} already exists for this attack path.",
                }

        # --- Resolve assignee ---
        assignee_account_id: Optional[str] = None
        if self.assignee_email:
            assignee_account_id = self.jira.get_account_id(self.assignee_email)
            if not assignee_account_id:
                logger.warning("Could not resolve accountId for %s — ticket will be unassigned", self.assignee_email)

        # --- Build ticket fields ---
        summary = f"[MDC] - {path_name}"
        max_cvss = path_analysis.get("max_cvss_score")
        cvss_label = f"cvss-max:{max_cvss}" if max_cvss is not None else "cvss-max:unknown"
        labels = [
            "mdc-secagent-bot",
            attack_path_label,
            cvss_label,
        ]

        adf_description = _build_adf_description(path_analysis, report)

        # --- Create ticket ---
        result = self.jira.create_issue(
            summary=summary,
            description="",          # overridden below — we pass ADF directly
            priority="Medium",        # default; no override per requirements
            labels=labels,
            issue_type="Security Vulnerability",
            project_key=self.project_key,
            assignee_account_id=assignee_account_id,
            _adf_override=adf_description,
        )

        if result.get("error"):
            return {
                "status": "error",
                "key": None,
                "url": None,
                "message": result["error"],
            }

        return {
            "status": "created",
            "key": result.get("key"),
            "url": result.get("url"),
            "message": f"Created Jira ticket {result.get('key')} for attack path {attack_path_id}.",
        }


# ---------------------------------------------------------------------------
# ADF primitive builders
# ---------------------------------------------------------------------------

def _text(text: str, bold: bool = False) -> Dict[str, Any]:
    node: Dict[str, Any] = {"type": "text", "text": text}
    if bold:
        node["marks"] = [{"type": "strong"}]
    return node


def _link_text(text: str, url: str) -> Dict[str, Any]:
    return {
        "type": "text",
        "text": text,
        "marks": [{"type": "link", "attrs": {"href": url}}],
    }


def _paragraph(*inline_nodes) -> Dict[str, Any]:
    return {"type": "paragraph", "content": list(inline_nodes)}


def _heading(level: int, text: str) -> Dict[str, Any]:
    return {
        "type": "heading",
        "attrs": {"level": level},
        "content": [{"type": "text", "text": text}],
    }


def _table(headers: List[str], rows: List[List[Any]]) -> Dict[str, Any]:
    """Build an ADF table. Each cell value may be a string or an ADF inline node list."""

    def _cell(value: Any, is_header: bool = False) -> Dict[str, Any]:
        cell_type = "tableHeader" if is_header else "tableCell"
        if isinstance(value, list):
            # Pre-built list of inline ADF nodes
            inner = {"type": "paragraph", "content": value}
        else:
            inner = _paragraph(_text(str(value) if value is not None else "—"))
        return {"type": cell_type, "attrs": {}, "content": [inner]}

    header_row = {
        "type": "tableRow",
        "content": [_cell(h, is_header=True) for h in headers],
    }
    data_rows = [
        {"type": "tableRow", "content": [_cell(v) for v in row]}
        for row in rows
    ]
    return {
        "type": "table",
        "attrs": {"isNumberColumnEnabled": False, "layout": "default"},
        "content": [header_row] + data_rows,
    }


# ---------------------------------------------------------------------------
# Domain helpers
# ---------------------------------------------------------------------------

def _parse_resource_id(resource_id: str) -> Dict[str, str]:
    """Parse an Azure resource ID into its components (case-insensitive)."""
    parts = resource_id.split("/")
    # Format: /subscriptions/{sub}/resourceGroups/{rg}/providers/{ns}/{type}/{name}
    result: Dict[str, str] = {
        "subscription_id": "",
        "resource_group": "",
        "provider_namespace": "",
        "resource_type": "",
        "resource_name": resource_id.split("/")[-1],
    }
    lower = [p.lower() for p in parts]
    try:
        idx = lower.index("subscriptions")
        result["subscription_id"] = parts[idx + 1] if idx + 1 < len(parts) else ""
    except ValueError:
        pass
    try:
        idx = next(i for i, p in enumerate(lower) if p in ("resourcegroups", "resourcegroup"))
        result["resource_group"] = parts[idx + 1] if idx + 1 < len(parts) else ""
    except StopIteration:
        pass
    try:
        idx = lower.index("providers")
        result["provider_namespace"] = parts[idx + 1] if idx + 1 < len(parts) else ""
        result["resource_type"] = parts[idx + 2] if idx + 2 < len(parts) else ""
        result["resource_name"] = parts[idx + 3] if idx + 3 < len(parts) else result["resource_name"]
    except ValueError:
        pass
    return result


def _azure_resource_url(resource_id: str) -> str:
    """Build a direct Azure portal link for a resource."""
    return f"https://portal.azure.com/#resource{resource_id}/overview"


def _azure_subscription_url(subscription_id: str) -> str:
    """Build an Azure portal link for a subscription."""
    return (
        f"https://portal.azure.com/#view/Microsoft_Azure_Billing/"
        f"SubscriptionDetailsBladeV2/subscriptionId/{subscription_id}"
    )


def _nsg_exposure_label(resource: Dict[str, Any]) -> str:
    """
    Return a human-readable NSG exposure description.

    Infers exposure level from verdict text and exposed_ports since
    has_critical_exposure / has_standard_exposure are not in the report schema.
    """
    verdict = (resource.get("verdict") or "").lower()
    resource_type = (resource.get("resource_type") or "").lower()
    ports = resource.get("exposed_ports") or []

    if "networkinterface" in resource_type or resource_type == "networkinterface":
        return "NIC — see associated VM"

    if not ports:
        return "Limited to specific IPs — no unrestricted internet access detected"

    # Determine if this is unrestricted (critical) or standard
    critical_ports = {"22", "3389", "1433", "3306"}
    has_critical = any(str(p) in critical_ports for p in ports) or "unrestricted" in verdict
    port_str = ", ".join(str(p) for p in ports)

    if has_critical:
        return f"Port {port_str} open — unrestricted internet access (critical)"
    return f"Port {port_str} open — standard web traffic"


def _confidence_note(confidence: str) -> str:
    """Return a clarifying note for the confidence level."""
    notes = {
        "High": "findings are consistent and well-supported",
        "Medium": "some indicators are present but not all exposure checks confirmed",
        "Low": "limited data available — manual review recommended",
    }
    return notes.get(confidence, "see details below")


def _action_statement(overall_verdict: str, affected_resources: List[Dict[str, Any]]) -> str:
    """
    Return a concise action statement.
    Detects contradiction: verdict claims internet exposure but NSG shows none.
    """
    verdict_lower = overall_verdict.lower()
    any_exposed = any(r.get("exposed_ports") for r in affected_resources)

    if "false positive" in verdict_lower or "out of scope" in verdict_lower or "ignored" in verdict_lower:
        return "No action required — classified as false positive or out of scope."

    if "critical" in verdict_lower and not any_exposed:
        return (
            "Patching required — active CVEs are present and must be remediated. "
            "Note: NSG analysis did not detect unrestricted port exposure, "
            "so direct internet accessibility via open ports was not confirmed. "
            "The MDFC attack path classification may overstate the immediate risk."
        )

    if "critical" in verdict_lower and any_exposed:
        return "Immediate patching required — internet-exposed resource with active high-severity CVEs."

    if "patch required" in verdict_lower:
        return "Patching required — active CVEs present. Schedule remediation promptly."

    if "patch recommended" in verdict_lower:
        return "Patching recommended — lower urgency, address at next maintenance window."

    return "Review required — see details below."


# ---------------------------------------------------------------------------
# Main ADF description builder
# ---------------------------------------------------------------------------

def _build_adf_description(
    path_analysis: Dict[str, Any],
    report: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Build a full ADF document for the Jira ticket description."""
    content: List[Dict[str, Any]] = []

    path_name = path_analysis.get("path_name") or path_analysis.get("attack_path_id", "Unknown")
    portal_url = (report or {}).get("attack_path_portal_url", "")
    issue_summary = (report or {}).get("issue_summary", "")
    security_risk = (report or {}).get("security_risk", "")
    potential_consequences = (report or {}).get("potential_consequences", "")
    overall_verdict = path_analysis.get("overall_verdict", "")
    overall_confidence = path_analysis.get("overall_confidence", "")
    affected_resources = (report or {}).get("affected_resources", [])
    patch_targets = (report or {}).get("patch_targets", [])

    # =========================================================
    # SECTION 1: Verdict & Action Required
    # =========================================================
    content.append(_heading(2, "Verdict & Action Required"))

    content.append(_paragraph(
        _text("Tool Verdict: ", bold=True),
        _text(overall_verdict or "—"),
    ))

    if overall_confidence:
        content.append(_paragraph(
            _text("Confidence: ", bold=True),
            _text(f"{overall_confidence} — {_confidence_note(overall_confidence)}"),
        ))

    action = _action_statement(overall_verdict, affected_resources)
    content.append(_paragraph(
        _text("Action: ", bold=True),
        _text(action),
    ))

    # =========================================================
    # SECTION 2: Summary
    # =========================================================
    content.append(_heading(2, "Summary"))

    if issue_summary:
        content.append(_paragraph(_text(issue_summary)))

    if portal_url:
        content.append(_paragraph(
            _text("View in Azure Defender Portal: ", bold=True),
            _link_text(path_name, portal_url),
        ))

    if security_risk:
        content.append(_paragraph(
            _text("Security Risk: ", bold=True),
            _text(security_risk),
        ))

    if potential_consequences:
        content.append(_paragraph(
            _text("Potential Consequences: ", bold=True),
            _text(potential_consequences),
        ))

    # =========================================================
    # SECTION 3: Affected Resources
    # =========================================================
    if affected_resources:
        content.append(_heading(2, "Affected Resources"))
        resource_rows = []
        for r in affected_resources:
            rid = r.get("resource_id", "")
            parsed = _parse_resource_id(rid)
            sub_id = parsed["subscription_id"]
            rg = parsed["resource_group"]

            # Resource name as hyperlink
            resource_link = (
                [_link_text(r.get("resource_name") or parsed["resource_name"], _azure_resource_url(rid))]
                if rid else [_text(r.get("resource_name", "—"))]
            )
            # Subscription as hyperlink
            sub_link = (
                [_link_text(sub_id[:8] + "…", _azure_subscription_url(sub_id))]
                if sub_id else [_text("—")]
            )

            resource_rows.append([
                resource_link,
                r.get("resource_type", "—"),
                r.get("environment", "—"),
                sub_link,
                rg or "—",
                r.get("verdict", "—"),
                str(r.get("cvss_score", "—")) if r.get("cvss_score") else "—",
                _nsg_exposure_label(r),
            ])

        content.append(_table(
            ["Resource", "Type", "Environment", "Subscription", "Resource Group",
             "Verdict", "CVSS", "NSG Exposure"],
            resource_rows,
        ))

    # =========================================================
    # SECTION 4: Remediation — Patch Targets
    # =========================================================
    if patch_targets:
        content.append(_heading(2, "Remediation — Patch Targets"))
        for target in patch_targets:
            rid = target.get("resource_id", "")
            resource_name = target.get("resource_name") or rid.split("/")[-1] or "Unknown"
            content.append(_heading(3, resource_name))

            env = target.get("environment", "")
            verdict = target.get("verdict", "")
            if env or verdict:
                content.append(_paragraph(_text(f"Environment: {env}  |  Verdict: {verdict}")))

            # Resource hyperlink
            if rid:
                content.append(_paragraph(
                    _text("Azure Portal: ", bold=True),
                    _link_text(resource_name, _azure_resource_url(rid)),
                ))

            findings = target.get("findings", [])
            if findings:
                finding_rows = [
                    [
                        f.get("finding_id", "—"),
                        f.get("severity", "—"),
                        str(f.get("cvss_score", "—")) if f.get("cvss_score") is not None else "—",
                        f.get("attack_vector", "—"),
                        f.get("software_name", "—"),
                        f.get("remediation", "—"),
                    ]
                    for f in findings
                ]
                content.append(_table(
                    ["CVE ID", "Severity", "CVSS", "Attack Vector", "Software", "Remediation"],
                    finding_rows,
                ))

    # =========================================================
    # SECTION 5: Attack Path Details (technical context)
    # =========================================================
    content.append(_heading(2, "Attack Path Details"))

    risk_level = path_analysis.get("risk_level", "")
    detail_rows: List[List[str]] = [
        ["Attack Path Name", path_name],
        ["MDFC Risk Level", f"{risk_level} — Microsoft Defender's classification (independent of this tool's verdict)"],
        ["Max CVSS Score", str(path_analysis.get("max_cvss_score", "N/A"))],
        ["Primary Attack Vector", path_analysis.get("primary_attack_vector", "") or "—"],
        ["Internet Exposed (MDFC)", "Yes" if path_analysis.get("internet_exposed") else "No"],
        ["Has Vulnerabilities", "Yes" if path_analysis.get("has_vulnerabilities") else "No"],
        ["Resource Count", str(path_analysis.get("resource_count", "—"))],
    ]
    llm_reasoning = path_analysis.get("llm_reasoning", "")
    if llm_reasoning:
        detail_rows.append(["Tool Reasoning", llm_reasoning[:500]])

    content.append(_table(["Field", "Value"], detail_rows))

    # =========================================================
    # SECTION 6: Footer
    # =========================================================
    content.append({"type": "rule"})
    content.append(_paragraph(_text("Automatically created by MDFC Triage Sentinel.")))

    return {"type": "doc", "version": 1, "content": content}
