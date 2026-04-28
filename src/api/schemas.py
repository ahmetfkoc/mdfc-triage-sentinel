"""
Pydantic schemas for API request/response validation.
"""
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class MDFCAlertPayload(BaseModel):
    """Schema for Microsoft Defender for Cloud alert payload."""

    model_config = ConfigDict(populate_by_name=True)

    alert_id: str = Field(..., alias="alertId")
    alert_type: str = Field(..., alias="alertType")
    severity: str
    resource_id: str = Field(..., alias="resourceId")
    timestamp: str
    properties: Optional[Dict[str, Any]] = None


class InvestigationStatus(BaseModel):
    """Schema for investigation status response."""
    
    alert_id: str
    status: str
    verdict: Optional[str] = None
    reasoning: Optional[str] = None


class HealthResponse(BaseModel):
    """Schema for health check response."""
    
    status: str
    version: str
    database: str
    llm_proxy: str


class ApprovalRequest(BaseModel):
    """Schema for HITL approval request."""
    
    approved: bool
    comment: Optional[str] = None


class ApprovalResponse(BaseModel):
    """Schema for HITL approval response."""
    
    alert_id: str
    approved: bool
    final_verdict: str
    message: str


class AlertPollRequest(BaseModel):
    """Schema for on-demand ARG polling."""

    severity_filter: List[str] = Field(default_factory=lambda: ["Medium", "High"])
    status_filter: List[str] = Field(default_factory=lambda: ["New", "InProgress"])
    lookback_minutes: int = 60
    limit: int = 50


class AlertPollResponse(BaseModel):
    """Result of a polling run."""

    run_id: str
    status: str
    total_alerts: int
    processed_alerts: int
    skipped_alerts: int
    errors: List[str] = Field(default_factory=list)
    alert_ids: List[str] = Field(default_factory=list)


class IngestionRunSummary(BaseModel):
    """Operational metadata for ingestion runs."""

    run_id: str
    status: str
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    total_alerts: int
    processed_alerts: int
    skipped_alerts: int
    query_params: Optional[Dict[str, Any]] = None
    error_message: Optional[str] = None


class AlertSnapshotResponse(BaseModel):
    """Detailed alert investigation snapshot."""

    alert_id: str
    title: Optional[str] = None
    alert_type: Optional[str] = None
    severity: Optional[str] = None
    status: Optional[str] = None
    is_active: bool
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    normalized_payload: Dict[str, Any]
    assessment_result: Dict[str, Any]
    rationale: Optional[List[str] | str] = None
    evidence: Optional[List[str] | str] = None
    resource_assessments: List[Dict[str, Any]] = Field(default_factory=list)
    action: Dict[str, Any] = Field(default_factory=dict)


class AlertListItemResponse(BaseModel):
    """Summary view for persisted alert snapshots."""

    alert_id: str
    title: Optional[str] = None
    alert_type: Optional[str] = None
    severity: Optional[str] = None
    status: Optional[str] = None
    is_active: bool
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    assessment_result: Dict[str, Any] = Field(default_factory=dict)
    action: Dict[str, Any] = Field(default_factory=dict)


class AttackPathAlert(BaseModel):
    """Extended schema for Attack Path specific alerts."""

    model_config = ConfigDict(populate_by_name=True)

    alert_id: str = Field(..., alias="alertId")
    alert_type: str = Field(..., alias="alertType")
    severity: str
    resource_id: str = Field(..., alias="resourceId")
    timestamp: str
    attack_path_id: Optional[str] = Field(None, alias="attackPathId")
    risk_level: Optional[str] = Field(None, alias="riskLevel")
    affected_resources: Optional[List[str]] = Field(None, alias="affectedResources")
    properties: Optional[Dict[str, Any]] = None


# --- Attack Path Pipeline schemas ---

class AttackPathPollRequest(BaseModel):
    """Request body for bulk attack path polling.

    Attack paths are always queried tenant-wide (all accessible subscriptions)
    at High/Critical severity — that is controlled by the KQL in defender.py.
    """

    limit: int = Field(default=50, ge=1, le=500, description="Max paths to analyze per run")


class AttackPathPollResponse(BaseModel):
    """Result of an attack path polling run."""

    run_id: str
    status: str
    total_paths: int
    processed_paths: int
    skipped_paths: int
    verdict_summary: Dict[str, int] = Field(default_factory=dict)
    errors: List[str] = Field(default_factory=list)


class AttackPathListItem(BaseModel):
    """Summary view for a stored attack path analysis."""

    id: Optional[int] = None
    run_id: str
    attack_path_id: str
    path_name: Optional[str] = None
    risk_level: Optional[str] = None
    internet_exposed: bool
    has_vulnerabilities: bool
    max_cvss_score: Optional[float] = None
    primary_attack_vector: Optional[str] = None
    overall_verdict: Optional[str] = None
    overall_confidence: Optional[str] = None
    resource_count: int
    analyzed_at: Optional[str] = None


class ResourceAnalysisSummary(BaseModel):
    """Per-resource analysis result within an attack path."""

    resource_id: str
    resource_name: Optional[str] = None
    resource_type: Optional[str] = None
    environment: Optional[str] = None
    vm_state: Optional[str] = None
    has_critical_exposure: bool = False
    has_standard_exposure: bool = False
    exposed_ports: List[str] = Field(default_factory=list)
    cvss_score: Optional[float] = None
    attack_vector: Optional[str] = None
    vulnerability_priority: Optional[str] = None
    verdict: Optional[str] = None
    fp_indicators: List[str] = Field(default_factory=list)
    risk_score: Optional[float] = None
    analyzed_at: Optional[str] = None


class AttackPathToolVerdictReport(BaseModel):
    """Summary of the tool's attack-path verdict."""

    verdict: Optional[str] = None
    confidence: Optional[str] = None
    reasoning: Optional[str] = None


class AttackPathAffectedResourceReportItem(BaseModel):
    """Resource entry included in the generated attack-path report."""

    resource_id: str
    resource_name: Optional[str] = None
    resource_type: Optional[str] = None
    environment: Optional[str] = None
    verdict: Optional[str] = None
    business_impact: Optional[str] = None
    cvss_score: Optional[float] = None
    attack_vector: Optional[str] = None
    exposed_ports: List[str] = Field(default_factory=list)


class AttackPathPatchFinding(BaseModel):
    """Specific vulnerability or software finding to remediate."""

    finding_id: Optional[str] = None
    title: str
    severity: Optional[str] = None
    cvss_score: Optional[float] = None
    attack_vector: Optional[str] = None
    software_name: Optional[str] = None
    remediation: Optional[str] = None


class AttackPathPatchTargetReportItem(BaseModel):
    """Resource-level remediation target included in the report."""

    resource_id: str
    resource_name: Optional[str] = None
    resource_type: Optional[str] = None
    environment: Optional[str] = None
    verdict: Optional[str] = None
    findings: List[AttackPathPatchFinding] = Field(default_factory=list)


class AttackPathReport(BaseModel):
    """Generated JSON report for an analyzed attack path."""

    issue_summary: str
    security_risk: str
    potential_consequences: str
    tool_verdict: AttackPathToolVerdictReport
    attack_path_portal_url: Optional[str] = None
    affected_resources: List[AttackPathAffectedResourceReportItem] = Field(default_factory=list)
    patch_targets: List[AttackPathPatchTargetReportItem] = Field(default_factory=list)


class AttackPathJiraTicketResponse(BaseModel):
    """Response for Jira ticket creation from an attack path analysis."""

    status: str  # "created", "exists", or "error"
    key: Optional[str] = None
    url: Optional[str] = None
    message: str


class AttackPathDetailResponse(BaseModel):
    """Full analysis for a single attack path including per-resource breakdown."""

    id: Optional[int] = None
    run_id: str
    attack_path_id: str
    path_name: Optional[str] = None
    risk_level: Optional[str] = None
    internet_exposed: bool
    has_vulnerabilities: bool
    max_cvss_score: Optional[float] = None
    primary_attack_vector: Optional[str] = None
    overall_verdict: Optional[str] = None
    overall_confidence: Optional[str] = None
    resource_count: int
    llm_reasoning: Optional[str] = None
    report: Optional[AttackPathReport] = None
    analyzed_at: Optional[str] = None
    resources: List[ResourceAnalysisSummary] = Field(default_factory=list)
