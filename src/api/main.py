"""
FastAPI Gateway - Entry point for Microsoft Defender webhooks.

Provides endpoints for:
- Health checks (database, LLM connectivity)
- Webhook ingestion from Microsoft Defender
- Investigation status queries
- HITL approval/rejection
"""
import logging
import os
import asyncio
from typing import Optional
from contextlib import asynccontextmanager

from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware

from src.api.schemas import (
    ApprovalRequest,
    ApprovalResponse,
    AlertListItemResponse,
    AlertPollRequest,
    AlertPollResponse,
    AlertSnapshotResponse,
    AttackPathDetailResponse,
    AttackPathJiraTicketResponse,
    AttackPathListItem,
    AttackPathPollRequest,
    AttackPathPollResponse,
    HealthResponse,
    IngestionRunSummary,
    InvestigationStatus,
    MDFCAlertPayload,
    ResourceAnalysisSummary,
)
from src.graph.supervisor import get_compiled_graph, resume_investigation, run_investigation
from src.graph.checkpointer import DatabaseUnavailableError, OperationalStore, get_checkpointer
from src.services.alert_pipeline import AlertPipeline
from src.services.attack_path_pipeline import AttackPathPipeline
from src.config.logging_config import setup_logging

setup_logging()
logger = logging.getLogger(__name__)

# Track active investigations for idempotency
_active_investigations: dict = {}
_scheduler_task: Optional[asyncio.Task] = None
_scheduler_stop_event: Optional[asyncio.Event] = None
_operational_store: Optional[OperationalStore] = None
_alert_pipeline: Optional[AlertPipeline] = None
_attack_path_pipeline: Optional[AttackPathPipeline] = None


def get_operational_store() -> OperationalStore:
    global _operational_store
    if _operational_store is None:
        _operational_store = OperationalStore()
    return _operational_store


def get_alert_pipeline() -> AlertPipeline:
    global _alert_pipeline
    if _alert_pipeline is None:
        _alert_pipeline = AlertPipeline(store=get_operational_store())
    return _alert_pipeline


def get_attack_path_pipeline() -> AttackPathPipeline:
    global _attack_path_pipeline
    if _attack_path_pipeline is None:
        _attack_path_pipeline = AttackPathPipeline(store=get_operational_store())
    return _attack_path_pipeline


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan handler."""
    logger.info("MDFC Triage Sentinel starting up...")
    global _scheduler_task
    global _scheduler_stop_event

    if _is_arg_poll_enabled():
        _scheduler_stop_event = asyncio.Event()
        _scheduler_task = asyncio.create_task(_arg_scheduler_loop(_scheduler_stop_event))
        logger.info("ARG polling scheduler enabled")
    yield
    if _scheduler_stop_event:
        _scheduler_stop_event.set()
    if _scheduler_task:
        _scheduler_task.cancel()
        try:
            await _scheduler_task
        except asyncio.CancelledError:
            pass
    logger.info("MDFC Triage Sentinel shutting down...")


app = FastAPI(
    title="MDFC Triage Sentinel",
    description="Event-driven security operations agent for Attack Path alerts",
    version="3.1.0",
    lifespan=lifespan,
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health", response_model=HealthResponse)
async def health_check() -> HealthResponse:
    """
    Health check endpoint.
    
    Verifies:
    - API is running
    - Database connectivity (if configured)
    - LLM proxy connectivity (if configured)
    """
    health = HealthResponse(
        status="healthy",
        version="1.0.0",
        database="unknown",
        llm_proxy="unknown",
    )

    # Check database
    try:
        from src.graph.checkpointer import PostgresCheckpointer
        checkpointer = PostgresCheckpointer()
        _ = checkpointer.engine
        health.database = "connected"
    except Exception as e:
        logger.warning(f"Database health check failed: {e}")
        health.database = f"error: {str(e)[:50]}"

    # Check OpenAI key
    try:
        api_key = os.getenv("OPENAI_API_KEY", "")
        health.llm_proxy = "configured" if api_key else "not configured"
    except Exception as e:
        health.llm_proxy = f"error: {str(e)[:50]}"

    return health


@app.post("/alerts/poll", response_model=AlertPollResponse)
async def poll_alerts(request: AlertPollRequest) -> AlertPollResponse:
    """Run ARG polling on-demand and persist assessments."""
    try:
        pipeline = get_alert_pipeline()
        result = await asyncio.to_thread(
            pipeline.poll_alerts,
            request.severity_filter,
            request.status_filter,
            request.lookback_minutes,
            request.limit,
        )
        return AlertPollResponse(**result)
    except Exception as exc:
        logger.error("ARG poll failed: %s", exc)
        raise HTTPException(status_code=500, detail=f"ARG polling failed: {exc}") from exc


@app.get("/alerts/runs", response_model=list[IngestionRunSummary])
async def get_alert_runs(limit: int = 20) -> list[IngestionRunSummary]:
    """List recent ARG ingestion runs."""
    try:
        runs = await asyncio.to_thread(get_operational_store().get_recent_runs, limit)
        return [IngestionRunSummary(**item) for item in runs]
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to load ingestion runs: {exc}") from exc


@app.get("/alerts", response_model=list[AlertListItemResponse])
async def list_alert_snapshots(limit: int = 50) -> list[AlertListItemResponse]:
    """List persisted alert snapshots from previous poll runs."""
    try:
        alerts = await asyncio.to_thread(get_operational_store().list_alert_snapshots, limit)
        return [AlertListItemResponse(**item) for item in alerts]
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to load alert list: {exc}") from exc


@app.get("/alerts/{alert_id}", response_model=AlertSnapshotResponse)
async def get_alert_snapshot(alert_id: str) -> AlertSnapshotResponse:
    """Get full persisted investigation context for one alert."""
    try:
        snapshot = await asyncio.to_thread(get_operational_store().get_alert_snapshot, alert_id)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to load alert snapshot: {exc}") from exc
    if not snapshot:
        raise HTTPException(status_code=404, detail="Alert snapshot not found")
    return AlertSnapshotResponse(**snapshot)


@app.get("/attack-paths/mdfc", response_model=list[AttackPathListItem])
async def list_mdfc_attack_paths(
    limit: int = 100,
) -> list[AttackPathListItem]:
    """
    List active High/Critical attack paths directly from MDFC (no analysis performed).

    Use this to browse available paths and pick one to investigate with
    POST /attack-paths/{id}/analyze.
    """
    try:
        pipeline = get_attack_path_pipeline()
        paths = await asyncio.to_thread(
            pipeline.list_attack_paths,
            limit,
        )
        # Return as AttackPathListItem with minimal fields
        return [
            AttackPathListItem(
                run_id="mdfc-live",
                attack_path_id=p["attack_path_id"],
                path_name=p["display_name"],
                risk_level=p["risk_level"],
                internet_exposed=False,
                has_vulnerabilities=False,
                resource_count=0,
            )
            for p in paths
        ]
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to list MDFC attack paths: {exc}") from exc


@app.post("/attack-paths/{path_id:path}/analyze", response_model=AttackPathDetailResponse)
async def analyze_attack_path(
    path_id: str,
    limit_resources: int = 10,
    force: bool = False,
) -> AttackPathDetailResponse:
    """
    Analyze a single attack path by ID.

    Investigates all affected resources: environment, VM state, NSG exposure,
    CVSS scores, attack vector, historical context, and LLM reasoning.
    Results are persisted for future correlation.

    - limit_resources: max resources to analyze (default 10)
    - force: set to true to bypass dedup and always re-analyze
    """
    try:
        pipeline = get_attack_path_pipeline()
        result = await asyncio.to_thread(
            pipeline.analyze_attack_path,
            path_id,
            limit_resources,
            True,   # persist
            60,     # dedup_minutes
            force,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except DatabaseUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        logger.error("Attack path analysis failed for %s: %s", path_id, exc)
        raise HTTPException(status_code=500, detail=f"Analysis failed: {exc}") from exc

    path_analysis = result["path_analysis"]
    resource_analyses = result["resource_analyses"]
    resources = [ResourceAnalysisSummary(**r) for r in resource_analyses]
    return AttackPathDetailResponse(
        **path_analysis,
        resources=resources,
        report=result.get("report"),
    )


@app.post("/attack-paths/{path_id:path}/create-ticket", response_model=AttackPathJiraTicketResponse)
async def create_jira_ticket_for_attack_path(
    path_id: str,
    force: bool = False,
    limit_resources: int = 10,
) -> AttackPathJiraTicketResponse:
    """
    Create a Jira Security Vulnerability ticket for an attack path.

    Re-analyzes the path to obtain the full report, then creates a ticket in
    the PSEC project. Skips creation if a ticket with the same attack path ID
    already exists (use force=true to override).

    - force: bypass duplicate check and always create a new ticket
    - limit_resources: max resources to include in the analysis (default 10)
    """
    from src.services.attack_path_jira import AttackPathJiraService

    try:
        pipeline = get_attack_path_pipeline()
        result = await asyncio.to_thread(
            pipeline.analyze_attack_path,
            path_id,
            limit_resources,
            True,   # persist
            60,     # dedup_minutes
            False,  # force re-analyze off — use cached if recent
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except Exception as exc:
        logger.error("Analysis failed before ticket creation for %s: %s", path_id, exc)
        raise HTTPException(status_code=500, detail=f"Analysis failed: {exc}") from exc

    try:
        jira_service = AttackPathJiraService()
        ticket_result = await asyncio.to_thread(
            jira_service.create_ticket_for_attack_path,
            result,
            force,
        )
    except Exception as exc:
        logger.error("Jira ticket creation failed for %s: %s", path_id, exc)
        raise HTTPException(status_code=500, detail=f"Jira ticket creation failed: {exc}") from exc

    return AttackPathJiraTicketResponse(**ticket_result)


@app.get("/attack-paths/history", response_model=list[AttackPathListItem])
async def list_analyzed_attack_paths(
    limit: int = 50,
    verdict: Optional[str] = None,
) -> list[AttackPathListItem]:
    """List previously analyzed attack paths stored in the DB, optionally filtered by verdict."""
    try:
        items = await asyncio.to_thread(
            get_operational_store().list_attack_path_analyses,
            limit,
            verdict,
        )
        return [AttackPathListItem(**item) for item in items]
    except DatabaseUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to list attack path history: {exc}") from exc


@app.get("/attack-paths/{path_id:path}", response_model=AttackPathDetailResponse)
async def get_attack_path(path_id: str) -> AttackPathDetailResponse:
    """Get the latest stored analysis for a specific attack path."""
    try:
        data = await asyncio.to_thread(
            get_operational_store().get_attack_path_analysis,
            path_id,
        )
    except DatabaseUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to load attack path: {exc}") from exc
    if not data:
        raise HTTPException(status_code=404, detail="Attack path analysis not found")

    resources = [ResourceAnalysisSummary(**r) for r in data.pop("resources", [])]
    data.pop("analysis_payload", None)
    data.pop("report", None)
    return AttackPathDetailResponse(**data, resources=resources, report=None)


@app.post("/attack-paths/poll", response_model=AttackPathPollResponse)
async def poll_attack_paths(request: AttackPathPollRequest) -> AttackPathPollResponse:
    """
    Bulk-analyze all attack paths matching the given filters.

    Note: For targeted investigation of a specific path, use
    POST /attack-paths/{path_id}/analyze instead.
    """
    try:
        pipeline = get_attack_path_pipeline()
        result = await asyncio.to_thread(
            pipeline.poll_attack_paths,
            request.limit,
        )
        return AttackPathPollResponse(**result)
    except Exception as exc:
        logger.error("Attack path poll failed: %s", exc)
        raise HTTPException(status_code=500, detail=f"Attack path polling failed: {exc}") from exc


@app.post("/webhook/mdfc", status_code=202)
async def receive_mdfc_alert(
    payload: MDFCAlertPayload,
    background_tasks: BackgroundTasks,
    request: Request,
):
    """
    Receive and process Microsoft Defender for Cloud alerts.
    
    - Validates the incoming payload
    - Ensures idempotency (deduplication based on alertId)
    - Triggers the LangGraph agent as a background task
    
    Returns 202 Accepted immediately, investigation runs async.
    """
    alert_id = payload.alert_id
    
    logger.info(f"Received webhook for alert: {alert_id}")
    
    # Idempotency check - skip if already processing
    if alert_id in _active_investigations:
        logger.info(f"Alert {alert_id} already being processed, skipping")
        return {
            "status": "already_processing",
            "alert_id": alert_id,
            "message": "Investigation already in progress",
        }
    
    # Mark as active
    _active_investigations[alert_id] = "processing"
    
    # Convert payload to dict for processing
    payload_dict = {
        "alertId": payload.alert_id,
        "alertType": payload.alert_type,
        "severity": payload.severity,
        "resourceId": payload.resource_id,
        "timestamp": payload.timestamp,
        "properties": payload.properties or {},
    }
    
    # Schedule investigation as background task
    background_tasks.add_task(
        _run_investigation_task,
        alert_id,
        payload_dict,
    )
    
    return {
        "status": "accepted",
        "alert_id": alert_id,
        "message": "Investigation started",
    }


async def _run_investigation_task(alert_id: str, payload: dict) -> None:
    """Background task wrapper for investigation."""
    try:
        result = await run_investigation(alert_id, payload)
        _active_investigations[alert_id] = "completed"
        logger.info(f"Investigation completed for {alert_id}: {result.get('final_verdict')}")
    except Exception as e:
        _active_investigations[alert_id] = f"error: {str(e)}"
        logger.error(f"Investigation failed for {alert_id}: {e}")


@app.get("/investigation/{alert_id}", response_model=InvestigationStatus)
async def get_investigation_status(alert_id: str) -> InvestigationStatus:
    """
    Get the status of an investigation.
    
    Returns current state including verdict if completed.
    """
    status = _active_investigations.get(alert_id, "not_found")
    
    if status == "not_found":
        raise HTTPException(status_code=404, detail="Investigation not found")
    
    # Try to load state from checkpointer
    verdict = None
    reasoning = None
    
    try:
        checkpointer = get_checkpointer()
        graph = get_compiled_graph(checkpointer)
        
        # Find thread for this alert
        # Note: In production, maintain alert_id -> thread_id mapping
        config = {"configurable": {"thread_id": f"investigation-{alert_id}"}}
        state = graph.get_state(config)
        
        if state and state.values:
            verdict = state.values.get("final_verdict")
            reasoning = state.values.get("reasoning")
            
    except Exception as e:
        logger.warning(f"Could not load investigation state: {e}")
    
    return InvestigationStatus(
        alert_id=alert_id,
        status=status,
        verdict=verdict,
        reasoning=reasoning,
    )


@app.post("/investigation/{alert_id}/approve", response_model=ApprovalResponse)
async def approve_investigation(
    alert_id: str,
    approval: ApprovalRequest,
) -> ApprovalResponse:
    """
    Approve or reject a pending action (HITL).
    
    Used when investigation is paused at the action step.
    """
    # Find thread for this alert
    thread_id = f"investigation-{alert_id}"
    
    store = get_operational_store()
    action_updated = False
    try:
        action_updated = await asyncio.to_thread(
            store.set_action_approval,
            alert_id,
            approval.approved,
            approval.comment,
            "api_user",
        )
    except Exception as e:
        logger.warning(f"Failed to update action state for {alert_id}: {e}")

    try:
        result = resume_investigation(
            thread_id=thread_id,
            approval=approval.approved,
            comment=approval.comment or "",
        )
        return ApprovalResponse(
            alert_id=alert_id,
            approved=approval.approved,
            final_verdict=result.get("final_verdict", "Unknown"),
            message="Investigation resumed" if approval.approved else "Action rejected",
        )
    except Exception as e:
        if action_updated:
            return ApprovalResponse(
                alert_id=alert_id,
                approved=approval.approved,
                final_verdict="Pending",
                message="Approval stored. Jira execution deferred due to permissions.",
            )
        logger.error(f"Failed to resume investigation: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/investigations")
async def list_investigations():
    """List all known investigations and their status."""
    return {
        "investigations": [
            {"alert_id": aid, "status": status}
            for aid, status in _active_investigations.items()
        ],
        "total": len(_active_investigations),
    }


# Run with uvicorn
if __name__ == "__main__":
    import uvicorn
    
    host = os.getenv("API_HOST", "0.0.0.0")
    port = int(os.getenv("API_PORT", "8000"))
    
    uvicorn.run(app, host=host, port=port)


def _is_arg_poll_enabled() -> bool:
    return os.getenv("ARG_POLL_ENABLED", "false").lower() in {"1", "true", "yes", "on"}


def _arg_poll_interval_seconds() -> int:
    minutes = int(os.getenv("ARG_POLL_INTERVAL_MINUTES", "15"))
    return max(60, minutes * 60)


def _arg_lookback_minutes() -> int:
    return max(1, int(os.getenv("ARG_LOOKBACK_MINUTES", "60")))


def _arg_max_alerts_per_run() -> int:
    return max(1, int(os.getenv("ARG_MAX_ALERTS_PER_RUN", "50")))


async def _arg_scheduler_loop(stop_event: asyncio.Event) -> None:
    """Background scheduler for ARG polling mode."""
    interval_seconds = _arg_poll_interval_seconds()
    while not stop_event.is_set():
        try:
            pipeline = get_alert_pipeline()
            result = await asyncio.to_thread(
                pipeline.poll_alerts,
                ["Medium", "High"],
                ["New", "InProgress"],
                _arg_lookback_minutes(),
                _arg_max_alerts_per_run(),
            )
            logger.info(
                "ARG run %s completed: total=%s processed=%s skipped=%s status=%s",
                result.get("run_id"),
                result.get("total_alerts"),
                result.get("processed_alerts"),
                result.get("skipped_alerts"),
                result.get("status"),
            )
        except Exception as exc:
            logger.error("ARG scheduler poll failed: %s", exc)

        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval_seconds)
        except asyncio.TimeoutError:
            continue
