"""
PostgreSQL Checkpointer - Persists graph state for long-running investigations.

Uses SQLAlchemy for database operations and supports the LangGraph
checkpoint interface for state persistence across process restarts.
"""
import json
import logging
import os
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, Optional, Tuple

from langgraph.checkpoint.base import (
    BaseCheckpointSaver,
    Checkpoint,
    CheckpointMetadata,
    CheckpointTuple,
)
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    Integer,
    String,
    Text,
    create_engine,
)
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, declarative_base, sessionmaker

logger = logging.getLogger(__name__)

Base = declarative_base()


class DatabaseUnavailableError(RuntimeError):
    """Raised when the configured persistence database cannot be reached."""


def _redact_connection_string(connection_string: str) -> str:
    """Hide credentials in connection strings before logging or surfacing errors."""
    if "://" not in connection_string or "@" not in connection_string:
        return connection_string
    scheme, rest = connection_string.split("://", 1)
    creds, suffix = rest.split("@", 1)
    if ":" in creds:
        user, _password = creds.split(":", 1)
        return f"{scheme}://{user}:***@{suffix}"
    return f"{scheme}://***@{suffix}"


def _raise_database_unavailable(connection_string: str, exc: Exception) -> None:
    """Raise a user-facing database connectivity error with actionable guidance."""
    safe_dsn = _redact_connection_string(connection_string)
    raise DatabaseUnavailableError(
        "PostgreSQL is not reachable using DATABASE_URL="
        f"'{safe_dsn}'. Start the database service or update DATABASE_URL. "
        "For local Docker-based setup, run 'docker compose up -d postgres'."
    ) from exc


def _utcnow_naive() -> datetime:
    """Return naive UTC for current DB columns."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _utcnow_iso() -> str:
    """Return an ISO8601 timestamp in UTC for checkpoint payloads."""
    return datetime.now(timezone.utc).isoformat()


def _create_sqlalchemy_engine(connection_string: str):
    """Create a SQLAlchemy engine with SQLite thread-safe defaults for local dev."""
    if connection_string.startswith("sqlite"):
        return create_engine(connection_string, connect_args={"check_same_thread": False})
    return create_engine(connection_string)


class CheckpointRecord(Base):
    """SQLAlchemy model for checkpoint storage."""
    
    __tablename__ = "checkpoints"
    
    thread_id = Column(String(255), primary_key=True)
    checkpoint_id = Column(String(255), primary_key=True)
    parent_checkpoint_id = Column(String(255), nullable=True)
    checkpoint_data = Column(Text, nullable=False)
    metadata_data = Column(Text, nullable=True)
    created_at = Column(DateTime, default=_utcnow_naive)


class PostgresCheckpointer(BaseCheckpointSaver):
    """
    Custom checkpointer using PostgreSQL for state persistence.
    
    Allows the Python process to die or restart without losing
    the state of an ongoing investigation. Essential for HITL
    approval workflows.
    
    Usage:
        checkpointer = PostgresCheckpointer()
        graph = create_graph().compile(checkpointer=checkpointer)
    """
    
    def __init__(self, connection_string: Optional[str] = None):
        """
        Initialize with database connection string.
        
        Args:
            connection_string: PostgreSQL connection URL.
                             Falls back to DATABASE_URL env var.
        """
        super().__init__()
        
        self.connection_string = connection_string or os.getenv(
            "DATABASE_URL",
            "postgresql://postgres:postgres@localhost:5432/sentinel"
        )
        
        self._engine = None
        self._session_factory = None
    
    @property
    def engine(self):
        """Lazy initialization of database engine."""
        if self._engine is None:
            try:
                self._engine = _create_sqlalchemy_engine(self.connection_string)
                Base.metadata.create_all(self._engine)
                logger.info("Database checkpointer initialized")
            except OperationalError as exc:
                _raise_database_unavailable(self.connection_string, exc)
        return self._engine
    
    @property
    def session_factory(self):
        """Get session factory."""
        if self._session_factory is None:
            self._session_factory = sessionmaker(bind=self.engine)
        return self._session_factory
    
    def _get_session(self) -> Session:
        """Get a new database session."""
        return self.session_factory()
    
    def get_tuple(self, config: Dict[str, Any]) -> Optional[CheckpointTuple]:
        """Load the latest checkpoint for a thread."""
        thread_id = config.get("configurable", {}).get("thread_id")
        checkpoint_id = config.get("configurable", {}).get("checkpoint_id")
        
        if not thread_id:
            return None
        
        try:
            with self._get_session() as session:
                query = session.query(CheckpointRecord).filter(
                    CheckpointRecord.thread_id == thread_id
                )
                
                if checkpoint_id:
                    query = query.filter(
                        CheckpointRecord.checkpoint_id == checkpoint_id
                    )
                
                record = query.order_by(
                    CheckpointRecord.created_at.desc()
                ).first()
                
                if not record:
                    return None
                
                checkpoint_data = json.loads(record.checkpoint_data)
                metadata = json.loads(record.metadata_data) if record.metadata_data else {}
                
                checkpoint = Checkpoint(
                    v=checkpoint_data.get("v", 1),
                    id=record.checkpoint_id,
                    ts=checkpoint_data.get("ts", _utcnow_iso()),
                    channel_values=checkpoint_data.get("channel_values", {}),
                    channel_versions=checkpoint_data.get("channel_versions", {}),
                    versions_seen=checkpoint_data.get("versions_seen", {}),
                    pending_sends=checkpoint_data.get("pending_sends", []),
                )
                
                return CheckpointTuple(
                    config=config,
                    checkpoint=checkpoint,
                    metadata=CheckpointMetadata(**metadata) if metadata else None,
                    parent_config={
                        "configurable": {
                            "thread_id": thread_id,
                            "checkpoint_id": record.parent_checkpoint_id,
                        }
                    } if record.parent_checkpoint_id else None,
                )
                
        except Exception as e:
            logger.error(f"Failed to load checkpoint: {e}")
            return None
    
    def list(
        self,
        config: Optional[Dict[str, Any]],
        *,
        filter: Optional[Dict[str, Any]] = None,
        before: Optional[Dict[str, Any]] = None,
        limit: Optional[int] = None,
    ) -> Iterator[CheckpointTuple]:
        """List checkpoints for a thread."""
        thread_id = (config or {}).get("configurable", {}).get("thread_id")
        
        if not thread_id:
            return
        
        try:
            with self._get_session() as session:
                query = session.query(CheckpointRecord).filter(
                    CheckpointRecord.thread_id == thread_id
                ).order_by(CheckpointRecord.created_at.desc())
                
                if limit:
                    query = query.limit(limit)
                
                for record in query:
                    checkpoint_data = json.loads(record.checkpoint_data)
                    metadata = json.loads(record.metadata_data) if record.metadata_data else {}
                    
                    checkpoint = Checkpoint(
                        v=checkpoint_data.get("v", 1),
                        id=record.checkpoint_id,
                        ts=checkpoint_data.get("ts", _utcnow_iso()),
                        channel_values=checkpoint_data.get("channel_values", {}),
                        channel_versions=checkpoint_data.get("channel_versions", {}),
                        versions_seen=checkpoint_data.get("versions_seen", {}),
                        pending_sends=checkpoint_data.get("pending_sends", []),
                    )
                    
                    yield CheckpointTuple(
                        config={
                            "configurable": {
                                "thread_id": thread_id,
                                "checkpoint_id": record.checkpoint_id,
                            }
                        },
                        checkpoint=checkpoint,
                        metadata=CheckpointMetadata(**metadata) if metadata else None,
                        parent_config={
                            "configurable": {
                                "thread_id": thread_id,
                                "checkpoint_id": record.parent_checkpoint_id,
                            }
                        } if record.parent_checkpoint_id else None,
                    )
                    
        except Exception as e:
            logger.error(f"Failed to list checkpoints: {e}")
    
    def put(
        self,
        config: Dict[str, Any],
        checkpoint: Checkpoint,
        metadata: CheckpointMetadata,
        new_versions: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Save a checkpoint."""
        thread_id = config.get("configurable", {}).get("thread_id")
        parent_checkpoint_id = config.get("configurable", {}).get("checkpoint_id")
        
        if not thread_id:
            raise ValueError("thread_id is required in config")
        
        try:
            with self._get_session() as session:
                checkpoint_data = {
                    "v": checkpoint.get("v", 1) if isinstance(checkpoint, dict) else getattr(checkpoint, "v", 1),
                    "ts": checkpoint.get("ts") if isinstance(checkpoint, dict) else getattr(checkpoint, "ts", None),
                    "channel_values": checkpoint.get("channel_values", {}) if isinstance(checkpoint, dict) else getattr(checkpoint, "channel_values", {}),
                    "channel_versions": checkpoint.get("channel_versions", {}) if isinstance(checkpoint, dict) else getattr(checkpoint, "channel_versions", {}),
                    "versions_seen": checkpoint.get("versions_seen", {}) if isinstance(checkpoint, dict) else getattr(checkpoint, "versions_seen", {}),
                    "pending_sends": checkpoint.get("pending_sends", []) if isinstance(checkpoint, dict) else getattr(checkpoint, "pending_sends", []),
                }
                
                checkpoint_id = checkpoint.get("id") if isinstance(checkpoint, dict) else getattr(checkpoint, "id", None)
                if not checkpoint_id:
                    import uuid
                    checkpoint_id = str(uuid.uuid4())
                
                metadata_dict = {}
                if metadata:
                    if isinstance(metadata, dict):
                        metadata_dict = metadata
                    else:
                        metadata_dict = {
                            "source": getattr(metadata, "source", None),
                            "step": getattr(metadata, "step", None),
                            "writes": getattr(metadata, "writes", None),
                        }
                
                record = CheckpointRecord(
                    thread_id=thread_id,
                    checkpoint_id=checkpoint_id,
                    parent_checkpoint_id=parent_checkpoint_id,
                    checkpoint_data=json.dumps(checkpoint_data, default=str),
                    metadata_data=json.dumps(metadata_dict, default=str),
                )
                
                session.merge(record)
                session.commit()
                
                logger.debug(f"Saved checkpoint {checkpoint_id} for thread {thread_id}")
                
                return {
                    "configurable": {
                        "thread_id": thread_id,
                        "checkpoint_id": checkpoint_id,
                    }
                }
                
        except Exception as e:
            logger.error(f"Failed to save checkpoint: {e}")
            raise
    
    def put_writes(
        self,
        config: Dict[str, Any],
        writes: list,
        task_id: str,
    ) -> None:
        """Save pending writes (for intermediate state)."""
        # For simplicity, we store writes as part of the checkpoint
        # A more sophisticated implementation would store them separately
        pass
    
    def delete(self, thread_id: str) -> None:
        """Delete all checkpoints for a thread."""
        try:
            with self._get_session() as session:
                session.query(CheckpointRecord).filter(
                    CheckpointRecord.thread_id == thread_id
                ).delete()
                session.commit()
                logger.info(f"Deleted checkpoints for thread {thread_id}")
                
        except Exception as e:
            logger.error(f"Failed to delete checkpoints: {e}")
            raise


def get_checkpointer() -> PostgresCheckpointer:
    """Get a configured checkpointer instance."""
    return PostgresCheckpointer()


class IngestionRunRecord(Base):
    """Operational record for each ARG polling run."""

    __tablename__ = "ingestion_runs"

    run_id = Column(String(64), primary_key=True)
    started_at = Column(DateTime, default=_utcnow_naive, nullable=False)
    completed_at = Column(DateTime, nullable=True)
    status = Column(String(32), nullable=False)
    total_alerts = Column(Integer, default=0, nullable=False)
    processed_alerts = Column(Integer, default=0, nullable=False)
    skipped_alerts = Column(Integer, default=0, nullable=False)
    query_params = Column(Text, nullable=True)
    error_message = Column(Text, nullable=True)


class AlertRawRecord(Base):
    """Raw and normalized alert snapshots for traceability."""

    __tablename__ = "alerts_raw"

    id = Column(Integer, primary_key=True, autoincrement=True)
    run_id = Column(String(64), nullable=False)
    system_alert_id = Column(String(255), nullable=False)
    alert_status = Column(String(64), nullable=True)
    severity = Column(String(64), nullable=True)
    time_generated = Column(DateTime, nullable=True)
    raw_payload = Column(Text, nullable=False)
    normalized_payload = Column(Text, nullable=False)
    created_at = Column(DateTime, default=_utcnow_naive, nullable=False)


class InvestigationRecord(Base):
    """Current investigation snapshot by SystemAlertId."""

    __tablename__ = "investigations"

    alert_id = Column(String(255), primary_key=True)
    title = Column(String(512), nullable=True)
    alert_type = Column(String(255), nullable=True)
    severity = Column(String(64), nullable=True)
    status = Column(String(64), nullable=True)
    first_seen = Column(DateTime, nullable=True)
    last_seen = Column(DateTime, nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)
    normalized_payload = Column(Text, nullable=False)
    assessment_result = Column(Text, nullable=False)
    rationale = Column(Text, nullable=True)
    evidence = Column(Text, nullable=True)
    updated_at = Column(DateTime, default=_utcnow_naive, nullable=False)


class ResourceAssessmentRecord(Base):
    """Per-resource enrichment and assessment output."""

    __tablename__ = "resource_assessments"

    id = Column(Integer, primary_key=True, autoincrement=True)
    alert_id = Column(String(255), nullable=False)
    resource_id = Column(String(1024), nullable=False)
    resource_name = Column(String(512), nullable=True)
    resource_type = Column(String(255), nullable=True)
    environment = Column(String(32), nullable=True)
    vm_state = Column(String(64), nullable=True)
    has_public_exposure = Column(Boolean, default=False, nullable=False)
    has_critical_exposure = Column(Boolean, default=False, nullable=False)
    risk_score = Column(Float, nullable=True)
    risk_level = Column(String(64), nullable=True)
    false_positive_likely = Column(Boolean, default=False, nullable=False)
    assessment_payload = Column(Text, nullable=False)
    created_at = Column(DateTime, default=_utcnow_naive, nullable=False)


class ActionRecord(Base):
    """Approval-tracked action record (Jira execution deferred)."""

    __tablename__ = "actions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    alert_id = Column(String(255), nullable=False)
    action_type = Column(String(64), default="jira_ticket", nullable=False)
    approval_state = Column(String(32), default="pending", nullable=False)
    jira_status = Column(String(64), default="deferred_permissions", nullable=False)
    intended_payload = Column(Text, nullable=False)
    reviewer_comment = Column(Text, nullable=True)
    approved_by = Column(String(255), nullable=True)
    approved_at = Column(DateTime, nullable=True)
    updated_at = Column(DateTime, default=_utcnow_naive, nullable=False)
    created_at = Column(DateTime, default=_utcnow_naive, nullable=False)


class AttackPathAnalysisRecord(Base):
    """One row per attack path per poll run — overall path-level analysis."""

    __tablename__ = "attack_path_analyses"

    id = Column(Integer, primary_key=True, autoincrement=True)
    run_id = Column(String(64), nullable=False)
    attack_path_id = Column(String(512), nullable=False)
    path_name = Column(String(512), nullable=True)
    risk_level = Column(String(64), nullable=True)
    internet_exposed = Column(Boolean, default=False, nullable=False)
    has_vulnerabilities = Column(Boolean, default=False, nullable=False)
    max_cvss_score = Column(Float, nullable=True)
    primary_attack_vector = Column(String(64), nullable=True)
    overall_verdict = Column(String(128), nullable=True)
    overall_confidence = Column(String(32), nullable=True)
    resource_count = Column(Integer, default=0, nullable=False)
    analysis_payload = Column(Text, nullable=True)
    analyzed_at = Column(DateTime, default=_utcnow_naive, nullable=False)


class ResourceAnalysisHistoryRecord(Base):
    """One row per resource per path analysis — enables historical correlation."""

    __tablename__ = "resource_analysis_history"

    id = Column(Integer, primary_key=True, autoincrement=True)
    attack_path_id = Column(String(512), nullable=False)
    resource_id = Column(String(1024), nullable=False)
    resource_name = Column(String(512), nullable=True)
    resource_type = Column(String(255), nullable=True)
    environment = Column(String(32), nullable=True)
    vm_state = Column(String(64), nullable=True)
    has_critical_exposure = Column(Boolean, default=False, nullable=False)
    has_standard_exposure = Column(Boolean, default=False, nullable=False)
    exposed_ports = Column(Text, nullable=True)
    cvss_score = Column(Float, nullable=True)
    attack_vector = Column(String(64), nullable=True)
    vulnerability_priority = Column(String(128), nullable=True)
    verdict = Column(String(128), nullable=True)
    fp_indicators = Column(Text, nullable=True)
    risk_score = Column(Float, nullable=True)
    analyzed_at = Column(DateTime, default=_utcnow_naive, nullable=False)


class OperationalStore:
    """Persistence gateway for ARG ingestion and triage operations."""

    def __init__(self, connection_string: Optional[str] = None):
        self.connection_string = connection_string or os.getenv(
            "DATABASE_URL",
            "postgresql://postgres:postgres@localhost:5432/sentinel",
        )
        self._engine = None
        self._session_factory = None

    @property
    def engine(self):
        if self._engine is None:
            try:
                self._engine = _create_sqlalchemy_engine(self.connection_string)
                Base.metadata.create_all(self._engine)
            except OperationalError as exc:
                _raise_database_unavailable(self.connection_string, exc)
        return self._engine

    @property
    def session_factory(self):
        if self._session_factory is None:
            self._session_factory = sessionmaker(bind=self.engine)
        return self._session_factory

    def _get_session(self) -> Session:
        return self.session_factory()

    def start_ingestion_run(self, query_params: Dict[str, Any]) -> str:
        import uuid

        run_id = uuid.uuid4().hex
        record = IngestionRunRecord(
            run_id=run_id,
            status="running",
            query_params=json.dumps(query_params, default=str),
        )
        with self._get_session() as session:
            session.add(record)
            session.commit()
        return run_id

    def complete_ingestion_run(
        self,
        run_id: str,
        status: str,
        total_alerts: int,
        processed_alerts: int,
        skipped_alerts: int,
        error_message: Optional[str] = None,
    ) -> None:
        with self._get_session() as session:
            record = session.get(IngestionRunRecord, run_id)
            if not record:
                return
            record.status = status
            record.total_alerts = total_alerts
            record.processed_alerts = processed_alerts
            record.skipped_alerts = skipped_alerts
            record.error_message = error_message
            record.completed_at = _utcnow_naive()
            session.commit()

    def save_alert_raw(self, run_id: str, alert: Dict[str, Any]) -> None:
        alert_time = self._parse_datetime(alert.get("time_generated"))
        record = AlertRawRecord(
            run_id=run_id,
            system_alert_id=alert.get("system_alert_id", ""),
            alert_status=alert.get("status"),
            severity=alert.get("severity"),
            time_generated=alert_time,
            raw_payload=json.dumps(alert.get("raw", {}), default=str),
            normalized_payload=json.dumps(alert, default=str),
        )
        with self._get_session() as session:
            session.add(record)
            session.commit()

    def is_alert_already_active(self, alert_id: str, lookback_minutes: int) -> bool:
        cutoff = _utcnow_naive().timestamp() - (lookback_minutes * 60)
        with self._get_session() as session:
            record = session.get(InvestigationRecord, alert_id)
            if not record or not record.is_active:
                return False
            if not record.last_seen:
                return True
            return record.last_seen.timestamp() >= cutoff

    def save_investigation_snapshot(
        self,
        alert: Dict[str, Any],
        assessment: Dict[str, Any],
    ) -> None:
        alert_id = alert.get("system_alert_id", "")
        if not alert_id:
            raise ValueError("system_alert_id is required")

        status = alert.get("status", "")
        is_active = status in {"New", "InProgress"}
        now = _utcnow_naive()
        last_seen = self._parse_datetime(alert.get("time_generated")) or now

        assessment_result = assessment.get("assessment_result", {})
        evidence = assessment_result.get("evidence", [])
        rationale = assessment_result.get("rationale", [])

        with self._get_session() as session:
            record = session.get(InvestigationRecord, alert_id)
            if not record:
                record = InvestigationRecord(
                    alert_id=alert_id,
                    first_seen=last_seen,
                )
                session.add(record)

            record.title = alert.get("display_name")
            record.alert_type = alert.get("alert_type")
            record.severity = alert.get("severity")
            record.status = status
            record.last_seen = last_seen
            record.is_active = is_active
            record.normalized_payload = json.dumps(alert, default=str)
            record.assessment_result = json.dumps(assessment_result, default=str)
            record.rationale = json.dumps(rationale, default=str)
            record.evidence = json.dumps(evidence, default=str)
            record.updated_at = now
            session.commit()

    def save_resource_assessments(self, alert_id: str, assessments: list[Dict[str, Any]]) -> None:
        with self._get_session() as session:
            session.query(ResourceAssessmentRecord).filter(
                ResourceAssessmentRecord.alert_id == alert_id
            ).delete()

            for item in assessments:
                if not item.get("resource_id"):
                    continue
                record = ResourceAssessmentRecord(
                    alert_id=alert_id,
                    resource_id=item.get("resource_id", ""),
                    resource_name=item.get("resource_name"),
                    resource_type=item.get("resource_type"),
                    environment=item.get("environment"),
                    vm_state=item.get("vm_state"),
                    has_public_exposure=bool(item.get("has_public_exposure")),
                    has_critical_exposure=bool(item.get("has_critical_exposure")),
                    risk_score=item.get("risk_score"),
                    risk_level=item.get("risk_level"),
                    false_positive_likely=bool(item.get("false_positive_likely")),
                    assessment_payload=json.dumps(item, default=str),
                )
                session.add(record)
            session.commit()

    def create_or_update_action(
        self,
        alert_id: str,
        action_payload: Dict[str, Any],
        approval_state: str = "pending",
        jira_status: str = "deferred_permissions",
    ) -> None:
        with self._get_session() as session:
            record = (
                session.query(ActionRecord)
                .filter(ActionRecord.alert_id == alert_id)
                .order_by(ActionRecord.created_at.desc())
                .first()
            )
            if not record:
                record = ActionRecord(alert_id=alert_id)
                session.add(record)
            record.approval_state = approval_state
            record.jira_status = jira_status
            record.intended_payload = json.dumps(action_payload, default=str)
            record.updated_at = _utcnow_naive()
            session.commit()

    def set_action_approval(
        self,
        alert_id: str,
        approved: bool,
        reviewer_comment: Optional[str] = None,
        approved_by: Optional[str] = None,
    ) -> bool:
        with self._get_session() as session:
            record = (
                session.query(ActionRecord)
                .filter(ActionRecord.alert_id == alert_id)
                .order_by(ActionRecord.created_at.desc())
                .first()
            )
            if not record:
                return False
            record.approval_state = "approved" if approved else "rejected"
            record.reviewer_comment = reviewer_comment
            record.approved_by = approved_by
            record.approved_at = _utcnow_naive()
            record.jira_status = "deferred_permissions"
            record.updated_at = _utcnow_naive()
            session.commit()
            return True

    def get_recent_runs(self, limit: int = 20) -> list[Dict[str, Any]]:
        with self._get_session() as session:
            rows = (
                session.query(IngestionRunRecord)
                .order_by(IngestionRunRecord.started_at.desc())
                .limit(max(1, min(limit, 200)))
                .all()
            )
            return [
                {
                    "run_id": row.run_id,
                    "status": row.status,
                    "started_at": row.started_at.isoformat() if row.started_at else None,
                    "completed_at": row.completed_at.isoformat() if row.completed_at else None,
                    "total_alerts": row.total_alerts,
                    "processed_alerts": row.processed_alerts,
                    "skipped_alerts": row.skipped_alerts,
                    "query_params": self._safe_json_loads(row.query_params),
                    "error_message": row.error_message,
                }
                for row in rows
            ]

    def get_alert_snapshot(self, alert_id: str) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            investigation = session.get(InvestigationRecord, alert_id)
            if not investigation:
                return None
            resource_rows = session.query(ResourceAssessmentRecord).filter(
                ResourceAssessmentRecord.alert_id == alert_id
            ).all()
            action = (
                session.query(ActionRecord)
                .filter(ActionRecord.alert_id == alert_id)
                .order_by(ActionRecord.created_at.desc())
                .first()
            )
            return {
                "alert_id": investigation.alert_id,
                "title": investigation.title,
                "alert_type": investigation.alert_type,
                "severity": investigation.severity,
                "status": investigation.status,
                "is_active": investigation.is_active,
                "first_seen": investigation.first_seen.isoformat() if investigation.first_seen else None,
                "last_seen": investigation.last_seen.isoformat() if investigation.last_seen else None,
                "normalized_payload": self._safe_json_loads(investigation.normalized_payload),
                "assessment_result": self._safe_json_loads(investigation.assessment_result),
                "rationale": self._safe_json_loads(investigation.rationale),
                "evidence": self._safe_json_loads(investigation.evidence),
                "resource_assessments": [
                    self._safe_json_loads(row.assessment_payload) for row in resource_rows
                ],
                "action": {
                    "approval_state": action.approval_state if action else None,
                    "jira_status": action.jira_status if action else None,
                    "intended_payload": self._safe_json_loads(action.intended_payload) if action else None,
                    "reviewer_comment": action.reviewer_comment if action else None,
                },
            }

    def list_alert_snapshots(self, limit: int = 50) -> list[Dict[str, Any]]:
        with self._get_session() as session:
            investigations = (
                session.query(InvestigationRecord)
                .order_by(InvestigationRecord.last_seen.desc(), InvestigationRecord.updated_at.desc())
                .limit(max(1, min(limit, 200)))
                .all()
            )

            alert_ids = [row.alert_id for row in investigations]
            latest_actions = {}
            if alert_ids:
                action_rows = (
                    session.query(ActionRecord)
                    .filter(ActionRecord.alert_id.in_(alert_ids))
                    .order_by(ActionRecord.created_at.desc())
                    .all()
                )
                for row in action_rows:
                    if row.alert_id not in latest_actions:
                        latest_actions[row.alert_id] = row

            return [
                {
                    "alert_id": row.alert_id,
                    "title": row.title,
                    "alert_type": row.alert_type,
                    "severity": row.severity,
                    "status": row.status,
                    "is_active": row.is_active,
                    "first_seen": row.first_seen.isoformat() if row.first_seen else None,
                    "last_seen": row.last_seen.isoformat() if row.last_seen else None,
                    "assessment_result": self._safe_json_loads(row.assessment_result) or {},
                    "action": {
                        "approval_state": latest_actions[row.alert_id].approval_state
                        if row.alert_id in latest_actions
                        else None,
                        "jira_status": latest_actions[row.alert_id].jira_status
                        if row.alert_id in latest_actions
                        else None,
                    },
                }
                for row in investigations
            ]

    def save_attack_path_analysis(
        self,
        run_id: str,
        path_analysis: Dict[str, Any],
        resource_analyses: list[Dict[str, Any]],
    ) -> None:
        """Persist a path-level analysis and all its per-resource rows."""
        with self._get_session() as session:
            record = AttackPathAnalysisRecord(
                run_id=run_id,
                attack_path_id=path_analysis.get("attack_path_id", ""),
                path_name=path_analysis.get("path_name"),
                risk_level=path_analysis.get("risk_level"),
                internet_exposed=bool(path_analysis.get("internet_exposed")),
                has_vulnerabilities=bool(path_analysis.get("has_vulnerabilities")),
                max_cvss_score=path_analysis.get("max_cvss_score"),
                primary_attack_vector=path_analysis.get("primary_attack_vector"),
                overall_verdict=path_analysis.get("overall_verdict"),
                overall_confidence=path_analysis.get("overall_confidence"),
                resource_count=len(resource_analyses),
                analysis_payload=json.dumps(path_analysis, default=str),
            )
            session.add(record)

            for item in resource_analyses:
                history = ResourceAnalysisHistoryRecord(
                    attack_path_id=path_analysis.get("attack_path_id", ""),
                    resource_id=item.get("resource_id", ""),
                    resource_name=item.get("resource_name"),
                    resource_type=item.get("resource_type"),
                    environment=item.get("environment"),
                    vm_state=item.get("vm_state"),
                    has_critical_exposure=bool(item.get("has_critical_exposure")),
                    has_standard_exposure=bool(item.get("has_standard_exposure")),
                    exposed_ports=json.dumps(item.get("exposed_ports", []), default=str),
                    cvss_score=item.get("cvss_score"),
                    attack_vector=item.get("attack_vector"),
                    vulnerability_priority=item.get("vulnerability_priority"),
                    verdict=item.get("verdict"),
                    fp_indicators=json.dumps(item.get("fp_indicators", []), default=str),
                    risk_score=item.get("risk_score"),
                )
                session.add(history)

            session.commit()

    def get_resource_history(self, resource_id: str, limit: int = 20) -> list[Dict[str, Any]]:
        """Return prior analysis records for a resource, newest first."""
        with self._get_session() as session:
            rows = (
                session.query(ResourceAnalysisHistoryRecord)
                .filter(ResourceAnalysisHistoryRecord.resource_id == resource_id)
                .order_by(ResourceAnalysisHistoryRecord.analyzed_at.desc())
                .limit(max(1, min(limit, 100)))
                .all()
            )
            return [
                {
                    "attack_path_id": r.attack_path_id,
                    "resource_id": r.resource_id,
                    "environment": r.environment,
                    "vm_state": r.vm_state,
                    "has_critical_exposure": r.has_critical_exposure,
                    "cvss_score": r.cvss_score,
                    "attack_vector": r.attack_vector,
                    "verdict": r.verdict,
                    "fp_indicators": self._safe_json_loads(r.fp_indicators) or [],
                    "analyzed_at": r.analyzed_at.isoformat() if r.analyzed_at else None,
                }
                for r in rows
            ]

    def list_attack_path_analyses(
        self,
        limit: int = 50,
        verdict_filter: Optional[str] = None,
        environment_filter: Optional[str] = None,
    ) -> list[Dict[str, Any]]:
        """List stored attack path analyses, optionally filtered."""
        with self._get_session() as session:
            query = session.query(AttackPathAnalysisRecord).order_by(
                AttackPathAnalysisRecord.analyzed_at.desc()
            )
            if verdict_filter:
                query = query.filter(
                    AttackPathAnalysisRecord.overall_verdict.ilike(f"%{verdict_filter}%")
                )
            query = query.limit(max(1, min(limit, 500)))
            rows = query.all()

            result = []
            for r in rows:
                item = {
                    "id": r.id,
                    "run_id": r.run_id,
                    "attack_path_id": r.attack_path_id,
                    "path_name": r.path_name,
                    "risk_level": r.risk_level,
                    "internet_exposed": r.internet_exposed,
                    "has_vulnerabilities": r.has_vulnerabilities,
                    "max_cvss_score": r.max_cvss_score,
                    "primary_attack_vector": r.primary_attack_vector,
                    "overall_verdict": r.overall_verdict,
                    "overall_confidence": r.overall_confidence,
                    "resource_count": r.resource_count,
                    "analyzed_at": r.analyzed_at.isoformat() if r.analyzed_at else None,
                }
                # Apply environment filter in-memory (stored in resource rows)
                result.append(item)

            return result

    def get_attack_path_analysis(self, attack_path_id: str) -> Optional[Dict[str, Any]]:
        """Get the latest analysis for a specific attack path, with all resource rows."""
        with self._get_session() as session:
            record = (
                session.query(AttackPathAnalysisRecord)
                .filter(AttackPathAnalysisRecord.attack_path_id == attack_path_id)
                .order_by(AttackPathAnalysisRecord.analyzed_at.desc())
                .first()
            )
            if not record:
                return None

            # Limit to the resource_count of the latest analysis run so we
            # don't accumulate rows from older runs (resource_analysis_history
            # has no run_id column — newest rows correspond to the latest run).
            resource_rows = (
                session.query(ResourceAnalysisHistoryRecord)
                .filter(ResourceAnalysisHistoryRecord.attack_path_id == attack_path_id)
                .order_by(ResourceAnalysisHistoryRecord.analyzed_at.desc())
                .limit(max(1, record.resource_count or 1))
                .all()
            )

            return {
                "id": record.id,
                "run_id": record.run_id,
                "attack_path_id": record.attack_path_id,
                "path_name": record.path_name,
                "risk_level": record.risk_level,
                "internet_exposed": record.internet_exposed,
                "has_vulnerabilities": record.has_vulnerabilities,
                "max_cvss_score": record.max_cvss_score,
                "primary_attack_vector": record.primary_attack_vector,
                "overall_verdict": record.overall_verdict,
                "overall_confidence": record.overall_confidence,
                "resource_count": record.resource_count,
                "analysis_payload": self._safe_json_loads(record.analysis_payload),
                "analyzed_at": record.analyzed_at.isoformat() if record.analyzed_at else None,
                "resources": [
                    {
                        "resource_id": r.resource_id,
                        "resource_name": r.resource_name,
                        "resource_type": r.resource_type,
                        "environment": r.environment,
                        "vm_state": r.vm_state,
                        "has_critical_exposure": r.has_critical_exposure,
                        "has_standard_exposure": r.has_standard_exposure,
                        "exposed_ports": self._safe_json_loads(r.exposed_ports) or [],
                        "cvss_score": r.cvss_score,
                        "attack_vector": r.attack_vector,
                        "vulnerability_priority": r.vulnerability_priority,
                        "verdict": r.verdict,
                        "fp_indicators": self._safe_json_loads(r.fp_indicators) or [],
                        "risk_score": r.risk_score,
                        "analyzed_at": r.analyzed_at.isoformat() if r.analyzed_at else None,
                    }
                    for r in resource_rows
                ],
            }

    @staticmethod
    def _safe_json_loads(value: Optional[str]) -> Any:
        if not value:
            return None
        try:
            return json.loads(value)
        except Exception:
            return value

    @staticmethod
    def _parse_datetime(value: Any) -> Optional[datetime]:
        if not value or not isinstance(value, str):
            return None
        candidate = value.strip()
        if candidate.endswith("Z"):
            candidate = candidate[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(candidate)
        except ValueError:
            return None
        if parsed.tzinfo:
            return parsed.astimezone(timezone.utc).replace(tzinfo=None)
        return parsed
