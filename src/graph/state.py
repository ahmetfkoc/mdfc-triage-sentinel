"""
Global State Schema - Shared memory structure passed between agents.
"""
import operator
from typing import TypedDict, Dict, Any, List, Literal, Annotated

from langchain_core.messages import BaseMessage


class TriageState(TypedDict):
    """The shared state structure for the triage investigation."""
    
    # Context
    alert_id: str
    thread_id: str
    
    # Investigation Data
    resource_context: Dict[str, Any]  # Tags, VM Status, Environment
    network_context: Dict[str, Any]   # NSG Analysis, Risk Modifiers
    threat_intel: List[str]           # Found log anomalies
    
    # Risk Assessment
    risk_modifier: float              # Combined risk adjustment (0.1-3.0)
    environment_type: str             # PROD/DEV classification
    adjusted_risk_score: int          # Modified risk score (10-100)
    
    # Explanations
    technical_findings: List[str]     # Technical analysis results
    business_impact: str              # Business consequence explanation
    remediation_priority: str         # Priority level with context
    
    # Reasoning
    messages: Annotated[List[BaseMessage], operator.add]
    next_step: str
    final_verdict: Literal["Critical", "High", "Medium", "Low", "Risk Adjusted"]
    reasoning: str
    
    # Iteration tracking
    step_count: int                   # Track steps to prevent infinite loops

