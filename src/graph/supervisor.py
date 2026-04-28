"""
Supervisor Node - The central router that decides which worker is needed next.

Implements the Hierarchical Agentic Architecture (Supervisor Pattern) using LangGraph.
The supervisor dynamically routes tasks to specialized workers based on context.
"""
import logging
import uuid
from typing import Literal

from langgraph.graph import END, StateGraph
from langgraph.checkpoint.memory import MemorySaver

from src.graph.state import TriageState
from src.graph.workers import context_agent, network_agent, threat_hunter
from src.graph.action import action_node
from src.llm.client import get_llm_client

logger = logging.getLogger(__name__)

SUPERVISOR_PROMPT = """You are the Triage Supervisor for Microsoft Defender for Cloud Attack Paths.
Your goal is to determine if the detected Attack Path is a valid security threat.

Based on the current investigation state, decide the next step:

1. If no resource context yet → route to "context_agent"
2. If resource is STOPPED/DEALLOCATED → route to "finish" (False Positive)
3. If resource is RUNNING but no network context → route to "network_agent"
4. If you need threat correlation data → route to "threat_hunter"
5. If you have enough data to make a verdict → route to "action"

Current State:
- Alert ID: {alert_id}
- Resource Context: {resource_context}
- Network Context: {network_context}
- Threat Intel: {threat_intel}
- Environment: {environment_type}
- Risk Modifier: {risk_modifier}

Based on this information, what should be the next step?
Respond with ONLY one of: context_agent, network_agent, threat_hunter, action, finish
"""

# Valid routing destinations
WORKERS = ["context_agent", "network_agent", "threat_hunter", "action", "finish"]
WorkerType = Literal["context_agent", "network_agent", "threat_hunter", "action", "finish"]


def create_graph() -> StateGraph:
    """
    Build and compile the supervisor graph.
    
    Graph topology:
    - Supervisor decides routing
    - Workers execute specialized tasks
    - Action node is protected by HITL interrupt
    - Recursion limit prevents infinite loops
    """
    # Initialize the graph with state schema
    workflow = StateGraph(TriageState)
    
    # Add all nodes
    workflow.add_node("supervisor", supervisor_node)
    workflow.add_node("context_agent", context_agent)
    workflow.add_node("network_agent", network_agent)
    workflow.add_node("threat_hunter", threat_hunter)
    workflow.add_node("action", action_node)
    
    # Set entry point
    workflow.set_entry_point("supervisor")
    
    # Add conditional edges from supervisor
    workflow.add_conditional_edges(
        "supervisor",
        route_to_worker,
        {
            "context_agent": "context_agent",
            "network_agent": "network_agent",
            "threat_hunter": "threat_hunter",
            "action": "action",
            "finish": END,
        }
    )
    
    # Workers route back to supervisor for next decision
    workflow.add_edge("context_agent", "supervisor")
    workflow.add_edge("network_agent", "supervisor")
    workflow.add_edge("threat_hunter", "supervisor")
    
    # Action node goes to END (after HITL approval)
    workflow.add_edge("action", END)
    
    return workflow


def get_compiled_graph(checkpointer=None):
    """Compile the graph with optional checkpointer."""
    workflow = create_graph()
    
    # Use provided checkpointer or default memory saver
    if checkpointer is None:
        checkpointer = MemorySaver()
    
    # Compile with recursion limit and interrupt before action
    compiled = workflow.compile(
        checkpointer=checkpointer,
        interrupt_before=["action"],  # HITL: pause before action execution
    )
    
    return compiled


def supervisor_node(state: TriageState) -> TriageState:
    """
    The supervisor decides which worker to invoke next.
    
    Uses LLM to analyze current state and determine routing.
    Falls back to rule-based logic if LLM fails.
    """
    # Increment step counter
    state["step_count"] = state.get("step_count", 0) + 1
    
    logger.info(f"Supervisor step {state['step_count']} for alert: {state.get('alert_id', 'unknown')}")
    
    # Try LLM-based routing first
    try:
        next_step = _llm_route_decision(state)
    except Exception as e:
        logger.warning(f"LLM routing failed: {e}, using rule-based routing")
        next_step = _rule_based_routing(state)
    
    state["next_step"] = next_step
    logger.info(f"Supervisor decision: route to {next_step}")
    
    return state


def _llm_route_decision(state: TriageState) -> str:
    """Use LLM to decide next routing step."""
    llm = get_llm_client()
    
    prompt = SUPERVISOR_PROMPT.format(
        alert_id=state.get("alert_id", "unknown"),
        resource_context=state.get("resource_context", {}),
        network_context=state.get("network_context", {}),
        threat_intel=state.get("threat_intel", []),
        environment_type=state.get("environment_type", "unknown"),
        risk_modifier=state.get("risk_modifier", 1.0),
    )
    
    from langchain_core.messages import HumanMessage
    response = llm.invoke([HumanMessage(content=prompt)])
    
    decision = response.content.strip().lower()
    
    # Validate decision
    if decision in WORKERS:
        return decision
    
    # Try to extract valid worker from response
    for worker in WORKERS:
        if worker in decision:
            return worker
    
    logger.warning(f"Invalid LLM decision: {decision}, defaulting to rule-based")
    return _rule_based_routing(state)


def _rule_based_routing(state: TriageState) -> str:
    """
    Fallback rule-based routing logic.
    
    Routing rules:
    1. Too many steps → finish (prevent infinite loops)
    2. No resource context → context_agent (max 2 attempts)
    3. VM stopped/deallocated → finish (false positive)
    4. No network context → network_agent (max 2 attempts)
    5. No threat intel → threat_hunter (max 1 attempt)
    6. All data collected → action
    """
    resource_context = state.get("resource_context", {})
    network_context = state.get("network_context", {})
    threat_intel = state.get("threat_intel", [])
    step_count = state.get("step_count", 0)
    
    # Safety: max 10 steps total
    if step_count >= 10:
        logger.warning("Max steps reached, forcing finish")
        state["final_verdict"] = "Medium"
        state["reasoning"] = "Investigation terminated: max steps reached. Manual review recommended."
        return "finish"
    
    # Helper to check if context has real data (not just error)
    def has_valid_data(ctx: dict) -> bool:
        if not ctx:
            return False
        # Check if any key has valid (non-error) data
        for key, val in ctx.items():
            if key != "error" and isinstance(val, dict) and "error" not in val:
                return True
        return False
    
    # Step 1: Get resource context (allow 2 attempts)
    if not has_valid_data(resource_context):
        if step_count < 2:
            return "context_agent"
        else:
            # Give up on context, proceed with what we have
            logger.warning("Failed to get resource context, proceeding anyway")
            state["final_verdict"] = "Medium"
            state["reasoning"] = "Could not analyze resource context. Conservative Medium rating."
            return "finish"
    
    # Step 2: Check for stopped VMs (quick false positive)
    for resource_name, resource_info in resource_context.items():
        if isinstance(resource_info, dict):
            vm_state = resource_info.get("vm_state", "").lower()
            if vm_state in ["stopped", "deallocated"]:
                state["final_verdict"] = "Low"
                state["reasoning"] = f"VM {resource_name} is {vm_state} - immediate risk is minimal"
                return "finish"
    
    # Step 3: Get network context (allow 2 attempts after context)
    if not has_valid_data(network_context):
        if step_count < 4:
            return "network_agent"
        else:
            # Give up on network, proceed with what we have
            logger.warning("Failed to get network context, proceeding anyway")
    
    # Step 4: Get threat intelligence (optional, 1 attempt)
    if not threat_intel and step_count < 6:
        return "threat_hunter"
    
    # Step 5: All data collected, proceed to action
    return "action"


def route_to_worker(state: TriageState) -> str:
    """
    Conditional edge function to route to the appropriate worker.
    
    Returns the name of the next node based on state.next_step.
    """
    next_step = state.get("next_step", "context_agent")
    
    if next_step not in WORKERS:
        logger.warning(f"Invalid next_step: {next_step}, defaulting to context_agent")
        return "context_agent"
    
    return next_step


async def run_investigation(alert_id: str, payload: dict) -> dict:
    """
    Entry point to run a triage investigation.
    
    Called as a background task from the API.
    
    Args:
        alert_id: Alert identifier from Defender
        payload: Full webhook payload
        
    Returns:
        Final state after investigation (or at HITL pause point)
    """
    logger.info(f"Starting investigation for alert: {alert_id}")
    
    # Create unique thread ID for checkpointing
    thread_id = f"investigation-{alert_id}-{uuid.uuid4().hex[:8]}"
    
    # Initialize state
    initial_state: TriageState = {
        "alert_id": alert_id,
        "thread_id": thread_id,
        "resource_context": {},
        "network_context": {},
        "threat_intel": [],
        "risk_modifier": 1.0,
        "environment_type": "unknown",
        "adjusted_risk_score": 0,
        "technical_findings": [],
        "business_impact": "",
        "remediation_priority": "",
        "messages": [],
        "next_step": "",
        "final_verdict": "Medium",
        "reasoning": "",
        "step_count": 0,
    }
    
    # Add payload data to state
    if "resourceId" in payload:
        initial_state["alert_id"] = payload.get("alertId", alert_id)
    
    try:
        # Get compiled graph
        graph = get_compiled_graph()
        
        # Run the graph with thread config for checkpointing
        config = {"configurable": {"thread_id": thread_id}}
        
        # Execute the graph
        final_state = await graph.ainvoke(initial_state, config)
        
        logger.info(f"Investigation completed for alert: {alert_id}")
        logger.info(f"Verdict: {final_state.get('final_verdict')}")
        logger.info(f"Reasoning: {final_state.get('reasoning')}")
        
        return final_state
        
    except Exception as e:
        logger.error(f"Investigation failed for alert {alert_id}: {e}")
        raise


def resume_investigation(thread_id: str, approval: bool, comment: str = "") -> dict:
    """
    Resume a paused investigation after HITL approval.
    
    Args:
        thread_id: Thread ID of the paused investigation
        approval: Whether the action is approved
        comment: Optional comment from the reviewer
        
    Returns:
        Final state after resumption
    """
    logger.info(f"Resuming investigation {thread_id}, approved: {approval}")
    
    graph = get_compiled_graph()
    config = {"configurable": {"thread_id": thread_id}}
    
    # If not approved, update state to reflect rejection
    if not approval:
        # Get current state and mark as rejected
        current_state = graph.get_state(config)
        if current_state and current_state.values:
            state = current_state.values
            state["reasoning"] = f"Action rejected by reviewer. Comment: {comment}"
            state["final_verdict"] = "Risk Adjusted"
            return state
    
    # Resume execution from interrupt point
    final_state = graph.invoke(None, config)
    
    return final_state
