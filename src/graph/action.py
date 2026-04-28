"""
Action Node - Executes the final decision after human approval.

Protected by Human-in-the-Loop (HITL) interrupt. Only runs after
SecOps operator reviews and approves the proposed action.
"""
import logging
from typing import Any, Dict

from src.graph.state import TriageState
from src.tools.defender import close_alert, create_exemption as create_defender_exemption
from src.tools.jira import JiraManager

logger = logging.getLogger(__name__)


def action_node(state: TriageState) -> TriageState:
    """
    Execute the final remediation action.
    
    This node is protected by Human-in-the-Loop (HITL) interrupt.
    Only runs after SecOps operator approval.
    
    Actions based on verdict:
    - Critical/High: Create Jira ticket, log for immediate action
    - Medium: Create Jira ticket with lower priority
    - Low/Risk Adjusted: Consider dismissal or exemption
    """
    logger.info(f"ActionNode: Executing for alert {state.get('alert_id', 'unknown')}")
    
    verdict = state.get('final_verdict', 'Medium')
    alert_id = state.get('alert_id', '')
    reasoning = state.get('reasoning', '')
    
    try:
        if verdict in ['Critical', 'High']:
            # True positive - create Jira ticket for immediate action
            result = create_jira_ticket(state)
            state['reasoning'] = f"Jira ticket created: {result.get('key', 'N/A')}. {reasoning}"
            logger.info(f"Created Jira ticket for {verdict} severity alert")
            
        elif verdict == 'Medium':
            # Potential issue - create Jira for review
            result = create_jira_ticket(state, priority="Medium")
            state['reasoning'] = f"Jira ticket created for review: {result.get('key', 'N/A')}. {reasoning}"
            logger.info(f"Created Jira ticket for medium severity alert")
            
        elif verdict in ['Low', 'Risk Adjusted']:
            # Likely false positive - consider dismissal
            if state.get('environment_type') == 'DEV' or state.get('risk_modifier', 1.0) < 0.5:
                # Low risk - dismiss alert
                try:
                    result = dismiss_alert(state)
                    state['reasoning'] = f"Alert dismissed as low risk. {reasoning}"
                    logger.info(f"Dismissed alert as low risk")
                except Exception as e:
                    logger.warning(f"Failed to dismiss alert: {e}")
                    state['reasoning'] = f"Alert could not be dismissed: {e}. {reasoning}"
            else:
                # Create low-priority ticket for tracking
                result = create_jira_ticket(state, priority="Low")
                state['reasoning'] = f"Low priority ticket created: {result.get('key', 'N/A')}. {reasoning}"
        
        logger.info(f"ActionNode: Completed action for verdict {verdict}")
        
    except Exception as e:
        logger.error(f"ActionNode failed: {e}")
        state['reasoning'] = f"Action failed: {str(e)}. Original reasoning: {reasoning}"
    
    return state


def create_jira_ticket(state: TriageState, priority: str = None) -> Dict[str, Any]:
    """
    Create a Jira ticket for a security finding.
    
    Args:
        state: Current triage state
        priority: Override priority (defaults based on verdict)
        
    Returns:
        Dict with Jira ticket details (key, url)
    """
    try:
        jira = JiraManager()
        
        # Determine priority
        if priority is None:
            verdict = state.get('final_verdict', 'Medium')
            priority_map = {
                'Critical': 'Highest',
                'High': 'High',
                'Medium': 'Medium',
                'Low': 'Low',
            }
            priority = priority_map.get(verdict, 'Medium')
        
        # Build summary
        alert_id = state.get('alert_id', 'Unknown')
        environment = state.get('environment_type', 'PROD')
        summary = f"[{environment}] Attack Path Alert: {alert_id[:50]}..."
        
        # Build description
        description = _format_attack_path_description(state)
        
        # Get labels
        labels = [
            f"env:{environment.lower()}",
            f"verdict:{state.get('final_verdict', 'unknown').lower()}",
            "attack-path",
            "mdfc-sentinel",
        ]
        
        # Create the ticket
        result = jira.create_issue(
            summary=summary,
            description=description,
            priority=priority,
            labels=labels,
            issue_type="Security Vulnerability",
        )
        
        logger.info(f"Created Jira ticket: {result.get('key')}")
        return result
        
    except Exception as e:
        logger.error(f"Failed to create Jira ticket: {e}")
        return {"error": str(e)}


def _format_attack_path_description(state: TriageState) -> str:
    """Format rich Jira description for attack path finding."""
    
    alert_id = state.get('alert_id', 'Unknown')
    environment = state.get('environment_type', 'Unknown')
    verdict = state.get('final_verdict', 'Unknown')
    risk_score = state.get('adjusted_risk_score', 0)
    risk_modifier = state.get('risk_modifier', 1.0)
    
    description = f"""h2. Attack Path Security Finding

||Field||Value||
|Alert ID|{alert_id}|
|Environment|{environment}|
|Verdict|{verdict}|
|Risk Score|{risk_score}/100|
|Risk Modifier|{risk_modifier:.2f}|

"""
    
    # Resource Context
    resource_context = state.get('resource_context', {})
    if resource_context and 'error' not in resource_context:
        description += "h2. Affected Resources\n\n"
        for name, info in resource_context.items():
            if isinstance(info, dict) and 'error' not in info:
                description += f"h3. {name}\n"
                description += f"* *Type:* {info.get('resource_type', 'Unknown')}\n"
                description += f"* *Environment:* {info.get('environment', 'Unknown')}\n"
                description += f"* *VM State:* {info.get('vm_state', 'N/A')}\n"
                description += f"* *Location:* {info.get('location', 'Unknown')}\n\n"
    
    # Network Analysis
    network_context = state.get('network_context', {})
    if network_context and 'error' not in network_context:
        description += "h2. Network Exposure Analysis\n\n"
        for name, info in network_context.items():
            if isinstance(info, dict) and 'error' not in info:
                nsg = info.get('nsg_analysis', {})
                description += f"h3. {name}\n"
                description += f"* *Critical Ports Exposed:* {', '.join(nsg.get('critical_ports', [])) or 'None'}\n"
                description += f"* *Standard Ports Exposed:* {', '.join(nsg.get('standard_ports', [])) or 'None'}\n"
                description += f"* *Verdict:* {info.get('final_verdict', 'Unknown')}\n\n"
    
    # Technical Findings
    technical_findings = state.get('technical_findings', [])
    if technical_findings:
        description += "h2. Technical Findings\n\n"
        for finding in technical_findings[:10]:
            description += f"* {finding}\n"
        description += "\n"
    
    # Threat Intelligence
    threat_intel = state.get('threat_intel', [])
    if threat_intel:
        description += "h2. Threat Intelligence\n\n"
        for intel in threat_intel[:10]:
            description += f"* {intel}\n"
        description += "\n"
    
    # Business Impact
    business_impact = state.get('business_impact', '')
    if business_impact:
        description += f"h2. Business Impact\n\n{business_impact}\n\n"
    
    # Remediation Priority
    remediation = state.get('remediation_priority', '')
    if remediation:
        description += f"h2. Remediation Priority\n\n*{remediation}*\n\n"
    
    description += "----\n_This ticket was automatically created by MDFC Triage Sentinel._\n"
    
    return description


def dismiss_alert(state: TriageState) -> bool:
    """
    Dismiss an alert in Microsoft Defender.
    
    Args:
        state: Current triage state with alert details
        
    Returns:
        True if successfully dismissed
    """
    alert_id = state.get('alert_id', '')
    reasoning = state.get('reasoning', 'Dismissed by MDFC Triage Sentinel')
    
    if not alert_id:
        raise ValueError("No alert ID in state")
    
    try:
        result = close_alert(alert_id, status="Dismissed", comment=reasoning)
        logger.info(f"Dismissed alert: {alert_id}")
        return result
    except Exception as e:
        logger.error(f"Failed to dismiss alert: {e}")
        raise


def create_exemption_action(state: TriageState) -> str:
    """
    Create an exemption in Defender for a known false positive.
    
    Args:
        state: Current triage state
        
    Returns:
        Exemption ID if successful
    """
    resource_context = state.get('resource_context', {})
    reasoning = state.get('reasoning', 'Exemption created by MDFC Triage Sentinel')
    
    # Get first resource ID
    resource_id = None
    for info in resource_context.values():
        if isinstance(info, dict) and 'resource_id' in info:
            resource_id = info['resource_id']
            break
    
    if not resource_id:
        raise ValueError("No resource ID found in state")
    
    # For exemptions, we need a policy ID - this would come from the alert details
    # For now, use a placeholder
    policy_id = state.get('alert_id', '')
    
    try:
        exemption_id = create_defender_exemption(
            resource_id=resource_id,
            policy_id=policy_id,
            reason=reasoning,
        )
        logger.info(f"Created exemption: {exemption_id}")
        return exemption_id
    except Exception as e:
        logger.error(f"Failed to create exemption: {e}")
        raise
