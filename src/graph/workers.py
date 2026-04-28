"""
Worker Agents - Specialized agents for specific investigation tasks.

Each worker performs a focused task and returns enriched state data:
- ContextAgent: Resource metadata, environment detection, VM state
- NetworkAgent: NSG analysis, exposure assessment, risk modifiers
- ThreatHunter: Alert correlation, threat intelligence, anomaly detection
"""
import logging
from typing import Any, Dict, List, Tuple

from src.graph.state import TriageState
from src.tools.azure import get_vm_power_state, get_resource_details, get_nsg_rules
from src.tools.defender import (
    get_attack_paths_for_resource,
    get_related_alerts,
    detect_environment,
    analyze_nsg_exposure,
    calculate_risk_modifier,
    generate_impact_explanation,
    analyze_attack_path_insights,
    get_attack_path_details,
)

logger = logging.getLogger(__name__)


# =============================================================================
# BACKWARD-COMPATIBLE ALIASES
# =============================================================================

def calculate_combined_risk_modifier(
    environment: str, 
    vm_state: str, 
    nsg_analysis: Dict[str, Any]
) -> Tuple[float, List[str]]:
    """Backward-compatible wrapper for calculate_risk_modifier from defender.py."""
    return calculate_risk_modifier(environment, vm_state, nsg_analysis)


def analyze_nsg_rules(resource_id: str) -> Dict[str, Any]:
    """Backward-compatible wrapper for analyze_nsg_exposure from defender.py."""
    return analyze_nsg_exposure(resource_id)


def generate_business_impact_explanation(
    environment: str, 
    vm_state: str, 
    nsg_analysis: Dict[str, Any]
) -> str:
    """Backward-compatible wrapper for generate_impact_explanation from defender.py."""
    return generate_impact_explanation(environment, vm_state, nsg_analysis)


# =============================================================================
# WORKER AGENTS
# =============================================================================

def context_agent(state: TriageState) -> TriageState:
    """
    ContextAgent - Retrieves resource metadata, tags, and power state.
    
    Responsibilities:
    - Extract affected resources from attack paths
    - Detect environment (PROD/DEV) from tags and resource groups
    - Get VM power state for immediate false positive detection
    - Collect resource metadata for context
    
    Returns updated state with resource_context populated.
    """
    logger.info("ContextAgent: Starting resource analysis")
    
    try:
        alert_id = state.get('alert_id', '')
        if not alert_id:
            state['resource_context'] = {"error": "No alert ID provided"}
            return state
        
        # Try to get attack paths to extract affected resources
        affected_resources: List[str] = []
        
        try:
            # If alert_id is a resource ID, use it directly
            if '/subscriptions/' in alert_id:
                affected_resources.append(alert_id)
            else:
                # Try to get attack paths for this alert
                attack_paths = get_attack_paths_for_resource(alert_id)
                for path in attack_paths:
                    entities = path.get('entities', [])
                    for entity in entities:
                        if isinstance(entity, dict):
                            resource_id = entity.get('entityIdentifiers', {}).get('azureResourceId', '')
                            if resource_id:
                                affected_resources.append(resource_id)
        except Exception as e:
            logger.warning(f"Failed to get attack paths: {e}")
        
        # Fallback: treat alert_id as resource ID if no paths found
        if not affected_resources and '/subscriptions/' in alert_id:
            affected_resources.append(alert_id)
        
        if not affected_resources:
            state['resource_context'] = {"error": "No resources found for alert"}
            return state
        
        # Analyze each affected resource
        resource_analysis: Dict[str, Any] = {}
        
        for resource_id in affected_resources[:5]:  # Limit to 5 resources
            resource_name = resource_id.split('/')[-1]
            
            try:
                # Detect environment
                environment = detect_environment(resource_id)
                
                # Get resource details
                vm_state = "n/a"
                if 'virtualmachines' in resource_id.lower():
                    try:
                        vm_state = get_vm_power_state(resource_id)
                    except Exception as e:
                        logger.warning(f"Failed to get VM state: {e}")
                        vm_state = "unknown"
                
                # Get resource metadata
                resource_details = {}
                try:
                    resource_details = get_resource_details(resource_id)
                except Exception as e:
                    logger.warning(f"Failed to get resource details: {e}")
                
                resource_analysis[resource_name] = {
                    'resource_id': resource_id,
                    'environment': environment,
                    'vm_state': vm_state,
                    'resource_type': resource_details.get('type', 'unknown'),
                    'location': resource_details.get('location', 'unknown'),
                    'tags': resource_details.get('tags', {}),
                }
                
                logger.info(f"Analyzed resource {resource_name}: env={environment}, state={vm_state}")
                
            except Exception as e:
                logger.error(f"Failed to analyze resource {resource_name}: {e}")
                resource_analysis[resource_name] = {
                    'resource_id': resource_id,
                    'error': str(e),
                }
        
        state['resource_context'] = resource_analysis
        
        # Set environment type based on majority
        env_counts = {'PROD': 0, 'DEV': 0}
        for info in resource_analysis.values():
            if isinstance(info, dict) and 'environment' in info:
                env_counts[info['environment']] = env_counts.get(info['environment'], 0) + 1
        
        state['environment_type'] = 'DEV' if env_counts['DEV'] > env_counts['PROD'] else 'PROD'
        
        logger.info(f"ContextAgent: Completed analysis of {len(resource_analysis)} resources")
        return state
        
    except Exception as e:
        logger.error(f"ContextAgent failed: {e}")
        state['resource_context'] = {'error': f"Context analysis failed: {str(e)}"}
        return state


def network_agent(state: TriageState) -> TriageState:
    """
    NetworkAgent - Validates network exposure (NSG rules, Public IPs).
    
    Responsibilities:
    - Analyze NSG rules for each resource
    - Detect critical port exposure (SSH, RDP, DB ports)
    - Calculate risk modifiers based on exposure
    - Generate business impact explanations
    
    Returns updated state with network_context populated.
    """
    logger.info("NetworkAgent: Starting network analysis")
    
    try:
        resource_context = state.get('resource_context', {})
        network_analysis: Dict[str, Any] = {}
        
        for resource_name, resource_info in resource_context.items():
            if not isinstance(resource_info, dict) or 'error' in resource_info:
                continue
            
            resource_id = resource_info.get('resource_id', '')
            if not resource_id:
                continue
            
            try:
                # Analyze NSG rules
                nsg_analysis = analyze_nsg_rules(resource_id)
                
                # Calculate risk modifiers
                environment = resource_info.get('environment', 'PROD')
                vm_state = resource_info.get('vm_state', 'unknown')
                
                risk_modifier, explanations = calculate_combined_risk_modifier(
                    environment, vm_state, nsg_analysis
                )
                
                # Generate business impact explanation
                business_impact = generate_business_impact_explanation(
                    environment, vm_state, nsg_analysis
                )
                
                # Determine verdict category
                if risk_modifier < 0.5:
                    verdict = "Low Risk - Likely False Positive"
                elif risk_modifier < 1.0:
                    verdict = "Risk Adjusted - Reduced Severity"
                elif risk_modifier > 1.5:
                    verdict = "High Risk - Elevated Threat"
                else:
                    verdict = "Standard Risk"
                
                network_analysis[resource_name] = {
                    'nsg_analysis': nsg_analysis,
                    'risk_modifier': risk_modifier,
                    'explanations': explanations,
                    'business_impact': business_impact,
                    'final_verdict': verdict,
                }
                
                logger.info(f"Network analysis for {resource_name}: modifier={risk_modifier:.2f}")
                
            except Exception as e:
                logger.error(f"Network analysis failed for {resource_name}: {e}")
                network_analysis[resource_name] = {'error': str(e)}
        
        state['network_context'] = network_analysis
        
        # Calculate overall risk modifier
        modifiers = [
            info.get('risk_modifier', 1.0) 
            for info in network_analysis.values() 
            if isinstance(info, dict) and 'risk_modifier' in info
        ]
        if modifiers:
            state['risk_modifier'] = sum(modifiers) / len(modifiers)
        
        # Collect technical findings and business impact
        technical_findings = []
        impacts = []
        for info in network_analysis.values():
            if isinstance(info, dict):
                technical_findings.extend(info.get('explanations', []))
                if info.get('business_impact'):
                    impacts.append(info['business_impact'])
        
        state['technical_findings'] = technical_findings
        state['business_impact'] = ' | '.join(impacts) if impacts else 'No significant exposure detected'
        
        logger.info(f"NetworkAgent: Completed analysis, overall modifier: {state.get('risk_modifier', 1.0):.2f}")
        return state
        
    except Exception as e:
        logger.error(f"NetworkAgent failed: {e}")
        state['network_context'] = {'error': f"Network analysis failed: {str(e)}"}
        return state


def threat_hunter(state: TriageState) -> TriageState:
    """
    ThreatHunter - Correlates findings with logs and related alerts.
    
    Responsibilities:
    - Find related security alerts for affected resources
    - Analyze attack path insights (internet exposure, vulnerabilities)
    - Identify patterns and anomalies
    - Build threat intelligence context
    
    Returns updated state with threat_intel populated.
    """
    logger.info("ThreatHunter: Starting threat correlation")
    
    try:
        resource_context = state.get('resource_context', {})
        threat_intel: List[str] = []
        
        for resource_name, resource_info in resource_context.items():
            if not isinstance(resource_info, dict) or 'error' in resource_info:
                continue
            
            resource_id = resource_info.get('resource_id', '')
            if not resource_id:
                continue
            
            try:
                # Find related alerts
                related_alerts = []
                try:
                    related_alerts = get_related_alerts(resource_id)
                    if related_alerts:
                        threat_intel.append(
                            f"🚨 {len(related_alerts)} related alerts found for {resource_name}"
                        )
                        for alert in related_alerts[:3]:
                            threat_intel.append(
                                f"  - {alert.get('alert_type', 'Unknown')}: "
                                f"{alert.get('severity', 'Unknown')} severity"
                            )
                except Exception as e:
                    logger.warning(f"Failed to get related alerts: {e}")
                
                # Get attack paths for this resource
                try:
                    attack_paths = get_attack_paths_for_resource(resource_id)
                    if attack_paths:
                        threat_intel.append(
                            f"⚡ {len(attack_paths)} attack paths involve {resource_name}"
                        )
                        
                        high_risk_paths = [
                            p for p in attack_paths 
                            if p.get('risk_level') == 'High'
                        ]
                        if high_risk_paths:
                            threat_intel.append(
                                f"  - {len(high_risk_paths)} are HIGH risk"
                            )
                        
                        # Analyze insights from first attack path
                        if attack_paths and attack_paths[0].get('attack_path_id'):
                            path_details = get_attack_path_details(
                                attack_paths[0]['attack_path_id']
                            )
                            if path_details:
                                insights = analyze_attack_path_insights(path_details)
                                
                                if insights.get('internet_exposed'):
                                    threat_intel.append(
                                        f"🌐 {resource_name} is internet-exposed"
                                    )
                                
                                if insights.get('has_vulnerabilities'):
                                    cvss = insights.get('max_cvss_score', 0)
                                    threat_intel.append(
                                        f"🔴 Vulnerabilities detected (max CVSS: {cvss:.1f})"
                                    )
                                
                except Exception as e:
                    logger.warning(f"Failed to analyze attack paths: {e}")
                
            except Exception as e:
                logger.error(f"Threat hunting failed for {resource_name}: {e}")
                threat_intel.append(f"⚠️ Analysis failed for {resource_name}: {e}")
        
        # Add summary if no specific threats found
        if not threat_intel:
            threat_intel.append("✅ No additional threats or related alerts found")
        
        state['threat_intel'] = threat_intel
        
        # Calculate adjusted risk score
        base_score = 50  # Default medium
        modifier = state.get('risk_modifier', 1.0)
        
        # Adjust based on findings
        if any('HIGH risk' in intel for intel in threat_intel):
            base_score = 80
        elif any('internet-exposed' in intel for intel in threat_intel):
            base_score = 65
        elif any('No additional threats' in intel for intel in threat_intel):
            base_score = 30
        
        state['adjusted_risk_score'] = max(10, min(100, int(base_score * modifier)))
        
        # Determine final verdict
        score = state['adjusted_risk_score']
        if score >= 80:
            state['final_verdict'] = 'Critical'
        elif score >= 60:
            state['final_verdict'] = 'High'
        elif score >= 30:
            state['final_verdict'] = 'Medium'
        else:
            state['final_verdict'] = 'Low'
        
        # Set remediation priority
        if state['final_verdict'] in ['Critical', 'High']:
            state['remediation_priority'] = 'Immediate action required'
        elif state['final_verdict'] == 'Medium':
            state['remediation_priority'] = 'Schedule for review'
        else:
            state['remediation_priority'] = 'Low priority - monitor'
        
        logger.info(f"ThreatHunter: Completed, risk score: {score}, verdict: {state['final_verdict']}")
        return state
        
    except Exception as e:
        logger.error(f"ThreatHunter failed: {e}")
        state['threat_intel'] = [f"⚠️ Threat analysis failed: {str(e)}"]
        return state
