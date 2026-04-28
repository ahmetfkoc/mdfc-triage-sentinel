"""
Defender Tools - Functions for interacting with Microsoft Defender for Cloud.

This module provides tools for the ThreatHunter and Action nodes to retrieve
alert details, find related alerts, close alerts, and create exemptions.
"""
import logging
import re
from typing import Any, Dict, List, Optional

from azure.core.exceptions import (
    HttpResponseError,
    ResourceNotFoundError,
)
from azure.mgmt.resourcegraph.models import QueryRequest

from .config import get_azure_config, parse_resource_id
from .azure import get_subscription_metadata

logger = logging.getLogger(__name__)

ATTACK_VECTOR_PRIORITY = {
    "Unknown": 0,
    "Physical": 1,
    "Local": 2,
    "Adjacent": 3,
    "Network": 4,
}


def get_alert_details(alert_id: str) -> Dict[str, Any]:
    """
    Fetch full alert details from Microsoft Defender for Cloud.

    Args:
        alert_id: Full Azure resource ID for the alert or just the alert name.
            Full format: /subscriptions/{sub}/resourceGroups/{rg}/providers/
                         Microsoft.Security/locations/{loc}/alerts/{name}
            Short format: {alert_name} (requires subscription from env)

    Returns:
        Dictionary containing:
        - id: Full alert resource ID
        - name: Alert name/ID
        - alert_type: Type of security alert
        - severity: Alert severity (High, Medium, Low)
        - status: Alert status (Active, Resolved, Dismissed)
        - description: Human-readable description
        - remediation_steps: List of recommended actions
        - affected_resource: Resource ID that triggered the alert
        - start_time: When the alert was first detected
        - end_time: When the alert was last seen
        - properties: Additional alert-specific data

    Raises:
        ResourceNotFoundError: If the alert does not exist
        HttpResponseError: If the API call fails
    """
    config = get_azure_config()
    client = config.security_client

    try:
        logger.info(f"Fetching alert details for: {alert_id}")

        # Parse alert ID to get components
        parsed = parse_resource_id(alert_id)
        location = None
        alert_name = None

        # Handle different ID formats
        if "locations" in alert_id.lower():
            # Full resource ID - extract location and alert name
            parts = alert_id.split("/")
            for i, part in enumerate(parts):
                if part.lower() == "locations" and i + 1 < len(parts):
                    location = parts[i + 1]
                if part.lower() == "alerts" and i + 1 < len(parts):
                    alert_name = parts[i + 1]
        else:
            # Short format - just alert name, need to search
            alert_name = alert_id
            # Try common locations
            for loc in ["centralus", "eastus", "westeurope", "global"]:
                try:
                    alert = client.alerts.get(
                        asc_location=loc,
                        alert_name=alert_name
                    )
                    location = loc
                    break
                except ResourceNotFoundError:
                    continue

        if not location or not alert_name:
            logger.error(f"Could not parse alert ID: {alert_id}")
            return {}

        # Fetch the alert
        alert = client.alerts.get(
            asc_location=location,
            alert_name=alert_name
        )

        result = _format_alert(alert)
        logger.info(f"Successfully retrieved alert: {alert.name}")
        return result

    except ResourceNotFoundError:
        logger.error(f"Alert not found: {alert_id}")
        raise
    except HttpResponseError as e:
        logger.error(f"Azure API error: {e.message}")
        raise


def get_related_alerts(resource_id: str) -> List[Dict[str, Any]]:
    """
    Find related security alerts for a resource.

    Args:
        resource_id: Full Azure resource ID to find alerts for
            Example: /subscriptions/{sub}/resourceGroups/{rg}/providers/
                     Microsoft.Compute/virtualMachines/{name}

    Returns:
        List of alerts, each containing the same fields as get_alert_details()

    Raises:
        HttpResponseError: If the API call fails
    """
    config = get_azure_config()
    client = config.security_client

    try:
        logger.info(f"Finding related alerts for: {resource_id}")

        # List all alerts in the subscription
        alerts = client.alerts.list()

        related: List[Dict[str, Any]] = []

        for alert in alerts:
            # Check if alert is related to the resource
            is_related = False

            # Check compromised entity
            if hasattr(alert, "compromised_entity"):
                if alert.compromised_entity and (
                    resource_id.lower() in alert.compromised_entity.lower()
                    or alert.compromised_entity.lower() in resource_id.lower()
                ):
                    is_related = True

            # Check extended properties for resource references
            if hasattr(alert, "extended_properties") and alert.extended_properties:
                for key, value in alert.extended_properties.items():
                    if isinstance(value, str) and resource_id.lower() in value.lower():
                        is_related = True
                        break

            if is_related:
                related.append(_format_alert(alert))

        logger.info(f"Found {len(related)} related alerts")
        return related

    except HttpResponseError as e:
        logger.error(f"Azure API error: {e.message}")
        raise


def close_alert(
    alert_id: str,
    status: str,
    comment: Optional[str] = None
) -> bool:
    """
    Close a security alert with the specified status.

    Args:
        alert_id: Full Azure resource ID for the alert or alert name
        status: New status - 'Resolved' or 'Dismissed'
        comment: Optional reason for closing (not stored by Azure,
                 but logged locally)

    Returns:
        True if the alert was successfully closed

    Raises:
        ValueError: If status is not 'Resolved' or 'Dismissed'
        ResourceNotFoundError: If the alert does not exist
        HttpResponseError: If the API call fails
    """
    if status not in ("Resolved", "Dismissed"):
        raise ValueError(
            f"Status must be 'Resolved' or 'Dismissed', got: {status}"
        )

    config = get_azure_config()
    client = config.security_client

    try:
        logger.info(f"Closing alert {alert_id} with status: {status}")
        if comment:
            logger.info(f"Close reason: {comment}")

        # Parse alert ID
        location = None
        alert_name = None

        if "locations" in alert_id.lower():
            parts = alert_id.split("/")
            for i, part in enumerate(parts):
                if part.lower() == "locations" and i + 1 < len(parts):
                    location = parts[i + 1]
                if part.lower() == "alerts" and i + 1 < len(parts):
                    alert_name = parts[i + 1]
        else:
            # Need to find the alert first
            alert_details = get_alert_details(alert_id)
            if alert_details and "id" in alert_details:
                return close_alert(alert_details["id"], status, comment)
            raise ResourceNotFoundError(f"Alert not found: {alert_id}")

        if not location or not alert_name:
            raise ValueError(f"Invalid alert ID format: {alert_id}")

        # Close the alert based on status
        if status == "Dismissed":
            client.alerts.update_subscription_level_state_to_dismiss(
                asc_location=location,
                alert_name=alert_name
            )
        else:  # Resolved
            client.alerts.update_subscription_level_state_to_resolve(
                asc_location=location,
                alert_name=alert_name
            )

        logger.info(f"Successfully closed alert: {alert_name}")
        return True

    except ResourceNotFoundError:
        logger.error(f"Alert not found: {alert_id}")
        raise
    except HttpResponseError as e:
        logger.error(f"Azure API error: {e.message}")
        raise


def create_exemption(
    resource_id: str,
    policy_id: str,
    reason: str,
) -> str:
    """
    Create a policy exemption for a resource.

    This allows a specific resource to be exempted from a security
    recommendation or policy.

    Args:
        resource_id: Full Azure resource ID to exempt
        policy_id: Policy definition ID or recommendation ID
        reason: Justification for the exemption

    Returns:
        Exemption ID if successful

    Raises:
        HttpResponseError: If the API call fails

    Note:
        Policy exemptions require Microsoft.Authorization/policyExemptions/write
        permission on the resource scope.
    """
    config = get_azure_config()

    try:
        from azure.mgmt.resource.policy import PolicyClient

        logger.info(f"Creating exemption for resource: {resource_id}")
        logger.info(f"Policy ID: {policy_id}")
        logger.info(f"Reason: {reason}")

        # Create policy client
        policy_client = PolicyClient(
            credential=config.credential,
            subscription_id=config.subscription_id
        )

        # Parse resource ID to determine scope
        parsed = parse_resource_id(resource_id)
        resource_group = parsed.get("resource_group", "")

        # Generate exemption name from resource and policy
        import hashlib
        exemption_name = hashlib.sha256(
            f"{resource_id}:{policy_id}".encode()
        ).hexdigest()[:24]

        # Build exemption scope - use resource group level
        scope = (
            f"/subscriptions/{config.subscription_id}"
            f"/resourceGroups/{resource_group}"
        )

        # Create the exemption
        exemption = policy_client.policy_exemptions.create_or_update(
            scope=scope,
            policy_exemption_name=exemption_name,
            parameters={
                "properties": {
                    "policyAssignmentId": policy_id,
                    "exemptionCategory": "Waiver",
                    "displayName": f"Exemption for {resource_id}",
                    "description": reason,
                    "resourceSelectors": [
                        {
                            "name": "Resource",
                            "selectors": [
                                {
                                    "kind": "resourceId",
                                    "in": [resource_id]
                                }
                            ]
                        }
                    ]
                }
            }
        )

        logger.info(f"Created exemption: {exemption.id}")
        return exemption.id

    except HttpResponseError as e:
        logger.error(f"Azure API error: {e.message}")
        raise
    except ImportError:
        logger.error("azure-mgmt-resource[policy] is required for exemptions")
        raise


def _format_alert(alert: Any) -> Dict[str, Any]:
    """Format a security alert into a dictionary."""
    result = {
        "id": getattr(alert, "id", ""),
        "name": getattr(alert, "name", ""),
        "alert_type": getattr(alert, "alert_type", ""),
        "severity": getattr(alert, "severity", ""),
        "status": getattr(alert, "status", ""),
        "description": getattr(alert, "description", ""),
        "remediation_steps": getattr(alert, "remediation_steps", "") or "",
        "affected_resource": getattr(alert, "compromised_entity", ""),
        "start_time": "",
        "end_time": "",
        "properties": {},
    }

    # Handle timestamps
    if hasattr(alert, "start_time_utc") and alert.start_time_utc:
        result["start_time"] = alert.start_time_utc.isoformat()
    if hasattr(alert, "end_time_utc") and alert.end_time_utc:
        result["end_time"] = alert.end_time_utc.isoformat()

    # Extended properties
    if hasattr(alert, "extended_properties") and alert.extended_properties:
        result["properties"] = dict(alert.extended_properties)

    # Alert URI for portal link
    if hasattr(alert, "alert_uri"):
        result["alert_uri"] = alert.alert_uri

    return result


# NEW: Attack Path Functions using Azure Resource Graph
def get_attack_paths(subscription_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    Retrieve all active Attack Paths using Azure Resource Graph.
    
    Args:
        subscription_id: DEPRECATED - Function now queries all accessible subscriptions
        
    Returns:
        List of attack paths from all accessible subscriptions with their details
        
    Raises:
        HttpResponseError: If the ARG query fails
    """
    config = get_azure_config()
    arg_client = config.resource_graph_client
    
    # KQL query aligned to MDFC UI filters (High/Critical + key risk factors)
    query = """
    securityresources
    | where type == "microsoft.security/attackpaths"
    | extend correlationId = tolower(tostring(coalesce(properties.correlationId, properties.attackPathId)))
    | summarize id=any(id), name=any(name), properties=any(properties) by correlationId
    | extend riskLevelText = iff(isnotempty(properties.RiskLevel), tostring(properties.RiskLevel), tostring(properties.riskLevel))
    | extend hasRiskCategories = isnotnull(properties.riskCategories)
    | extend mapVersion = iff(tobool(tostring(properties.attackPathVersion) == "V2"), "v2", "v1")
    | where mapVersion == "v2" or hasRiskCategories
    | extend RiskLevel = case(
        riskLevelText =~ "Critical", 4,
        riskLevelText =~ "High", 3,
        riskLevelText =~ "Medium", 2,
        riskLevelText =~ "Low", 1,
        0
      )
    | where RiskLevel in (3, 4)
    | extend RiskFactors = iff(isnull(properties.riskFactors), properties.riskCategories, properties.riskFactors)
    | where array_length(set_intersect(RiskFactors, dynamic(["Internet exposure","Vulnerabilities","Lateral movement","Plaintext keys","Critical resource","Sensitive data"]))) > 0
    | project
        id,
        name,
        displayName = properties.displayName,
        description = properties.description,
        riskLevel = riskLevelText,
        riskLevelNumeric = RiskLevel,
        riskFactors = RiskFactors,
        attackPathId = properties.attackPathId,
        correlationId = correlationId,
        attackStory = properties.attackStory,
        attackPathType = properties.attackPathType,
        attackPathVersion = properties.attackPathVersion,
        isPartialAttackPath = properties.isPartialAttackPath,
        entryPoint = properties.entryPoint,
        target = properties.target,
        manualRemediationSteps = properties.manualRemediationSteps,
        mITRETacticsAndTechniques = properties.mITRETacticsAndTechniques,
        attackPathSteps = properties.attackPathSteps,
        entities = properties.graphComponent.entities,
        connections = properties.graphComponent.connections,
        insights = properties.graphComponent.insights,
        assessments = properties.assessments
    | order by riskLevelNumeric desc, tostring(displayName) asc
    """
    
    try:
        logger.info("Querying Attack Paths across all accessible subscriptions via Azure Resource Graph")
        
        # Query all accessible subscriptions by not specifying subscriptions parameter
        request = QueryRequest(
            query=query
        )
        
        response = arg_client.resources(request)
        
        attack_paths = []
        for path in response.data:
            attack_paths.append({
                "id": path.get("id", ""),
                "name": path.get("name", ""),
                "display_name": path.get("displayName", ""),
                "description": path.get("description", ""),
                "risk_level": path.get("riskLevel", ""),
                "risk_factors": path.get("riskFactors", []),
                "attack_path_id": path.get("attackPathId", ""),
                "correlation_id": path.get("correlationId", ""),
                "attack_story": path.get("attackStory", ""),
                "attack_path_type": path.get("attackPathType", ""),
                "attack_path_version": path.get("attackPathVersion", ""),
                "is_partial": path.get("isPartialAttackPath", False),
                "entry_point": path.get("entryPoint", {}),
                "target": path.get("target", {}),
                "remediation_steps": path.get("manualRemediationSteps", ""),
                "mitre_tactics": path.get("mITRETacticsAndTechniques", {}),
                "attack_steps": path.get("attackPathSteps", {}),
                "entities": path.get("entities", []),
                "connections": path.get("connections", []),
                "insights": path.get("insights", []),
                "assessments": path.get("assessments", {})
            })
            
        logger.info(f"Found {len(attack_paths)} attack paths across all accessible subscriptions")
        return attack_paths
        
    except Exception as e:
        logger.error(f"Failed to query attack paths: {e}")
        raise


def get_attack_path_details(attack_path_id: str) -> Dict[str, Any]:
    """
    Get detailed information about a specific Attack Path.
    
    Args:
        attack_path_id: Attack Path resource ID or name
        
    Returns:
        Detailed attack path information including all components.
        Searches across all accessible subscriptions.
        
    Raises:
        HttpResponseError: If the ARG query fails
    """
    config = get_azure_config()
    arg_client = config.resource_graph_client
    
    # Extract attack path name from ID if needed
    if "/" in attack_path_id:
        path_name = attack_path_id.split("/")[-1]
    else:
        path_name = attack_path_id
    
    query = f"""
    securityresources
    | where type == "microsoft.security/attackpaths"
    | where properties.attackPathId == "{path_name}" 
           or properties.correlationId == "{path_name}"
           or name == "{path_name}"
    | project 
        id, name, properties
    | limit 1
    """
    
    try:
        logger.info(f"Fetching attack path details across all subscriptions for: {attack_path_id}")
        
        # Query all accessible subscriptions
        request = QueryRequest(
            query=query
        )
        
        response = arg_client.resources(request)
        
        if not response.data:
            logger.error(f"Attack path not found: {attack_path_id}")
            return {}
            
        path_data = response.data[0]
        properties = path_data.get("properties", {})
        graph_component = properties.get("graphComponent", {})
        
        # Extract affected Azure resources from entities
        affected_resources = []
        entities = graph_component.get("entities", [])
        for entity in entities:
            azure_resource_id = entity.get("entityIdentifiers", {}).get("azureResourceId", "")
            if azure_resource_id:
                affected_resources.append(azure_resource_id)
        
        return {
            "id": path_data.get("id", ""),
            "name": path_data.get("name", ""),
            "display_name": properties.get("displayName", ""),
            "description": properties.get("description", ""),
            "risk_level": properties.get("riskLevel", ""),
            "risk_factors": properties.get("riskFactors", []),
            "attack_path_id": properties.get("attackPathId", ""),
            "correlation_id": properties.get("correlationId", ""),
            "attack_story": properties.get("attackStory", ""),
            "attack_path_type": properties.get("attackPathType", ""),
            "attack_path_version": properties.get("attackPathVersion", ""),
            "is_partial": properties.get("isPartialAttackPath", False),
            
            # Entry point and target details
            "entry_point": properties.get("entryPoint", {}),
            "target": properties.get("target", {}),
            
            # Remediation and MITRE details
            "remediation_steps": properties.get("manualRemediationSteps", ""),
            "mitre_tactics": properties.get("mITRETacticsAndTechniques", {}),
            
            # Attack path components
            "attack_steps": properties.get("attackPathSteps", {}),
            "entities": entities,
            "connections": graph_component.get("connections", []),
            "insights": graph_component.get("insights", []),
            
            # Assessments and categories
            "assessments": properties.get("assessments", {}),
            "assessment_categories": properties.get("assessmentCategories", {}),
            
            # Computed fields
            "affected_resources": affected_resources,
            "entity_count": len(entities),
            "connection_count": len(graph_component.get("connections", [])),
            "insight_count": len(graph_component.get("insights", [])),
            
            # Raw properties for advanced analysis
            "properties": properties
        }
        
    except Exception as e:
        logger.error(f"Failed to get attack path details: {e}")
        raise


def get_attack_paths_for_resource(resource_id: str) -> List[Dict[str, Any]]:
    """
    Find Attack Paths that include a specific Azure resource.
    
    Args:
        resource_id: Azure resource ID to search for in attack paths
    
    Returns:
        List of attack paths affecting the resource across all accessible subscriptions
        
    Raises:
        HttpResponseError: If the ARG query fails
    """
    config = get_azure_config()
    arg_client = config.resource_graph_client
    
    # Extract the base resource ID (remove security entity data if present)
    base_resource_id = resource_id
    if "/securityentitydata/" in resource_id:
        base_resource_id = resource_id.split("/securityentitydata/")[0]
    
    query = f"""
    securityresources
    | where type == "microsoft.security/attackpaths"
    | where isnotempty(properties.graphComponent.entities)
    | mv-expand entity = properties.graphComponent.entities
    | where entity.entityIdentifiers.azureResourceId contains "{base_resource_id}"
    | project 
        id,
        name,
        displayName = properties.displayName,
        description = properties.description,
        riskLevel = properties.riskLevel,
        riskFactors = properties.riskFactors,
        attackPathId = properties.attackPathId,
        attackStory = properties.attackStory,
        entryPoint = properties.entryPoint,
        target = properties.target,
        matchedEntity = entity,
        entities = properties.graphComponent.entities,
        insights = properties.graphComponent.insights
    | order by tostring(riskLevel) desc
    """
    
    try:
        logger.info(f"Finding attack paths across all subscriptions for resource: {resource_id}")
        
        # Query all accessible subscriptions
        request = QueryRequest(
            query=query
        )
        
        response = arg_client.resources(request)
        
        attack_paths = []
        for path in response.data:
            attack_paths.append({
                "id": path.get("id", ""),
                "name": path.get("name", ""),
                "display_name": path.get("displayName", ""),
                "description": path.get("description", ""),
                "risk_level": path.get("riskLevel", ""),
                "risk_factors": path.get("riskFactors", []),
                "attack_path_id": path.get("attackPathId", ""),
                "attack_story": path.get("attackStory", ""),
                "entry_point": path.get("entryPoint", {}),
                "target": path.get("target", {}),
                "matched_entity": path.get("matchedEntity", {}),
                "entities": path.get("entities", []),
                "insights": path.get("insights", [])
            })
            
        logger.info(f"Found {len(attack_paths)} attack paths across all subscriptions for resource {resource_id}")
        return attack_paths
        
    except Exception as e:
        logger.error(f"Failed to query attack paths for resource: {e}")
        raise


def _normalize_attack_vector(value: Any) -> str:
    """Normalize CVSS attack vector values into a stable label."""
    if not isinstance(value, str):
        return "Unknown"

    cleaned = value.strip().upper()
    aliases = {
        "N": "Network",
        "NETWORK": "Network",
        "A": "Adjacent",
        "ADJACENT": "Adjacent",
        "ADJACENT_NETWORK": "Adjacent",
        "ADJACENTNETWORK": "Adjacent",
        "L": "Local",
        "LOCAL": "Local",
        "P": "Physical",
        "PHYSICAL": "Physical",
    }
    return aliases.get(cleaned, "Unknown")


def _attack_vector_from_string(value: str) -> str:
    """Parse attack vector from CVSS vector strings such as AV:N or AV:L."""
    if not isinstance(value, str):
        return "Unknown"

    vector_match = re.search(r"\bAV:([NALP])\b", value.upper())
    if vector_match:
        return _normalize_attack_vector(vector_match.group(1))

    return _normalize_attack_vector(value)


def _extract_max_cvss_score(data: Any) -> float:
    """Find the highest CVSS score within a nested insight payload."""
    scores: List[float] = []

    def walk(value: Any, key_name: str = "") -> None:
        key_lower = key_name.lower()
        if isinstance(value, dict):
            for child_key, child_value in value.items():
                walk(child_value, child_key)
            return

        if isinstance(value, list):
            for child in value:
                walk(child, key_name)
            return

        if isinstance(value, (int, float)) and "cvss" in key_lower:
            numeric = float(value)
            if 0.0 <= numeric <= 10.0:
                scores.append(numeric)
            return

        if isinstance(value, str) and "cvss" in key_lower:
            for match in re.findall(r"\b(?:10(?:\.0+)?|[0-9](?:\.[0-9]+)?)\b", value):
                numeric = float(match)
                if 0.0 <= numeric <= 10.0:
                    scores.append(numeric)

    walk(data)
    return max(scores) if scores else 0.0


def _extract_attack_vector(data: Any) -> str:
    """Find the most dangerous attack vector present in nested vulnerability data."""
    best_vector = "Unknown"

    def consider(candidate: str) -> None:
        nonlocal best_vector
        normalized = _attack_vector_from_string(candidate)
        if ATTACK_VECTOR_PRIORITY[normalized] > ATTACK_VECTOR_PRIORITY[best_vector]:
            best_vector = normalized

    def walk(value: Any, key_name: str = "") -> None:
        key_lower = key_name.lower()
        if isinstance(value, dict):
            for child_key, child_value in value.items():
                walk(child_value, child_key)
            return

        if isinstance(value, list):
            for child in value:
                walk(child, key_name)
            return

        if isinstance(value, str):
            if "attackvector" in key_lower or "vector" in key_lower:
                consider(value)
            else:
                parsed = _attack_vector_from_string(value)
                if parsed != "Unknown":
                    consider(value)

    walk(data)
    return best_vector


def _higher_priority_attack_vector(current: str, candidate: str) -> str:
    """Return the more important attack vector for prioritization."""
    current_normalized = _normalize_attack_vector(current)
    candidate_normalized = _normalize_attack_vector(candidate)
    if ATTACK_VECTOR_PRIORITY[candidate_normalized] > ATTACK_VECTOR_PRIORITY[current_normalized]:
        return candidate_normalized
    return current_normalized


def _get_vulnerability_priority_label(cvss_score: float, attack_vector: str) -> str:
    """Summarize vulnerability priority in a user-facing label."""
    normalized_vector = _normalize_attack_vector(attack_vector)

    if cvss_score >= 7.0 and normalized_vector == "Network":
        return "Prioritize - Network Reachable"
    if cvss_score >= 7.0 and normalized_vector == "Adjacent":
        return "Elevated - Adjacent Reachable"
    if cvss_score >= 7.0 and normalized_vector == "Local":
        return "Standard - Local Reachability"
    if cvss_score > 0 and normalized_vector == "Network":
        return "Review Soon - Network Reachable"
    if cvss_score > 0 and normalized_vector == "Local":
        return "Review - Local Reachability"
    if cvss_score > 0:
        return "Review - Reachability Unknown"
    return "No Vulnerability Data"


def get_cve_details_for_resource(resource_id: str, limit: int = 20) -> List[Dict[str, Any]]:
    """
    Query MDFC sub-assessments via ARG to get CVE details including CVSS vector strings.

    MDFC's attack path insights only surface maxCvssScore — no vector string.
    The full CVSS vector (AV:N/AC:L/...) lives in sub-assessments, which we query here.
    CVE array expansion is done in Python to avoid KQL mv-expand syntax issues.

    Args:
        resource_id: Full Azure resource ID.
        limit: Max unique CVEs to return, ordered by CVSS score descending.

    Returns:
        List of dicts with keys: cve_id, cvss_score, cvss_vector_string, attack_vector,
        severity, software_name, has_public_exploit.
    """
    config = get_azure_config()
    arg_client = config.resource_graph_client

    safe_rid = resource_id.replace("'", "\\'").lower()

    query = f"""
    securityresources
    | where type == "microsoft.security/assessments/subassessments"
    | where tolower(id) startswith "{safe_rid}"
    | where properties.status.code != "Healthy"
    | project
        softwareName = tostring(properties.additionalData.softwareName),
        cveArray     = properties.additionalData.cve
    | where isnotnull(cveArray)
    | limit 100
    """

    try:
        response = arg_client.resources(QueryRequest(query=query))

        # Expand CVE arrays in Python and deduplicate by CVE ID
        seen: Dict[str, Dict[str, Any]] = {}
        for row in response.data:
            software = row.get("softwareName", "")
            cve_array = row.get("cveArray") or []
            if not isinstance(cve_array, list):
                continue
            for cve in cve_array:
                if not isinstance(cve, dict):
                    continue
                cve_id = cve.get("title", "")
                if not cve_id:
                    continue
                score = float(cve.get("cvssScore") or 0.0)
                if score == 0.0:
                    continue
                # Keep the entry with the highest score for each CVE ID
                if cve_id not in seen or score > seen[cve_id]["cvss_score"]:
                    vector_str = cve.get("cvssVectorString", "")
                    seen[cve_id] = {
                        "cve_id": cve_id,
                        "cvss_score": score,
                        "cvss_vector_string": vector_str,
                        "attack_vector": _attack_vector_from_cvss_string(vector_str),
                        "severity": cve.get("severity", ""),
                        "software_name": software,
                        "has_public_exploit": bool(cve.get("hasPublicExploit")),
                    }

        results = sorted(seen.values(), key=lambda x: x["cvss_score"], reverse=True)[:limit]
        logger.info("Found %d CVEs for resource %s", len(results), resource_id.split("/")[-1])
        return results

    except Exception as exc:
        logger.warning("CVE lookup failed for %s: %s", resource_id, exc)
        return []


def _attack_vector_from_cvss_string(vector_string: str) -> str:
    """
    Parse the AV: component directly from a CVSS v3 vector string.

    Example: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' → 'Network'
    """
    if not vector_string:
        return "Unknown"
    # AV field mapping
    av_map = {
        "AV:N": "Network",
        "AV:A": "Adjacent",
        "AV:L": "Local",
        "AV:P": "Physical",
    }
    upper = vector_string.upper()
    for token, label in av_map.items():
        if token in upper:
            return label
    return "Unknown"


def analyze_attack_path_insights(attack_path: Dict[str, Any]) -> Dict[str, Any]:
    """
    Analyze insights from an attack path to extract key risk indicators.
    
    Args:
        attack_path: Attack path data from get_attack_path_details()
        
    Returns:
        Structured analysis of the attack path insights
    """
    insights = attack_path.get("insights", [])
    analysis = {
        "internet_exposed": False,
        "has_vulnerabilities": False,
        "max_cvss_score": 0.0,
        "exposure_type": None,
        "primary_attack_vector": "Unknown",
        "network_attack_vector_present": False,
        "local_attack_vector_present": False,
        "vulnerable_entities": [],
        "exposed_entities": [],
        "vulnerability_details": [],
        "vulnerability_priority": "No Vulnerability Data",
    }
    
    for insight in insights:
        title = insight.get("title", "")
        additional_data = insight.get("additionalData", {})
        entity_id = insight.get("entityInternalId", "")
        
        # Check for internet exposure
        if title == "exposedToInternet":
            analysis["internet_exposed"] = True
            analysis["exposed_entities"].append(entity_id)
            
            exposure_data = additional_data.get("exposedToInternet", {})
            if exposure_data.get("type"):
                analysis["exposure_type"] = exposure_data["type"]
        
        # Check for vulnerabilities
        elif title == "highRiskVulnerabilityInsights":
            analysis["has_vulnerabilities"] = True
            analysis["vulnerable_entities"].append(entity_id)
            
            vuln_data = additional_data.get("highRiskVulnerabilityInsights", {})
            max_score = vuln_data.get("maxCvssScore", 0.0)
            if not isinstance(max_score, (int, float)):
                max_score = _extract_max_cvss_score(vuln_data)

            attack_vector = _extract_attack_vector(vuln_data)
            if attack_vector == "Unknown":
                attack_vector = _extract_attack_vector(additional_data)

            if isinstance(max_score, (int, float)):
                analysis["max_cvss_score"] = max(analysis["max_cvss_score"], float(max_score))

            analysis["primary_attack_vector"] = _higher_priority_attack_vector(
                analysis["primary_attack_vector"],
                attack_vector,
            )
            if attack_vector == "Network":
                analysis["network_attack_vector_present"] = True
            if attack_vector == "Local":
                analysis["local_attack_vector_present"] = True

            analysis["vulnerability_details"].append(
                {
                    "entity_id": entity_id,
                    "max_cvss_score": float(max_score) if isinstance(max_score, (int, float)) else 0.0,
                    "attack_vector": attack_vector,
                }
            )

    # MDFC's ARG payload does not include a CVSS vector string — only maxCvssScore.
    # If _extract_attack_vector found nothing, derive the vector from what we do have:
    #   - "Internet exposure" risk factor or exposedToInternet insight → Network
    #   - "Lateral movement" risk factor (no internet exposure) → Adjacent
    #   - Everything else → Local
    if analysis["primary_attack_vector"] == "Unknown":
        risk_factors = [str(f).lower() for f in attack_path.get("risk_factors", [])]
        if analysis["internet_exposed"] or "internet exposure" in risk_factors:
            analysis["primary_attack_vector"] = "Network"
            analysis["network_attack_vector_present"] = True
        elif "lateral movement" in risk_factors:
            analysis["primary_attack_vector"] = "Adjacent"
        elif analysis["has_vulnerabilities"]:
            analysis["primary_attack_vector"] = "Local"

    analysis["vulnerability_priority"] = _get_vulnerability_priority_label(
        analysis["max_cvss_score"],
        analysis["primary_attack_vector"],
    )

    return analysis


def calculate_resource_risk_score(resource_id: str, risk_modifier: float = 1.0, context_explanations: List[str] = None) -> Dict[str, Any]:
    """
    Calculate comprehensive risk score (0-100) for a resource based on attack paths and vulnerabilities.
    Enhanced with false positive detection and risk modifiers.
    
    Args:
        resource_id: Full Azure resource ID to analyze
        risk_modifier: Risk adjustment multiplier (0.1-3.0, default 1.0)
        context_explanations: Additional context from false positive analysis
        
    Returns:
        Dictionary containing:
        - risk_score: Overall risk score (10-100, with minimum floor)
        - original_score: Pre-adjustment risk score
        - risk_level: Categorical risk level (Low/Medium/High/Critical)
        - component_scores: Breakdown of score components
        - risk_factors: List of identified risk factors
        - cvss_score: Highest CVSS vulnerability score found
        - recommendations: Prioritized list of recommended actions
        - risk_modifier: Applied risk adjustment factor
        - context_explanations: False positive analysis context
        
    Raises:
        HttpResponseError: If the analysis fails
    """
    try:
        logger.info(f"Calculating risk score for resource: {resource_id}")
        
        # Get attack paths involving this resource
        attack_paths = get_attack_paths_for_resource(resource_id)
        
        # Initialize scoring components (0-100 total)
        attack_path_score = 0      # 0-50 points
        vulnerability_score = 0    # 0-30 points  
        exposure_score = 0         # 0-20 points
        
        max_cvss_score = 0.0
        primary_attack_vector = "Unknown"
        risk_factors = []
        
        # Analyze each attack path
        for path in attack_paths:
            try:
                # Get detailed attack path information
                path_details = get_attack_path_details(path.get('attack_path_id', ''))
                if not path_details:
                    continue
                    
                # Analyze insights from this attack path
                insights = analyze_attack_path_insights(path_details)
                
                # Track highest CVSS score across all paths
                if insights['max_cvss_score'] > max_cvss_score:
                    max_cvss_score = insights['max_cvss_score']
                primary_attack_vector = _higher_priority_attack_vector(
                    primary_attack_vector,
                    insights.get("primary_attack_vector", "Unknown"),
                )
                
                # Score attack path involvement
                path_risk = path.get('risk_level', 'Low')
                if path_risk == 'High':
                    attack_path_score += 15
                    risk_factors.append(f"High-risk attack path: {path.get('display_name', '')}")
                elif path_risk == 'Medium':
                    attack_path_score += 8
                    risk_factors.append(f"Medium-risk attack path: {path.get('display_name', '')}")
                else:
                    attack_path_score += 3
                
                # Score internet exposure
                if insights['internet_exposed']:
                    exposure_score = max(exposure_score, 15)
                    if "Internet exposed" not in [rf.split(":")[0] for rf in risk_factors]:
                        risk_factors.append("Internet exposed resource")
                
                # Score vulnerabilities
                if insights['has_vulnerabilities']:
                    cvss = insights['max_cvss_score']
                    attack_vector = insights.get("primary_attack_vector", "Unknown")
                    if cvss >= 9.0:
                        base_vulnerability_score = 30
                        severity_label = "Critical"
                    elif cvss >= 7.0:
                        base_vulnerability_score = 20
                        severity_label = "High"
                    elif cvss >= 4.0:
                        base_vulnerability_score = 10
                        severity_label = "Medium"
                    else:
                        base_vulnerability_score = 0
                        severity_label = "Low"

                    vector_adjustment = {
                        "Network": 5,
                        "Adjacent": 2,
                        "Unknown": 0,
                        "Local": -5,
                        "Physical": -10,
                    }.get(attack_vector, 0)
                    weighted_vulnerability_score = max(
                        0,
                        min(30, base_vulnerability_score + vector_adjustment),
                    )
                    vulnerability_score = max(vulnerability_score, weighted_vulnerability_score)

                    if cvss >= 4.0:
                        risk_factors.append(
                            f"{severity_label} vulnerability (CVSS {cvss:.1f}, Attack Vector: {attack_vector})"
                        )
                        
            except Exception as e:
                logger.warning(f"Failed to analyze attack path {path.get('attack_path_id', '')}: {e}")
                continue
        
        # Cap component scores at their maximums
        attack_path_score = min(50, attack_path_score)
        vulnerability_score = min(30, vulnerability_score)
        exposure_score = min(20, exposure_score)
        
        # Calculate final risk score (0-100)
        original_risk_score = attack_path_score + vulnerability_score + exposure_score
        
        # Apply risk modifier with minimum floor of 10 (never go below 10%)
        adjusted_risk_score = max(10, int(original_risk_score * risk_modifier))
        
        # Determine risk level based on adjusted score
        if adjusted_risk_score >= 80:
            risk_level = "Critical"
        elif adjusted_risk_score >= 60:
            risk_level = "High" 
        elif adjusted_risk_score >= 30:
            risk_level = "Medium"
        else:
            risk_level = "Low"
        
        # Add context explanations to recommendations if risk was modified
        recommendations = []
        if risk_modifier != 1.0:
            if risk_modifier < 1.0:
                recommendations.append(f"Risk reduced from {original_risk_score} to {adjusted_risk_score} due to context factors")
            else:
                recommendations.append(f"Risk increased from {original_risk_score} to {adjusted_risk_score} due to exposure factors")

        # Add context explanations to recommendations
        if context_explanations:
            recommendations.extend([f"Info: {explanation}" for explanation in context_explanations[:3]])

        # Generate recommendations based on findings
        additional_recommendations = []

        if adjusted_risk_score >= 80:
            additional_recommendations.append("CRITICAL: Immediate security review required")

        if max_cvss_score >= 9.0:
            additional_recommendations.append("Critical vulnerabilities detected - apply patches immediately")
        elif max_cvss_score >= 7.0:
            additional_recommendations.append("High severity vulnerabilities found - schedule patching")

        if primary_attack_vector == "Network" and max_cvss_score >= 7.0:
            additional_recommendations.append("Network-accessible vulnerability detected - prioritize ahead of local issues")
        elif primary_attack_vector == "Local" and max_cvss_score >= 7.0:
            additional_recommendations.append("Local-only vulnerability detected - patch, but lower priority than network-accessible flaws")

        if exposure_score > 0:
            additional_recommendations.append("Internet exposure detected - review access controls")

        if attack_path_score >= 20:
            additional_recommendations.append("Multiple attack paths involve this resource")
        elif attack_path_score > 0:
            additional_recommendations.append("Resource involved in active attack paths")

        if not additional_recommendations:
            additional_recommendations.append("Resource appears to have acceptable risk level")

        # Combine all recommendations (context + standard)
        recommendations.extend(additional_recommendations)

        if exposure_score > 0:
            recommendations.append("Internet exposure detected - review access controls")

        if attack_path_score >= 20:
            recommendations.append("Multiple attack paths involve this resource")
        elif attack_path_score > 0:
            recommendations.append("Resource involved in active attack paths")

        if not recommendations:
            recommendations.append("Resource appears to have acceptable risk level")
        
        result = {
            "resource_id": resource_id,
            "risk_score": adjusted_risk_score,
            "original_score": original_risk_score,
            "risk_modifier": risk_modifier,
            "risk_level": risk_level,
            "component_scores": {
                "attack_paths": attack_path_score,    # 0-50
                "vulnerabilities": vulnerability_score, # 0-30
                "exposure": exposure_score             # 0-20
            },
            "risk_factors": risk_factors,
            "cvss_score": max_cvss_score,
            "attack_vector": primary_attack_vector,
            "vulnerability_priority": _get_vulnerability_priority_label(
                max_cvss_score,
                primary_attack_vector,
            ),
            "attack_path_count": len(attack_paths),
            "high_risk_paths": len([p for p in attack_paths if p.get('risk_level') == 'High']),
            "recommendations": recommendations[:8],  # Top 8 recommendations (including context)
            "context_explanations": context_explanations or [],
            "score_breakdown": f"Original: {original_risk_score}/100 x Modifier: {risk_modifier:.2f} = Adjusted: {adjusted_risk_score}/100 ({risk_level})"
        }
        
        logger.info(f"Risk analysis complete: {adjusted_risk_score}/100 ({risk_level}) for resource {resource_id} (modifier: {risk_modifier:.2f})")
        return result
        
    except Exception as e:
        logger.error(f"Failed to calculate risk score for {resource_id}: {e}")
        raise


def get_subscription_threat_summary(subscription_id: Optional[str] = None) -> Dict[str, Any]:
    """
    Get simplified threat summary for a subscription using 0-100 scoring.
    
    Args:
        subscription_id: Optional subscription ID, uses all subscriptions if not provided
        
    Returns:
        Dictionary containing simplified threat metrics:
        - total_attack_paths: Number of attack paths found
        - avg_risk_score: Average risk score across all attack paths (0-100)
        - threat_level: Overall threat level for subscription
        - high_risk_paths: Number of high-risk attack paths
        - affected_resources: Number of resources involved in attack paths
        - top_risks: List of highest risk factors
        
    Raises:
        HttpResponseError: If the query fails
    """
    config = get_azure_config()
    target_subscription = subscription_id
    
    try:
        logger.info(f"Getting threat summary for subscription: {target_subscription or 'all accessible'}")
        
        # Get all attack paths
        all_attack_paths = get_attack_paths()
        
        # Filter for specific subscription if requested
        if target_subscription:
            subscription_paths = [
                path for path in all_attack_paths 
                if target_subscription in path.get("id", "")
            ]
        else:
            subscription_paths = all_attack_paths
        
        if not subscription_paths:
            return {
                "total_attack_paths": 0,
                "avg_risk_score": 0,
                "threat_level": "Low",
                "high_risk_paths": 0,
                "affected_resources": 0,
                "top_risks": [],
                "message": "No attack paths found"
            }
        
        # Calculate threat metrics
        high_risk_count = len([p for p in subscription_paths if p.get('risk_level') == 'High'])
        medium_risk_count = len([p for p in subscription_paths if p.get('risk_level') == 'Medium'])
        
        # Simple scoring: High=80, Medium=50, Low=20
        total_score = (high_risk_count * 80) + (medium_risk_count * 50) + (len(subscription_paths) - high_risk_count - medium_risk_count) * 20
        avg_risk_score = min(100, total_score // len(subscription_paths)) if subscription_paths else 0
        
        # Determine overall threat level
        if high_risk_count >= 5:
            threat_level = "Critical"
        elif high_risk_count >= 2:
            threat_level = "High"
        elif len(subscription_paths) >= 10:
            threat_level = "Medium" 
        else:
            threat_level = "Low"
        
        # Count affected resources
        affected_resources = set()
        risk_factors = {}
        
        for path in subscription_paths:
            # Count unique resources
            for entity in path.get("entities", []):
                if isinstance(entity, dict) and "entityIdentifiers" in entity:
                    resource_id = entity["entityIdentifiers"].get("azureResourceId", "")
                    if resource_id:
                        affected_resources.add(resource_id)
            
            # Track risk factors
            for factor in path.get("risk_factors", []):
                risk_factors[factor] = risk_factors.get(factor, 0) + 1
        
        # Top risk factors
        top_risks = sorted(risk_factors.items(), key=lambda x: x[1], reverse=True)[:5]
        
        result = {
            "total_attack_paths": len(subscription_paths),
            "avg_risk_score": avg_risk_score,
            "threat_level": threat_level,
            "high_risk_paths": high_risk_count,
            "medium_risk_paths": medium_risk_count,
            "affected_resources": len(affected_resources),
            "top_risks": [{"risk_factor": risk, "count": count} for risk, count in top_risks],
            "subscription_id": target_subscription or "all_accessible",
            "score_explanation": f"Average risk: {avg_risk_score}/100 based on {len(subscription_paths)} attack paths"
        }
        
        logger.info(f"Threat summary complete: {len(subscription_paths)} paths, {threat_level} threat level")
        return result
        
    except Exception as e:
        logger.error(f"Failed to get threat summary: {e}")
        raise


# ============================================================================
# FALSE POSITIVE DETECTION FUNCTIONS
# ============================================================================


def detect_environment(resource_id: str, subscription_name: str = "") -> str:
    """
    Classify the environment of a resource based on its subscription name.

    Classification rules (in order):
      1. Subscription name contains "EU" (case-insensitive) → "IGNORED"
            Europe subscriptions are out of scope for the USA team.
      2. Subscription name (case-insensitive) is in the authoritative PROD list → "PROD"
      3. Anything else → "DEV"

    The subscription name is resolved from the subscription GUID in the resource ID
    via the Azure Subscriptions API (cached in-process). If the `subscription_name`
    parameter is provided, it is used directly without an API call.

    Args:
        resource_id: Full Azure resource ID (used to extract subscription GUID).
        subscription_name: Optional pre-resolved subscription name (skips API call).

    Returns:
        "PROD", "DEV", or "IGNORED"
    """
    from src.config.prod_subscriptions import PROD_SUBSCRIPTION_NAMES

    try:
        # Resolve subscription name if not provided
        if not subscription_name:
            parts = resource_id.split("/")
            # Resource ID format: /subscriptions/<guid>/resourceGroups/...
            sub_id = parts[2] if len(parts) > 2 else ""
            subscription_name = get_subscription_name(sub_id) if sub_id else ""

        name_lower = subscription_name.lower()

        # EU subscriptions are out of scope — skip entirely
        if "eu" in name_lower:
            logger.debug("Skipping EU subscription: %s", subscription_name)
            return "IGNORED"

        # Check against authoritative PROD list
        if name_lower in PROD_SUBSCRIPTION_NAMES:
            return "PROD"

        # Everything else is DEV
        return "DEV"

    except Exception as exc:
        logger.warning("Environment detection failed for %s: %s — defaulting to PROD", resource_id, exc)
        return "PROD"


def detect_environment(
    resource_id: str,
    subscription_name: str = "",
    subscription_tags: Optional[Dict[str, Any]] = None,
) -> str:
    """
    Classify the environment of a resource from subscription metadata.

    Rules:
      1. Subscription name containing "EU" returns IGNORED.
      2. Subscription tag psec-sensitivity=high returns PROD.
      3. Subscription tag psec-sensitivity=low returns DEV.
      4. Missing or unexpected tag values return DEV.
      5. Metadata lookup failures fall back to PROD.

    This overriding definition keeps the same public function name while
    replacing the earlier static PROD-list implementation.
    """
    try:
        resolved_name = subscription_name or ""
        resolved_tags = subscription_tags if isinstance(subscription_tags, dict) else {}
        lookup_failed = False

        if not subscription_name and subscription_tags is None:
            parts = resource_id.split("/")
            sub_id = parts[2] if len(parts) > 2 else ""
            metadata = get_subscription_metadata(sub_id) if sub_id else {
                "name": "",
                "tags": {},
                "lookup_failed": True,
            }
            resolved_name = str(metadata.get("name") or "")
            resolved_tags = metadata.get("tags") if isinstance(metadata.get("tags"), dict) else {}
            lookup_failed = bool(metadata.get("lookup_failed"))

        if lookup_failed:
            logger.warning(
                "Subscription metadata lookup failed for %s; defaulting environment to PROD",
                resource_id,
            )
            return "PROD"

        if "eu" in resolved_name.lower():
            logger.debug("Skipping EU subscription: %s", resolved_name)
            return "IGNORED"

        sensitivity = ""
        for key, value in resolved_tags.items():
            if str(key).strip().lower() == "psec-sensitivity":
                sensitivity = str(value or "").strip().lower()
                break

        if sensitivity == "high":
            return "PROD"

        return "DEV"

    except Exception as exc:
        logger.warning(
            "Environment detection failed for %s: %s; defaulting to PROD",
            resource_id,
            exc,
        )
        return "PROD"


def analyze_nsg_exposure(resource_id: str) -> Dict[str, Any]:
    """
    Analyzes NSG rules for permissive configurations and port criticality.
    
    Args:
        resource_id: Full Azure resource ID
        
    Returns:
        Dictionary containing:
        - has_critical_exposure: bool for SSH/RDP/DB ports
        - has_standard_exposure: bool for HTTP/HTTPS ports
        - critical_ports: list of exposed critical ports
        - standard_ports: list of exposed standard ports
        - analysis: summary string
    """
    from .azure import get_nsg_rules
    
    try:
        nsg_rules = get_nsg_rules(resource_id)
        
        critical_ports = ['22', '3389', '1433', '3306']  # SSH, RDP, SQL Server, MySQL
        standard_ports = ['80', '443']  # HTTP, HTTPS
        
        critical_exposure = []
        standard_exposure = []
        
        for rule in nsg_rules:
            if rule['access'] == 'Allow' and rule['direction'] == 'Inbound':
                # Check for internet exposure
                source = rule.get('source_address_prefix', '')
                source_prefixes = rule.get('source_address_prefixes') or []

                def _is_unrestricted(s: str) -> bool:
                    """True if source allows any internet traffic (not IP-restricted)."""
                    return (
                        s is None
                        or s in ['*', 'Any', '0.0.0.0/0']
                        or 'Internet' in str(s)
                    )

                # Exposed if the singular field OR any entry in the plural list is unrestricted.
                # IP-restricted CIDRs (e.g. 12.107.211.205/32) are not counted as internet-exposed.
                internet_exposed = _is_unrestricted(source) or any(
                    _is_unrestricted(p) for p in source_prefixes
                )
                
                if internet_exposed:
                    port_range = rule.get('destination_port_range', '')
                    
                    # Check critical ports
                    for port in critical_ports:
                        if port in port_range or port_range in ['*', 'Any']:
                            critical_exposure.append(port)
                    
                    # Check standard ports
                    for port in standard_ports:
                        if port in port_range:
                            standard_exposure.append(port)
        
        return {
            'has_critical_exposure': len(critical_exposure) > 0,
            'has_standard_exposure': len(standard_exposure) > 0,
            'critical_ports': list(set(critical_exposure)),
            'standard_ports': list(set(standard_exposure)),
            'analysis': f"Internet exposure on {len(set(critical_exposure + standard_exposure))} ports"
        }
        
    except Exception as e:
        return {
            'has_critical_exposure': False,
            'has_standard_exposure': False,
            'critical_ports': [],
            'standard_ports': [],
            'analysis': f"NSG analysis failed: {str(e)}"
        }


def calculate_risk_modifier(
    environment: str, 
    vm_state: str, 
    nsg_analysis: Dict[str, Any]
) -> tuple:
    """
    Calculates combined risk modifier and explanation for risk adjustment.
    
    Args:
        environment: "PROD" or "DEV"
        vm_state: VM power state (running, stopped, deallocated, etc.)
        nsg_analysis: Output from analyze_nsg_exposure()
        
    Returns:
        Tuple of (risk_modifier: float, explanations: List[str])
        Modifier range: 0.1 to 3.0
    """
    modifiers = []
    explanations = []
    
    # Environment modifier
    if environment == "DEV":
        modifiers.append(0.3)
        explanations.append("Development environment detected - reduced business criticality")
    else:
        modifiers.append(1.0)
        explanations.append("Production environment - full business criticality")

    # VM state modifier
    if vm_state in ['stopped', 'deallocated']:
        modifiers.append(0.5)
        explanations.append(f"VM currently {vm_state} - immediate risk reduced but vulnerability exists when VM restarts")
    elif vm_state == 'running':
        modifiers.append(1.0)
        explanations.append("VM actively running - immediate exploitation risk")
    else:
        modifiers.append(0.8)
        explanations.append(f"VM in {vm_state} state - moderate exploitation risk")

    # NSG rule modifier
    if nsg_analysis.get('has_critical_exposure', False):
        modifiers.append(2.0)
        critical_ports = nsg_analysis.get('critical_ports', [])
        explanations.append(f"Critical ports exposed: {', '.join(critical_ports)} - high remote access risk")
    elif nsg_analysis.get('has_standard_exposure', False):
        modifiers.append(1.2)
        standard_ports = nsg_analysis.get('standard_ports', [])
        explanations.append(f"Standard ports exposed: {', '.join(standard_ports)} - moderate web service risk")
    else:
        modifiers.append(1.0)
        explanations.append("No significant NSG exposure detected")

    # Calculate combined modifier with minimum floor of 0.1 (never go to zero)
    combined_modifier = 1.0
    for modifier in modifiers:
        combined_modifier *= modifier

    # Ensure minimum risk level (never below 10% of original risk)
    combined_modifier = max(0.1, combined_modifier)

    return combined_modifier, explanations


def generate_impact_explanation(
    environment: str, 
    vm_state: str, 
    nsg_analysis: Dict[str, Any]
) -> str:
    """
    Generates standardized technical and business impact explanation.

    Args:
        environment: "PROD" or "DEV"
        vm_state: VM power state
        nsg_analysis: Output from analyze_nsg_exposure()

    Returns:
        Impact chain explanation string
    """
    impacts = []

    # Critical port exposure impacts
    if nsg_analysis.get('has_critical_exposure', False):
        critical_ports = nsg_analysis.get('critical_ports', [])
        if '22' in critical_ports:
            impacts.append("SSH access exposed -> remote command execution -> system compromise -> data breach")
        if '3389' in critical_ports:
            impacts.append("RDP access exposed -> remote desktop access -> credential theft -> lateral movement")
        if any(port in critical_ports for port in ['1433', '3306']):
            impacts.append("Database ports exposed -> data extraction -> compliance violation -> financial loss")

    # Standard port exposure impacts
    if nsg_analysis.get('has_standard_exposure', False):
        impacts.append("Web services exposed -> application vulnerabilities -> potential data access")

    # Environment context (adjust if no internet exposure)
    internet_exposed = nsg_analysis.get('has_critical_exposure', False) or nsg_analysis.get('has_standard_exposure', False)
    if environment == "DEV":
        impacts.append("Development environment -> limited production data exposure -> reduced business impact")
    else:
        if internet_exposed:
            impacts.append("Production environment -> direct business systems exposure -> high impact potential")
        else:
            impacts.append("Production environment -> no internet exposure detected -> reduced external risk (patch recommended)")

    # VM state context
    if vm_state in ['stopped', 'deallocated']:
        impacts.append("VM currently offline -> exploitation requires VM restart -> delayed but persistent threat")

    return " | ".join(impacts) if impacts else "Low impact - no significant exposures detected"
    
    return " | ".join(impacts) if impacts else "Low impact - no significant exposures detected"


# ============================================================================
# COMPREHENSIVE ATTACK PATH ANALYSIS FUNCTIONS
# ============================================================================


def analyze_attack_path(attack_path_id: str, limit_resources: int = 5) -> Dict[str, Any]:
    """
    Comprehensive single attack path analysis with false positive detection.
    
    Args:
        attack_path_id: Attack Path ID or name from get_attack_paths()
        limit_resources: Maximum number of resources to analyze in detail
        
    Returns:
        Dictionary containing:
        - path_info: Basic attack path information
        - insights: Extracted risk indicators
        - affected_resources: List of affected resource analyses
        - overall_assessment: Final risk assessment with recommendations
    """
    from .azure import get_vm_power_state
    
    try:
        logger.info(f"Starting comprehensive attack path analysis: {attack_path_id}")
        
        # Get attack path details
        path_details = get_attack_path_details(attack_path_id)
        if not path_details:
            return {"error": f"Attack path not found: {attack_path_id}"}
        
        # Extract insights
        insights = analyze_attack_path_insights(path_details)
        
        # Get affected resources
        affected_resources = path_details.get("affected_resources", [])
        
        resource_analyses = []
        for resource_id in affected_resources[:limit_resources]:
            resource_name = resource_id.split("/")[-1] if "/" in resource_id else resource_id
            
            try:
                if "virtualmachines" in resource_id.lower():
                    # Full context analysis for VMs
                    environment = detect_environment(resource_id)
                    vm_state = get_vm_power_state(resource_id)
                    nsg_analysis = analyze_nsg_exposure(resource_id)
                    
                    risk_modifier, explanations = calculate_risk_modifier(
                        environment, vm_state, nsg_analysis
                    )
                    
                    business_impact = generate_impact_explanation(
                        environment, vm_state, nsg_analysis
                    )
                    
                    risk_analysis = calculate_resource_risk_score(
                        resource_id, risk_modifier, explanations
                    )
                    
                    resource_analyses.append({
                        "resource_id": resource_id,
                        "resource_name": resource_name,
                        "resource_type": "VirtualMachine",
                        "environment": environment,
                        "vm_state": vm_state,
                        "nsg_exposure": nsg_analysis,
                        "risk_modifier": risk_modifier,
                        "risk_score": risk_analysis["risk_score"],
                        "risk_level": risk_analysis["risk_level"],
                        "business_impact": business_impact,
                        "explanations": explanations,
                        "recommendations": risk_analysis.get("recommendations", [])[:3]
                    })
                else:
                    # Basic analysis for non-VM resources
                    risk_analysis = calculate_resource_risk_score(resource_id)
                    resource_analyses.append({
                        "resource_id": resource_id,
                        "resource_name": resource_name,
                        "resource_type": "Other",
                        "risk_score": risk_analysis["risk_score"],
                        "risk_level": risk_analysis["risk_level"],
                        "recommendations": risk_analysis.get("recommendations", [])[:3]
                    })
                    
            except Exception as e:
                resource_analyses.append({
                    "resource_id": resource_id,
                    "resource_name": resource_name,
                    "error": str(e)
                })
        
        # Generate overall assessment
        false_positive_indicators = []
        if any(r.get("environment") == "DEV" for r in resource_analyses):
            false_positive_indicators.append("Development environment resources detected")
        if any(r.get("vm_state") in ["stopped", "deallocated"] for r in resource_analyses):
            false_positive_indicators.append("Stopped/deallocated VMs detected")
        
        avg_risk = sum(r.get("risk_score", 50) for r in resource_analyses) / len(resource_analyses) if resource_analyses else 50
        
        overall_assessment = {
            "attack_path_id": attack_path_id,
            "display_name": path_details.get("display_name", ""),
            "risk_level": path_details.get("risk_level", "Unknown"),
            "average_resource_risk": round(avg_risk),
            "false_positive_indicators": false_positive_indicators,
            "has_false_positive_indicators": len(false_positive_indicators) > 0,
            "internet_exposed": insights["internet_exposed"],
            "has_vulnerabilities": insights["has_vulnerabilities"],
            "max_cvss_score": insights["max_cvss_score"],
            "primary_attack_vector": insights.get("primary_attack_vector", "Unknown"),
            "vulnerability_priority": insights.get("vulnerability_priority", "No Vulnerability Data"),
            "resources_analyzed": len(resource_analyses),
            "total_affected_resources": len(affected_resources)
        }
        
        logger.info(f"Attack path analysis complete: {attack_path_id}")
        
        return {
            "path_info": {
                "id": path_details.get("id", ""),
                "name": path_details.get("name", ""),
                "display_name": path_details.get("display_name", ""),
                "description": path_details.get("description", ""),
                "risk_level": path_details.get("risk_level", ""),
                "attack_story": path_details.get("attack_story", ""),
                "remediation_steps": path_details.get("remediation_steps", "")
            },
            "insights": insights,
            "affected_resources": resource_analyses,
            "overall_assessment": overall_assessment
        }
        
    except Exception as e:
        logger.error(f"Attack path analysis failed: {e}")
        return {"error": str(e)}


def analyze_resource_with_context(resource_id: str) -> Dict[str, Any]:
    """
    Full resource analysis with environment, VM state, NSG, and risk modifiers.
    Integrates all attack path analysis capabilities for comprehensive assessment.
    
    Args:
        resource_id: Full Azure resource ID
        
    Returns:
        Dictionary containing:
        - resource_info: Basic resource information
        - environment: PROD/DEV classification
        - vm_state: Power state (for VMs)
        - nsg_analysis: Network security exposure
        - risk_analysis: Full risk scoring with modifiers
        - attack_paths: Attack paths affecting this resource
        - business_impact: Impact chain explanation
        - false_positive_assessment: FP detection results
    """
    from .azure import get_vm_power_state, get_resource_details
    
    try:
        logger.info(f"Starting comprehensive resource analysis: {resource_id}")
        
        resource_name = resource_id.split("/")[-1] if "/" in resource_id else resource_id
        is_vm = "virtualmachines" in resource_id.lower()
        
        result = {
            "resource_id": resource_id,
            "resource_name": resource_name,
            "is_vm": is_vm
        }
        
        # Get basic resource info
        try:
            resource_details = get_resource_details(resource_id)
            result["resource_info"] = {
                "name": resource_details.get("name", ""),
                "type": resource_details.get("type", ""),
                "location": resource_details.get("location", ""),
                "tags": resource_details.get("tags", {})
            }
        except Exception as e:
            result["resource_info"] = {"error": str(e)}
        
        # Environment detection
        result["environment"] = detect_environment(resource_id)
        
        # VM-specific analysis
        if is_vm:
            try:
                result["vm_state"] = get_vm_power_state(resource_id)
            except Exception as e:
                result["vm_state"] = f"unknown ({e})"
        else:
            result["vm_state"] = "n/a"
        
        # NSG exposure analysis
        result["nsg_analysis"] = analyze_nsg_exposure(resource_id)
        
        # Calculate risk modifier
        risk_modifier, explanations = calculate_risk_modifier(
            result["environment"],
            result["vm_state"] if is_vm else "n/a",
            result["nsg_analysis"]
        )
        result["risk_modifier"] = risk_modifier
        result["risk_explanations"] = explanations
        
        # Business impact
        result["business_impact"] = generate_impact_explanation(
            result["environment"],
            result["vm_state"] if is_vm else "n/a",
            result["nsg_analysis"]
        )
        
        # Attack paths involving this resource
        try:
            attack_paths = get_attack_paths_for_resource(resource_id)
            result["attack_paths"] = {
                "count": len(attack_paths),
                "high_risk_count": len([p for p in attack_paths if p.get("risk_level") == "High"]),
                "paths": [
                    {
                        "attack_path_id": p.get("attack_path_id", ""),
                        "display_name": p.get("display_name", ""),
                        "risk_level": p.get("risk_level", "")
                    }
                    for p in attack_paths[:5]
                ]
            }
        except Exception as e:
            result["attack_paths"] = {"error": str(e), "count": 0}
        
        # Full risk analysis with modifiers
        try:
            risk_analysis = calculate_resource_risk_score(
                resource_id, risk_modifier, explanations
            )
            result["risk_analysis"] = risk_analysis
        except Exception as e:
            result["risk_analysis"] = {"error": str(e)}
        
        # False positive assessment
        fp_indicators = []
        if result["environment"] == "DEV":
            fp_indicators.append("Development environment detected")
        if result.get("vm_state") in ["stopped", "deallocated"]:
            fp_indicators.append(f"VM is {result['vm_state']} - immediate risk reduced")
        if not result["nsg_analysis"].get("has_critical_exposure") and not result["nsg_analysis"].get("has_standard_exposure"):
            fp_indicators.append("No internet exposure detected")
        if result.get("attack_paths", {}).get("count", 0) == 0:
            fp_indicators.append("No attack paths involve this resource")
        
        result["false_positive_assessment"] = {
            "indicators": fp_indicators,
            "has_indicators": len(fp_indicators) > 0,
            "recommendation": "Consider as potential false positive" if len(fp_indicators) >= 2 else "Treat as true positive"
        }
        
        logger.info(f"Resource analysis complete: {resource_name}")
        return result
        
    except Exception as e:
        logger.error(f"Resource analysis failed: {e}")
        return {"resource_id": resource_id, "error": str(e)}


# Updated exports - now includes all attack path analysis and false positive detection
__all__ = [
    # Alert management
    "get_alert_details",
    "get_related_alerts",
    "close_alert",
    "create_exemption",
    # Attack path functions
    "get_attack_paths",
    "get_attack_path_details",
    "get_attack_paths_for_resource", 
    "analyze_attack_path_insights",
    "calculate_resource_risk_score",
    "get_subscription_threat_summary",
    # False positive detection
    "detect_environment",
    "analyze_nsg_exposure",
    "calculate_risk_modifier",
    "generate_impact_explanation",
    # Comprehensive analysis
    "analyze_attack_path",
    "analyze_resource_with_context",
]
