"""
Azure Tools - Functions for interacting with Azure resources.

This module provides tools for the ContextAgent and NetworkAgent to retrieve
resource metadata, VM power state, NSG rules, and public IP addresses.
"""
import logging
from typing import Any, Dict, List, Optional

from azure.core.exceptions import (
    HttpResponseError,
    ResourceNotFoundError,
)
from azure.mgmt.resourcegraph.models import QueryRequest

from .config import get_azure_config, parse_resource_id

logger = logging.getLogger(__name__)

# In-process cache for subscription metadata lookups (session lifetime)
_subscription_metadata_cache: Dict[str, Dict[str, Any]] = {}


def get_subscription_metadata(subscription_id: str) -> Dict[str, Any]:
    """
    Resolve subscription metadata via Azure Resource Graph.

    Returns:
        Dict with keys: name, tags, lookup_failed.
    """
    if not subscription_id:
        return {"name": "", "tags": {}, "lookup_failed": False}

    sub_id = subscription_id.strip().lower()
    if sub_id in _subscription_metadata_cache:
        return _subscription_metadata_cache[sub_id]

    try:
        config = get_azure_config()
        client = config.resource_graph_client
        safe_sub_id = subscription_id.replace("'", "\\'")
        query = f"""
        resourcecontainers
        | where type =~ "microsoft.resources/subscriptions"
        | where subscriptionId =~ "{safe_sub_id}"
        | project
            subscriptionId,
            name,
            displayName = tostring(properties.displayName),
            tags
        | limit 1
        """
        response = client.resources(QueryRequest(query=query))
        if not response.data:
            metadata = {"name": "", "tags": {}, "lookup_failed": True}
        else:
            row = response.data[0]
            metadata = {
                "name": row.get("displayName") or row.get("name") or "",
                "tags": row.get("tags") if isinstance(row.get("tags"), dict) else {},
                "lookup_failed": False,
            }
        _subscription_metadata_cache[sub_id] = metadata
        return metadata
    except Exception as exc:
        logger.warning("Could not resolve subscription metadata for %s: %s", subscription_id, exc)
        metadata = {"name": "", "tags": {}, "lookup_failed": True}
        _subscription_metadata_cache[sub_id] = metadata
        return metadata


def _legacy_get_subscription_name_unused(subscription_id: str) -> str:
    """
    Resolve a subscription GUID to its display name via the Azure Subscriptions API.

    Results are cached in-process for the lifetime of the session — subscription
    names never change during a run.

    Returns empty string on failure so callers can handle gracefully.
    """
    if not subscription_id:
        return ""

    sub_id = subscription_id.strip().lower()
    if sub_id in _subscription_name_cache:
        return _subscription_name_cache[sub_id]

    try:
        from azure.mgmt.resource.subscriptions import SubscriptionClient
        config = get_azure_config()
        client = SubscriptionClient(config.credential)
        sub = client.subscriptions.get(subscription_id)
        name = sub.display_name or ""
        _subscription_name_cache[sub_id] = name
        logger.debug("Resolved subscription %s → %s", subscription_id, name)
        return name
    except Exception as exc:
        logger.warning("Could not resolve subscription name for %s: %s", subscription_id, exc)
        _subscription_name_cache[sub_id] = ""
        return ""


def get_subscription_name(subscription_id: str) -> str:
    """
    Resolve a subscription GUID to its display name.

    This definition intentionally overrides the legacy implementation above so
    callers use the ARG-backed subscription metadata cache.
    """
    return str(get_subscription_metadata(subscription_id).get("name") or "")


_RESOURCE_API_VERSIONS = (
    "2024-03-01",
    "2024-01-01",
    "2023-01-01",
)


def get_resource_details(resource_id: str) -> Dict[str, Any]:
    """
    Fetch resource metadata from Azure Resource Manager.

    Args:
        resource_id: Full Azure resource ID
            Example: /subscriptions/{sub}/resourceGroups/{rg}/providers/
                     Microsoft.Compute/virtualMachines/{name}

    Returns:
        Dictionary containing:
        - name: Resource name
        - type: Resource type
        - location: Azure region
        - resource_group: Resource group name
        - tags: Dictionary of resource tags
        - properties: Resource-specific properties
        - id: Full resource ID

    Raises:
        ResourceNotFoundError: If the resource does not exist
        HttpResponseError: If the API call fails
    """
    parsed = parse_resource_id(resource_id)
    config = get_azure_config(parsed.get("subscription_id"))
    client = config.resource_client

    try:
        logger.info(f"Fetching resource details for: {resource_id}")

        resource = None
        last_error: Optional[HttpResponseError] = None
        for api_version in _RESOURCE_API_VERSIONS:
            try:
                resource = client.resources.get_by_id(
                    resource_id=resource_id,
                    api_version=api_version,
                )
                break
            except HttpResponseError as exc:
                last_error = exc
                message = str(getattr(exc, "message", exc))
                if (
                    "NoRegisteredProviderFound" in message
                    or "InvalidApiVersionParameter" in message
                ):
                    logger.info(
                        "Retrying resource details for %s with fallback API version after %s",
                        resource_id,
                        api_version,
                    )
                    continue
                raise

        if resource is None:
            if last_error is not None:
                raise last_error
            raise HttpResponseError(message="Unable to retrieve resource details")

        result = {
            "id": resource.id,
            "name": resource.name,
            "type": resource.type,
            "location": resource.location,
            "resource_group": parsed.get(
                "resource_group", ""
            ),
            "tags": resource.tags or {},
            "properties": resource.properties or {},
        }

        logger.info(f"Successfully retrieved resource: {resource.name}")
        return result

    except ResourceNotFoundError:
        logger.error(f"Resource not found: {resource_id}")
        raise
    except HttpResponseError as e:
        logger.error(f"Azure API error: {e.message}")
        raise


def get_vm_power_state(resource_id: str) -> str:
    """
    Get the power state of an Azure Virtual Machine.

    Args:
        resource_id: Full Azure resource ID for the VM
            Example: /subscriptions/{sub}/resourceGroups/{rg}/providers/
                     Microsoft.Compute/virtualMachines/{name}

    Returns:
        Power state string: 'running', 'stopped', 'deallocated', 'starting',
        'stopping', 'unknown'

    Raises:
        ResourceNotFoundError: If the VM does not exist
        HttpResponseError: If the API call fails
    """
    parsed = parse_resource_id(resource_id)
    config = get_azure_config(parsed.get("subscription_id"))
    client = config.compute_client

    try:
        # Parse resource ID to get resource group and VM name
        resource_group = parsed.get("resource_group")
        vm_name = parsed.get("resource_name")

        if not resource_group or not vm_name:
            logger.error(f"Invalid VM resource ID format: {resource_id}")
            return "unknown"

        logger.info(f"Fetching power state for VM: {vm_name}")

        # Get instance view which contains power state
        instance_view = client.virtual_machines.instance_view(
            resource_group_name=resource_group,
            vm_name=vm_name
        )

        # Parse power state from statuses
        power_state = "unknown"
        if instance_view.statuses:
            for status in instance_view.statuses:
                if status.code and status.code.startswith("PowerState/"):
                    power_state = status.code.replace("PowerState/", "")
                    break

        logger.info(f"VM {vm_name} power state: {power_state}")
        return power_state

    except ResourceNotFoundError:
        logger.error(f"VM not found: {resource_id}")
        raise
    except HttpResponseError as e:
        logger.error(f"Azure API error: {e.message}")
        raise


def get_nsg_rules(resource_id: str) -> List[Dict[str, Any]]:
    """
    Fetch Network Security Group rules for a resource.

    If resource_id is an NSG, returns its rules directly.
    If resource_id is a VM or NIC, finds associated NSG and returns its rules.

    Args:
        resource_id: Full Azure resource ID for NSG, VM, or NIC

    Returns:
        List of security rules, each containing:
        - name: Rule name
        - direction: 'Inbound' or 'Outbound'
        - priority: Rule priority (lower = higher priority)
        - access: 'Allow' or 'Deny'
        - protocol: 'Tcp', 'Udp', 'Icmp', or '*'
        - source_address_prefix: Source CIDR or tag
        - destination_address_prefix: Destination CIDR or tag
        - source_port_range: Source port or range
        - destination_port_range: Destination port or range

    Raises:
        ResourceNotFoundError: If the resource does not exist
        HttpResponseError: If the API call fails
    """
    parsed = parse_resource_id(resource_id)
    config = get_azure_config(parsed.get("subscription_id"))
    client = config.network_client

    try:
        resource_group = parsed.get("resource_group")
        resource_type = parsed.get("resource_type", "").lower()
        resource_name = parsed.get("resource_name")

        if not resource_group or not resource_name:
            logger.error(f"Invalid resource ID format: {resource_id}")
            return []

        nsg_name: Optional[str] = None
        nsg_resource_group: Optional[str] = None

        # Determine NSG based on resource type
        if resource_type == "networksecuritygroups":
            nsg_name = resource_name
            nsg_resource_group = resource_group
        elif resource_type == "virtualmachines":
            # Find NICs attached to VM and get their NSGs
            nsg_info = _get_nsg_from_vm(
                client, resource_group, resource_name, parsed.get("subscription_id")
            )
            if nsg_info:
                nsg_name, nsg_resource_group = nsg_info
        elif resource_type == "networkinterfaces":
            nsg_info = _get_nsg_from_nic(
                client, resource_group, resource_name
            )
            if nsg_info:
                nsg_name, nsg_resource_group = nsg_info

        if not nsg_name or not nsg_resource_group:
            logger.warning(f"No NSG found for resource: {resource_id}")
            return []

        logger.info(f"Fetching NSG rules for: {nsg_name}")

        # Get the NSG
        nsg = client.network_security_groups.get(
            resource_group_name=nsg_resource_group,
            network_security_group_name=nsg_name
        )

        # Combine default and custom rules
        rules = []

        if nsg.security_rules:
            for rule in nsg.security_rules:
                rules.append(_format_nsg_rule(rule))

        if nsg.default_security_rules:
            for rule in nsg.default_security_rules:
                formatted = _format_nsg_rule(rule)
                formatted["is_default"] = True
                rules.append(formatted)

        # Sort by direction and priority
        rules.sort(key=lambda r: (r["direction"], r["priority"]))

        logger.info(f"Found {len(rules)} NSG rules")
        return rules

    except ResourceNotFoundError:
        logger.error(f"Resource not found: {resource_id}")
        raise
    except HttpResponseError as e:
        logger.error(f"Azure API error: {e.message}")
        raise


def _get_nsg_from_vm(
    client: Any, resource_group: str, vm_name: str, subscription_id: Optional[str]
) -> Optional[tuple]:
    """Get NSG from a VM's primary NIC."""
    try:
        compute_config = get_azure_config(subscription_id)
        compute_client = compute_config.compute_client

        vm = compute_client.virtual_machines.get(
            resource_group_name=resource_group,
            vm_name=vm_name
        )

        if vm.network_profile and vm.network_profile.network_interfaces:
            # Get primary NIC
            for nic_ref in vm.network_profile.network_interfaces:
                nic_parsed = parse_resource_id(nic_ref.id)
                nic_rg = nic_parsed.get("resource_group")
                nic_name = nic_parsed.get("resource_name")
                if nic_rg and nic_name:
                    nsg_info = _get_nsg_from_nic(client, nic_rg, nic_name)
                    if nsg_info:
                        return nsg_info
    except Exception as e:
        logger.warning(f"Error getting NSG from VM: {e}")

    return None


def _get_nsg_from_nic(
    client: Any, resource_group: str, nic_name: str
) -> Optional[tuple]:
    """Get NSG directly attached to a NIC."""
    try:
        nic = client.network_interfaces.get(
            resource_group_name=resource_group,
            network_interface_name=nic_name
        )

        if nic.network_security_group:
            nsg_parsed = parse_resource_id(nic.network_security_group.id)
            return (
                nsg_parsed.get("resource_name"),
                nsg_parsed.get("resource_group")
            )
    except Exception as e:
        logger.warning(f"Error getting NSG from NIC: {e}")

    return None


def _format_nsg_rule(rule: Any) -> Dict[str, Any]:
    """Format an NSG rule into a dictionary."""
    return {
        "name": rule.name,
        "direction": rule.direction,
        "priority": rule.priority,
        "access": rule.access,
        "protocol": rule.protocol,
        "source_address_prefix": rule.source_address_prefix or "",
        "source_address_prefixes": rule.source_address_prefixes or [],
        "destination_address_prefix": rule.destination_address_prefix or "",
        "destination_address_prefixes": (
            rule.destination_address_prefixes or []
        ),
        "source_port_range": rule.source_port_range or "",
        "source_port_ranges": rule.source_port_ranges or [],
        "destination_port_range": rule.destination_port_range or "",
        "destination_port_ranges": rule.destination_port_ranges or [],
        "is_default": False,
    }


def get_public_ips(resource_id: str) -> List[str]:
    """
    Get public IP addresses associated with a resource.

    Supports VMs and NICs. For VMs, retrieves IPs from all attached NICs.

    Args:
        resource_id: Full Azure resource ID for VM or NIC

    Returns:
        List of public IP addresses (IPv4)

    Raises:
        ResourceNotFoundError: If the resource does not exist
        HttpResponseError: If the API call fails
    """
    parsed = parse_resource_id(resource_id)
    config = get_azure_config(parsed.get("subscription_id"))
    network_client = config.network_client

    try:
        resource_group = parsed.get("resource_group")
        resource_type = parsed.get("resource_type", "").lower()
        resource_name = parsed.get("resource_name")

        if not resource_group or not resource_name:
            logger.error(f"Invalid resource ID format: {resource_id}")
            return []

        nic_ids: List[str] = []

        if resource_type == "virtualmachines":
            # Get all NICs attached to the VM
            compute_client = config.compute_client
            vm = compute_client.virtual_machines.get(
                resource_group_name=resource_group,
                vm_name=resource_name
            )

            if vm.network_profile and vm.network_profile.network_interfaces:
                nic_ids = [
                    nic.id for nic in vm.network_profile.network_interfaces
                ]
        elif resource_type == "networkinterfaces":
            nic_ids = [resource_id]

        if not nic_ids:
            logger.warning(f"No NICs found for resource: {resource_id}")
            return []

        public_ips: List[str] = []

        for nic_id in nic_ids:
            nic_parsed = parse_resource_id(nic_id)
            nic_rg = nic_parsed.get("resource_group")
            nic_name = nic_parsed.get("resource_name")

            if not nic_rg or not nic_name:
                continue

            nic = network_client.network_interfaces.get(
                resource_group_name=nic_rg,
                network_interface_name=nic_name
            )

            # Check each IP configuration for public IPs
            if nic.ip_configurations:
                for ip_config in nic.ip_configurations:
                    if ip_config.public_ip_address:
                        pip_id = ip_config.public_ip_address.id
                        pip_parsed = parse_resource_id(pip_id)
                        pip_rg = pip_parsed.get("resource_group")
                        pip_name = pip_parsed.get("resource_name")

                        if pip_rg and pip_name:
                            pip = network_client.public_ip_addresses.get(
                                resource_group_name=pip_rg,
                                public_ip_address_name=pip_name
                            )
                            if pip.ip_address:
                                public_ips.append(pip.ip_address)

        logger.info(f"Found {len(public_ips)} public IPs")
        return public_ips

    except ResourceNotFoundError:
        logger.error(f"Resource not found: {resource_id}")
        raise
    except HttpResponseError as e:
        logger.error(f"Azure API error: {e.message}")
        raise


# Phase 2: Enhanced Context Intelligence Functions

def get_resource_attack_surface(resource_id: str) -> Dict[str, Any]:
    """
    Analyze resource's complete attack surface including attack paths, NSG rules, and public exposure.
    
    Args:
        resource_id: Full Azure resource ID
        
    Returns:
        Dictionary containing comprehensive attack surface analysis:
        - basic_info: Standard resource metadata
        - attack_paths: List of attack paths involving this resource
        - network_exposure: NSG rules and public IP analysis
        - risk_assessment: Calculated risk scores and factors
        - recommendations: Suggested security improvements
        
    Raises:
        ResourceNotFoundError: If the resource does not exist
        HttpResponseError: If the API call fails
    """
    from .defender import get_attack_paths_for_resource, analyze_attack_path_insights
    
    try:
        logger.info(f"Analyzing complete attack surface for: {resource_id}")
        
        # Get basic resource information
        resource_details = get_resource_details(resource_id)
        
        # Analyze attack paths involving this resource
        attack_paths = get_attack_paths_for_resource(resource_id)
        
        # Get network exposure information
        network_exposure = {
            "nsg_rules": [],
            "public_ips": [],
            "internet_exposed": False
        }
        
        # For VMs, get detailed network analysis
        if "virtualmachines" in resource_id.lower():
            try:
                vm_state = get_vm_power_state(resource_id)
                nsg_rules = get_nsg_rules(resource_id)
                public_ips = get_public_ips(resource_id)
                
                network_exposure = {
                    "vm_state": vm_state,
                    "nsg_rules": nsg_rules,
                    "public_ips": public_ips,
                    "internet_exposed": len(public_ips) > 0
                }
            except Exception as e:
                logger.warning(f"Could not get VM network details: {e}")
        
        # Analyze attack path insights
        attack_surface_risks = []
        max_cvss_score = 0.0
        primary_attack_vector = "Unknown"
        internet_exposure_count = 0
        
        for path in attack_paths:
            # Get detailed path information for analysis
            try:
                from .defender import get_attack_path_details
                path_details = get_attack_path_details(path.get('attack_path_id', ''))
                if path_details:
                    insights_analysis = analyze_attack_path_insights(path_details)
                    attack_surface_risks.append({
                        "attack_path_id": path.get('attack_path_id', ''),
                        "display_name": path.get('display_name', ''),
                        "risk_level": path.get('risk_level', ''),
                        "internet_exposed": insights_analysis.get('internet_exposed', False),
                        "has_vulnerabilities": insights_analysis.get('has_vulnerabilities', False),
                        "max_cvss_score": insights_analysis.get('max_cvss_score', 0.0),
                        "attack_vector": insights_analysis.get('primary_attack_vector', 'Unknown')
                    })
                    
                    # Track highest risks
                    max_cvss_score = max(max_cvss_score, insights_analysis.get('max_cvss_score', 0.0))
                    if insights_analysis.get('primary_attack_vector') == 'Network':
                        primary_attack_vector = 'Network'
                    elif insights_analysis.get('primary_attack_vector') == 'Adjacent' and primary_attack_vector != 'Network':
                        primary_attack_vector = 'Adjacent'
                    elif insights_analysis.get('primary_attack_vector') == 'Local' and primary_attack_vector not in ['Network', 'Adjacent']:
                        primary_attack_vector = 'Local'
                    if insights_analysis.get('internet_exposed', False):
                        internet_exposure_count += 1
                        
            except Exception as e:
                logger.warning(f"Could not analyze attack path {path.get('attack_path_id', '')}: {e}")
        
        # Calculate overall risk assessment
        risk_assessment = {
            "overall_risk_level": "Low",
            "risk_factors": [],
            "risk_score": 0.0,
            "attack_path_count": len(attack_paths),
            "high_risk_paths": len([p for p in attack_paths if p.get('risk_level') == 'High']),
            "internet_exposure_paths": internet_exposure_count,
            "max_cvss_score": max_cvss_score,
            "primary_attack_vector": primary_attack_vector
        }
        
        # Determine overall risk level
        if len(attack_paths) > 0:
            risk_assessment["risk_factors"].append("Involved in active attack paths")
            risk_assessment["risk_score"] += len(attack_paths) * 10
            
        if any(p.get('risk_level') == 'High' for p in attack_paths):
            risk_assessment["overall_risk_level"] = "High"
            risk_assessment["risk_factors"].append("Involved in high-risk attack paths")
            risk_assessment["risk_score"] += 30
            
        if network_exposure.get("internet_exposed", False):
            risk_assessment["risk_factors"].append("Internet exposed")
            risk_assessment["risk_score"] += 20
            
        if max_cvss_score >= 7.0:
            risk_assessment["risk_factors"].append("High severity vulnerabilities")
            risk_assessment["risk_score"] += 25
            if primary_attack_vector == "Network":
                risk_assessment["risk_factors"].append("Network-reachable vulnerability path")
                risk_assessment["risk_score"] += 5
        
        # Determine final risk level
        if risk_assessment["risk_score"] >= 50:
            risk_assessment["overall_risk_level"] = "Critical"
        elif risk_assessment["risk_score"] >= 30:
            risk_assessment["overall_risk_level"] = "High"
        elif risk_assessment["risk_score"] >= 15:
            risk_assessment["overall_risk_level"] = "Medium"
        
        # Generate recommendations
        recommendations = []
        if network_exposure.get("internet_exposed", False):
            recommendations.append("Consider restricting internet access if not required")
        if len(attack_paths) > 0:
            recommendations.append("Review and remediate active attack paths")
        if max_cvss_score >= 7.0:
            recommendations.append("Prioritize patching high-severity vulnerabilities")
        if risk_assessment["overall_risk_level"] in ["High", "Critical"]:
            recommendations.append("Immediate security review recommended")
        
        result = {
            "basic_info": resource_details,
            "attack_paths": attack_paths,
            "attack_surface_risks": attack_surface_risks,
            "network_exposure": network_exposure,
            "risk_assessment": risk_assessment,
            "recommendations": recommendations,
            "analysis_summary": {
                "resource_name": resource_details.get("name", ""),
                "resource_type": resource_details.get("type", ""),
                "overall_risk": risk_assessment["overall_risk_level"],
                "attack_path_involvement": f"{len(attack_paths)} active paths",
                "internet_exposure": "Yes" if network_exposure.get("internet_exposed", False) else "No",
                "vulnerability_score": max_cvss_score,
                "attack_vector": primary_attack_vector
            }
        }
        
        logger.info(f"Attack surface analysis complete: {risk_assessment['overall_risk_level']} risk, {len(attack_paths)} attack paths")
        return result
        
    except Exception as e:
        logger.error(f"Failed to analyze attack surface for {resource_id}: {e}")
        raise


def get_subscription_threat_landscape(subscription_id: Optional[str] = None) -> Dict[str, Any]:
    """
    Get comprehensive threat overview for a subscription.
    
    Args:
        subscription_id: Optional subscription ID, uses configured subscription if not provided
        
    Returns:
        Dictionary containing subscription threat landscape:
        - subscription_info: Basic subscription information
        - attack_path_summary: Summary of all attack paths
        - risk_distribution: Breakdown of risks by level
        - top_threats: Highest priority attack paths
        - affected_resources: Resources involved in attack paths
        - threat_trends: Analysis of threat patterns
        
    Raises:
        HttpResponseError: If the API call fails
    """
    from .defender import get_attack_paths
    
    config = get_azure_config()
    target_subscription = subscription_id or config.subscription_id
    
    try:
        logger.info(f"Analyzing threat landscape for subscription: {target_subscription}")
        
        # Get all attack paths (across all subscriptions, then filter)
        all_attack_paths = get_attack_paths()
        
        # Filter paths for target subscription
        subscription_paths = [
            path for path in all_attack_paths 
            if target_subscription in path.get("id", "")
        ]
        
        # Analyze risk distribution
        risk_distribution = {
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0,
            "Unknown": 0
        }
        
        # Collect affected resources and threat patterns
        affected_resources = set()
        threat_patterns = {}
        attack_types = {}
        
        for path in subscription_paths:
            risk_level = path.get("risk_level", "Unknown")
            risk_distribution[risk_level] = risk_distribution.get(risk_level, 0) + 1
            
            # Extract affected resources from attack path
            for resource in path.get("entities", []):
                if isinstance(resource, dict) and "entityIdentifiers" in resource:
                    azure_resource_id = resource["entityIdentifiers"].get("azureResourceId", "")
                    if azure_resource_id and target_subscription in azure_resource_id:
                        affected_resources.add(azure_resource_id)
            
            # Analyze threat patterns
            risk_factors = path.get("risk_factors", [])
            for factor in risk_factors:
                threat_patterns[factor] = threat_patterns.get(factor, 0) + 1
            
            # Categorize attack types
            attack_story = path.get("attack_story", "")
            if "internet" in attack_story.lower():
                attack_types["Internet-based"] = attack_types.get("Internet-based", 0) + 1
            if "vulnerabilit" in attack_story.lower():
                attack_types["Vulnerability exploitation"] = attack_types.get("Vulnerability exploitation", 0) + 1
            if "lateral movement" in attack_story.lower():
                attack_types["Lateral movement"] = attack_types.get("Lateral movement", 0) + 1
        
        # Get top threats (High and Critical risk paths)
        top_threats = [
            {
                "attack_path_id": path.get("attack_path_id", ""),
                "display_name": path.get("display_name", ""),
                "risk_level": path.get("risk_level", ""),
                "attack_story": path.get("attack_story", ""),
                "risk_factors": path.get("risk_factors", [])
            }
            for path in subscription_paths 
            if path.get("risk_level") in ["High", "Critical"]
        ]
        
        # Sort top threats by risk level
        top_threats.sort(key=lambda x: 0 if x["risk_level"] == "Critical" else 1)
        
        # Calculate threat score for subscription
        threat_score = (
            risk_distribution.get("Critical", 0) * 100 +
            risk_distribution.get("High", 0) * 50 +
            risk_distribution.get("Medium", 0) * 20 +
            risk_distribution.get("Low", 0) * 5
        )
        
        # Determine overall threat level
        total_paths = len(subscription_paths)
        if risk_distribution.get("Critical", 0) > 0:
            overall_threat_level = "Critical"
        elif risk_distribution.get("High", 0) > 5:
            overall_threat_level = "High"
        elif total_paths > 10:
            overall_threat_level = "Medium"
        else:
            overall_threat_level = "Low"
        
        result = {
            "subscription_info": {
                "subscription_id": target_subscription,
                "total_attack_paths": total_paths,
                "overall_threat_level": overall_threat_level,
                "threat_score": threat_score
            },
            "attack_path_summary": {
                "total_paths": total_paths,
                "risk_distribution": risk_distribution,
                "top_risk_factors": sorted(threat_patterns.items(), key=lambda x: x[1], reverse=True)[:5]
            },
            "risk_distribution": risk_distribution,
            "top_threats": top_threats[:10],  # Top 10 threats
            "affected_resources": {
                "count": len(affected_resources),
                "resources": list(affected_resources)[:20]  # First 20 resources
            },
            "threat_trends": {
                "attack_types": attack_types,
                "common_patterns": threat_patterns,
                "recommendations": []
            }
        }
        
        # Add recommendations based on analysis
        if risk_distribution.get("Critical", 0) > 0:
            result["threat_trends"]["recommendations"].append("Immediate action required for Critical risk paths")
        if risk_distribution.get("High", 0) > 3:
            result["threat_trends"]["recommendations"].append("Multiple high-risk attack paths detected - prioritize remediation")
        if "Internet exposure" in threat_patterns:
            result["threat_trends"]["recommendations"].append("Review internet-exposed resources for necessity")
        if "Vulnerabilities" in threat_patterns:
            result["threat_trends"]["recommendations"].append("Implement comprehensive vulnerability management")
        
        logger.info(f"Threat landscape analysis complete: {total_paths} attack paths, {overall_threat_level} threat level")
        return result
        
    except Exception as e:
        logger.error(f"Failed to analyze threat landscape for subscription {target_subscription}: {e}")
        raise


def analyze_resource_risk_score(resource_id: str) -> Dict[str, Any]:
    """
    Calculate comprehensive risk score based on attack paths, vulnerabilities, and exposure.
    
    Args:
        resource_id: Full Azure resource ID
        
    Returns:
        Dictionary containing detailed risk analysis:
        - risk_score: Numerical risk score (0-100)
        - risk_level: Categorical risk level
        - contributing_factors: Detailed breakdown of risk factors
        - attack_path_analysis: Attack path specific risks
        - vulnerability_analysis: Vulnerability specific risks
        - exposure_analysis: Network exposure risks
        - recommendations: Prioritized remediation actions
        
    Raises:
        ResourceNotFoundError: If the resource does not exist
        HttpResponseError: If the API call fails
    """
    try:
        logger.info(f"Calculating comprehensive risk score for: {resource_id}")
        
        # Get complete attack surface analysis
        attack_surface = get_resource_attack_surface(resource_id)
        
        # Extract risk components
        attack_paths = attack_surface.get("attack_paths", [])
        network_exposure = attack_surface.get("network_exposure", {})
        attack_surface_risks = attack_surface.get("attack_surface_risks", [])
        
        # Initialize risk scoring components
        risk_components = {
            "attack_path_risk": 0,
            "vulnerability_risk": 0,
            "exposure_risk": 0,
            "configuration_risk": 0
        }
        
        contributing_factors = []
        
        # Attack Path Risk Analysis (0-40 points)
        if attack_paths:
            high_risk_paths = len([p for p in attack_paths if p.get('risk_level') == 'High'])
            medium_risk_paths = len([p for p in attack_paths if p.get('risk_level') == 'Medium'])
            
            attack_path_score = min(40, high_risk_paths * 15 + medium_risk_paths * 5 + len(attack_paths) * 2)
            risk_components["attack_path_risk"] = attack_path_score
            
            contributing_factors.append({
                "category": "Attack Paths",
                "score": attack_path_score,
                "details": f"{len(attack_paths)} active attack paths ({high_risk_paths} high-risk)",
                "severity": "High" if high_risk_paths > 0 else "Medium" if medium_risk_paths > 0 else "Low"
            })
        
        # Vulnerability Risk Analysis (0-30 points)
        max_cvss = max([risk.get('max_cvss_score', 0) for risk in attack_surface_risks] + [0])
        dominant_attack_vector = "Unknown"
        for risk in attack_surface_risks:
            vector = risk.get("attack_vector", "Unknown")
            if vector == "Network":
                dominant_attack_vector = "Network"
                break
            if vector == "Adjacent" and dominant_attack_vector == "Unknown":
                dominant_attack_vector = "Adjacent"
            elif vector == "Local" and dominant_attack_vector == "Unknown":
                dominant_attack_vector = "Local"
        if max_cvss > 0:
            # CVSS 9.0-10.0 = 30 points, 7.0-8.9 = 20 points, 4.0-6.9 = 10 points, <4.0 = 5 points
            if max_cvss >= 9.0:
                vuln_score = 30
            elif max_cvss >= 7.0:
                vuln_score = 20
            elif max_cvss >= 4.0:
                vuln_score = 10
            else:
                vuln_score = 5

            if dominant_attack_vector == "Network":
                vuln_score = min(30, vuln_score + 5)
            elif dominant_attack_vector == "Local":
                vuln_score = max(0, vuln_score - 5)
                
            risk_components["vulnerability_risk"] = vuln_score
            contributing_factors.append({
                "category": "Vulnerabilities",
                "score": vuln_score,
                "details": f"Maximum CVSS score: {max_cvss}, Attack Vector: {dominant_attack_vector}",
                "severity": "Critical" if max_cvss >= 9.0 else "High" if max_cvss >= 7.0 else "Medium"
            })
        
        # Exposure Risk Analysis (0-20 points)
        exposure_score = 0
        if network_exposure.get("internet_exposed", False):
            exposure_score += 15
            contributing_factors.append({
                "category": "Internet Exposure",
                "score": 15,
                "details": "Resource has public internet access",
                "severity": "High"
            })
        
        # Check for overly permissive NSG rules
        nsg_rules = network_exposure.get("nsg_rules", [])
        risky_rules = [
            rule for rule in nsg_rules 
            if (rule.get("source_address_prefix") == "*" or rule.get("source_address_prefix") == "0.0.0.0/0") 
            and rule.get("access") == "Allow"
            and rule.get("direction") == "Inbound"
        ]
        
        if risky_rules:
            exposure_score += min(5, len(risky_rules) * 2)
            contributing_factors.append({
                "category": "Network Configuration",
                "score": min(5, len(risky_rules) * 2),
                "details": f"{len(risky_rules)} overly permissive inbound rules",
                "severity": "Medium"
            })
        
        risk_components["exposure_risk"] = exposure_score
        
        # Configuration Risk Analysis (0-10 points)
        config_score = 0
        vm_state = network_exposure.get("vm_state")
        if vm_state == "running":
            config_score += 2  # Running VMs have slightly higher risk than stopped ones
        
        resource_details = attack_surface.get("basic_info", {})
        if not resource_details.get("tags", {}):
            config_score += 1  # Untagged resources indicate poor governance
        
        risk_components["configuration_risk"] = config_score
        
        if config_score > 0:
            contributing_factors.append({
                "category": "Configuration",
                "score": config_score,
                "details": "Suboptimal security configuration detected",
                "severity": "Low"
            })
        
        # Calculate final risk score
        total_risk_score = sum(risk_components.values())
        
        # Determine risk level
        if total_risk_score >= 70:
            risk_level = "Critical"
        elif total_risk_score >= 50:
            risk_level = "High"
        elif total_risk_score >= 25:
            risk_level = "Medium"
        else:
            risk_level = "Low"
        
        # Generate prioritized recommendations
        recommendations = []
        
        # Sort contributing factors by score (highest first)
        sorted_factors = sorted(contributing_factors, key=lambda x: x["score"], reverse=True)
        
        for factor in sorted_factors:
            if factor["category"] == "Attack Paths":
                recommendations.append({
                    "priority": 1,
                    "action": "Review and remediate active attack paths",
                    "rationale": f"Resource involved in {len(attack_paths)} attack paths"
                })
            elif factor["category"] == "Vulnerabilities":
                recommendations.append({
                    "priority": 1,
                    "action": "Apply security patches immediately",
                    "rationale": f"High-severity vulnerabilities detected (CVSS: {max_cvss})"
                })
            elif factor["category"] == "Internet Exposure":
                recommendations.append({
                    "priority": 2,
                    "action": "Review necessity of internet exposure",
                    "rationale": "Resource accessible from internet"
                })
            elif factor["category"] == "Network Configuration":
                recommendations.append({
                    "priority": 2,
                    "action": "Tighten NSG rules",
                    "rationale": "Overly permissive network rules detected"
                })
        
        # Add general recommendations
        if total_risk_score >= 50:
            recommendations.insert(0, {
                "priority": 1,
                "action": "Immediate security review required",
                "rationale": f"High overall risk score ({total_risk_score})"
            })
        
        result = {
            "risk_score": total_risk_score,
            "risk_level": risk_level,
            "risk_components": risk_components,
            "contributing_factors": contributing_factors,
            "attack_path_analysis": {
                "total_paths": len(attack_paths),
                "high_risk_paths": len([p for p in attack_paths if p.get('risk_level') == 'High']),
                "paths_with_vulnerabilities": len([r for r in attack_surface_risks if r.get('has_vulnerabilities')]),
                "paths_with_internet_exposure": len([r for r in attack_surface_risks if r.get('internet_exposed')])
            },
            "vulnerability_analysis": {
                "max_cvss_score": max_cvss,
                "attack_vector": dominant_attack_vector,
                "has_critical_vulns": max_cvss >= 9.0,
                "has_high_vulns": max_cvss >= 7.0
            },
            "exposure_analysis": {
                "internet_exposed": network_exposure.get("internet_exposed", False),
                "public_ip_count": len(network_exposure.get("public_ips", [])),
                "risky_nsg_rules": len(risky_rules) if risky_rules else 0
            },
            "recommendations": recommendations[:5]  # Top 5 recommendations
        }
        
        logger.info(f"Risk analysis complete: Score {total_risk_score}/100, Level {risk_level}")
        return result
        
    except Exception as e:
        logger.error(f"Failed to analyze risk score for {resource_id}: {e}")
        raise


# Updated exports - now includes Enhanced Context Intelligence functions
__all__ = [
    "get_resource_details",
    "get_vm_power_state", 
    "get_nsg_rules",
    "get_public_ips",
    "get_resource_attack_surface",
    "get_subscription_threat_landscape",
    "analyze_resource_risk_score",
]
