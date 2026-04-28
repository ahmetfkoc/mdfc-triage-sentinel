"""
Azure Configuration - Centralized Azure credentials and client management.

This module provides a singleton pattern for Azure management clients,
using DefaultAzureCredential for flexible authentication across environments.
"""
import logging
import os
from pathlib import Path
from typing import Optional

from azure.identity import DefaultAzureCredential
from azure.mgmt.compute import ComputeManagementClient
from azure.mgmt.network import NetworkManagementClient
from azure.mgmt.resource import ResourceManagementClient
from azure.mgmt.security import SecurityCenter
from azure.mgmt.resourcegraph import ResourceGraphClient

from dotenv import load_dotenv

# Load environment variables
load_dotenv()

logger = logging.getLogger(__name__)


def _configure_azure_cli_runtime() -> None:
    """
    Normalize Azure CLI runtime settings before credentials are created.

    A repo-local AZURE_CONFIG_DIR avoids permission/locking issues with the
    shared user profile Azure CLI session on Windows.
    """
    azure_config_dir = os.getenv("AZURE_CONFIG_DIR", "").strip()
    if not azure_config_dir:
        return

    resolved = Path(azure_config_dir).expanduser()
    if not resolved.is_absolute():
        resolved = Path.cwd() / resolved

    os.environ["AZURE_CONFIG_DIR"] = str(resolved)

    if not resolved.exists():
        logger.warning(
            "AZURE_CONFIG_DIR is set but does not exist yet: %s",
            resolved,
        )


_configure_azure_cli_runtime()


class AzureConfig:
    """
    Centralized Azure configuration and client management.

    Uses a per-subscription cache to reuse authenticated clients across tool calls.
    Authentication is handled by DefaultAzureCredential which supports:
    - Azure CLI (local development)
    - Environment variables (CI/CD)
    - Managed Identity (Azure-hosted)
    """

    _instances: dict[str, "AzureConfig"] = {}
    _credential: Optional[DefaultAzureCredential] = None

    def __init__(self, subscription_id: Optional[str] = None) -> None:
        self._subscription_id = subscription_id
        self._compute_client: Optional[ComputeManagementClient] = None
        self._network_client: Optional[NetworkManagementClient] = None
        self._resource_client: Optional[ResourceManagementClient] = None
        self._security_client: Optional[SecurityCenter] = None
        self._resource_graph_client: Optional[ResourceGraphClient] = None

    @classmethod
    def get_instance(cls, subscription_id: Optional[str] = None) -> "AzureConfig":
        """Get or create a config instance for a subscription."""
        key = subscription_id or "default"
        if key not in cls._instances:
            cls._instances[key] = cls(subscription_id)
        return cls._instances[key]

    @property
    def subscription_id(self) -> str:
        """Get Azure subscription ID from environment."""
        if self._subscription_id:
            return self._subscription_id
        sub_id = os.getenv("AZURE_SUBSCRIPTION_ID")
        if not sub_id:
            raise ValueError(
                "AZURE_SUBSCRIPTION_ID environment variable is required. "
                "Please set it in your .env file."
            )
        return sub_id

    @property
    def credential(self) -> DefaultAzureCredential:
        """Get or create Azure credential."""
        if self._credential is None:
            logger.info("Initializing Azure DefaultAzureCredential")
            self._credential = DefaultAzureCredential()
        return self._credential

    @property
    def compute_client(self) -> ComputeManagementClient:
        """Get or create Compute Management Client."""
        if self._compute_client is None:
            logger.info("Initializing ComputeManagementClient")
            self._compute_client = ComputeManagementClient(
                credential=self.credential,
                subscription_id=self.subscription_id
            )
        return self._compute_client

    @property
    def network_client(self) -> NetworkManagementClient:
        """Get or create Network Management Client."""
        if self._network_client is None:
            logger.info("Initializing NetworkManagementClient")
            self._network_client = NetworkManagementClient(
                credential=self.credential,
                subscription_id=self.subscription_id
            )
        return self._network_client

    @property
    def resource_client(self) -> ResourceManagementClient:
        """Get or create Resource Management Client."""
        if self._resource_client is None:
            logger.info("Initializing ResourceManagementClient")
            self._resource_client = ResourceManagementClient(
                credential=self.credential,
                subscription_id=self.subscription_id
            )
        return self._resource_client

    @property
    def security_client(self) -> SecurityCenter:
        """Get or create Security Center Client."""
        if self._security_client is None:
            logger.info("Initializing SecurityCenter client")
            self._security_client = SecurityCenter(
                credential=self.credential,
                subscription_id=self.subscription_id
            )
        return self._security_client

    @property
    def resource_graph_client(self) -> ResourceGraphClient:
        """Get or create Resource Graph Client."""
        if self._resource_graph_client is None:
            logger.info("Initializing ResourceGraphClient")
            self._resource_graph_client = ResourceGraphClient(
                credential=self.credential
            )
        return self._resource_graph_client


def get_azure_config(subscription_id: Optional[str] = None) -> AzureConfig:
    """Get a cached Azure configuration instance for a subscription."""
    return AzureConfig.get_instance(subscription_id)


def parse_resource_id(resource_id: str) -> dict:
    """
    Parse an Azure resource ID into its components.

    Args:
        resource_id: Full Azure resource ID string
            Example: /subscriptions/{sub}/resourceGroups/{rg}/providers/{provider}/{type}/{name}

    Returns:
        Dictionary with parsed components:
        - subscription_id
        - resource_group
        - provider
        - resource_type
        - resource_name
        - full_type (provider/type)
    """
    parts = resource_id.strip("/").split("/")
    result = {}

    for i, part in enumerate(parts):
        if part.lower() == "subscriptions" and i + 1 < len(parts):
            result["subscription_id"] = parts[i + 1]
        elif part.lower() == "resourcegroups" and i + 1 < len(parts):
            result["resource_group"] = parts[i + 1]
        elif part.lower() == "providers" and i + 1 < len(parts):
            result["provider"] = parts[i + 1]
            # Resource type and name come after provider
            if i + 2 < len(parts):
                result["resource_type"] = parts[i + 2]
            if i + 3 < len(parts):
                result["resource_name"] = parts[i + 3]
            # Handle nested resource types (e.g., virtualMachines/extensions)
            if i + 4 < len(parts):
                result["nested_type"] = parts[i + 4]
            if i + 5 < len(parts):
                result["nested_name"] = parts[i + 5]

    if "provider" in result and "resource_type" in result:
        result["full_type"] = f"{result['provider']}/{result['resource_type']}"

    return result
