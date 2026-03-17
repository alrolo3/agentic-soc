"""Wazuh subpackage — field definitions and REST API client."""

from src.wazuh.fields import (
    WAZUH_DEFAULT_FIELDS,
    WAZUH_FIELD_GROUPS,
    WAZUH_GROUP_DESCRIPTIONS,
    VALID_WAZUH_FIELDS,
    validate_wazuh_filter_fields,
)
from src.wazuh.api import (
    WazuhAPIError,
    WazuhAPIConnection,
    WazuhAPISyscollector,
)

__all__ = [
    "WAZUH_DEFAULT_FIELDS",
    "WAZUH_FIELD_GROUPS",
    "WAZUH_GROUP_DESCRIPTIONS",
    "VALID_WAZUH_FIELDS",
    "validate_wazuh_filter_fields",
    "WazuhAPIError",
    "WazuhAPIConnection",
    "WazuhAPISyscollector",
]
