"""
Backward-compatibility shim.

This module's content has been moved to ``src/wazuh/fields.py``.
All symbols are re-exported here so existing imports continue to work.
"""
# ruff: noqa: F401
from src.wazuh.fields import (
    WAZUH_DEFAULT_FIELDS,
    WAZUH_FIELD_GROUPS,
    WAZUH_GROUP_DESCRIPTIONS,
    VALID_WAZUH_FIELDS,
    validate_wazuh_filter_fields,
)
