"""
Backward-compatibility shim.

This module's content has been moved to ``src/wazuh/api.py``.
All symbols are re-exported here so existing imports continue to work.
"""
# ruff: noqa: F401
from src.wazuh.api import (
    WazuhAPIError,
    WazuhAPIConnection,
    WazuhAPISyscollector,
)
