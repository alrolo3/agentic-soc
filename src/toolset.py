"""
Backward-compatibility shim.

This module's content has been split into:
  - ``src/models/alerts.py``   — AlertRecord, parse_wazuh_alert, group_alerts_by_host
  - ``src/tools/connections.py`` — get_wazuh_connection, get_opensearch_client
  - ``src/tools/alert_tools.py`` — get_latest_24h_alerts_wazuh*
  - ``src/tools/host_tools.py``  — search_host_*, list_available_*

All symbols are re-exported here so existing imports continue to work.
"""
# ruff: noqa: F401
from src.models.alerts import AlertRecord, parse_wazuh_alert, group_alerts_by_host
from src.tools.connections import get_wazuh_connection, get_opensearch_client
from src.tools.alert_tools import (
    get_latest_24h_alerts_wazuh,
    get_latest_24h_alerts_wazuh_severity_filtered,
)
from src.tools.host_tools import (
    normalize_wazuh_agent_id,
    list_available_log_search_fields,
    search_host_historical_logs,
    list_available_host_info_categories,
    search_host_system_details,
)
