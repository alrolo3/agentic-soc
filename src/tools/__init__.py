"""Tools subpackage — agent-callable tools for alerts and host investigation."""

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

__all__ = [
    "get_wazuh_connection",
    "get_opensearch_client",
    "get_latest_24h_alerts_wazuh",
    "get_latest_24h_alerts_wazuh_severity_filtered",
    "normalize_wazuh_agent_id",
    "list_available_log_search_fields",
    "search_host_historical_logs",
    "list_available_host_info_categories",
    "search_host_system_details",
]
