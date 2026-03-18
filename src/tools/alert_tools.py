"""
Agent tools for querying Wazuh alert data from OpenSearch.

Provides:

* :func:`get_latest_24h_alerts_wazuh` — fetch the most recent 24 h of alerts.
* :func:`get_latest_24h_alerts_wazuh_severity_filtered` — same, filtered by
  minimum severity level.
"""
from typing import Any

from agents import function_tool

from src.tools.connections import get_opensearch_client


def get_latest_24h_alerts_wazuh() -> 'list[dict[str, Any]]':
    """Return the latest 24 h of Wazuh alerts as :class:`AlertRecord` objects."""

    client = get_opensearch_client()

    query = {
        "size": 1000,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "must": [
                    {
                        "range": {
                            "timestamp": {
                                "gte": "2026-03-12T00:00:00.000",
                                "lte": "2026-03-15T23:30:00.000"
                            }
                        }
                    },
                    # {
                    #     "term": {
                    #         "agent.name": "wazuh-manager"
                    #     }
                    # },
                ],
                "must_not": [
                    {"term": {"location": "sca"}},
                    {"term": {"location": "wazuh-monitord"}},
                    {"term": {"location": "netstat listening ports"}},
                    {"term": {"location": "wazuh-agent"}},
                    {"term": {"location": r"active-response\active-responses.log"}},
                    {"term": {"location": "wazuh-remoted"}},
                    {"term": {"location": "vulnerability-detector"}},
                ],
            }
        },
    }

    response = client.search(index="wazuh-alerts-4.x-*", body=query)

    return response["hits"]["hits"]


@function_tool(strict_mode=False)
def get_latest_24h_alerts_wazuh_severity_filtered(severity: int = 0) -> str:
    """
    Returns Wazuh alerts from the last 24h filtered by severity.

    Args:
        severity (int, optional): Severity corresponds to Wazuh rule.level. (default: 0)

    Example: severity=10 will return alerts with level >=10.
    """

    client = get_opensearch_client()

    query = {
        "size": 100,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "filter": [
                    {
                        "range": {
                            "timestamp": {
                                "gte": "now-24h",
                                "lte": "now",
                            }
                        }
                    },
                    {
                        "range": {
                            "rule.level": {
                                "gte": severity,
                            }
                        }
                    },
                ]
            }
        },
    }

    response = client.search(index="wazuh-alerts-4.x-*", body=query)
    return response["hits"]["hits"]
