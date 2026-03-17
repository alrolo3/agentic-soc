"""
Agent tools for querying Wazuh alert data from OpenSearch.

Provides:

* :func:`get_latest_24h_alerts_wazuh` — fetch the most recent 24 h of alerts.
* :func:`get_latest_24h_alerts_wazuh_severity_filtered` — same, filtered by
  minimum severity level.
"""

from agents import function_tool

from src.models.alerts import AlertRecord, parse_wazuh_alert
from src.tools.connections import get_opensearch_client


def get_latest_24h_alerts_wazuh() -> list[AlertRecord]:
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
                                "gte": "now-1d/d-2d",
                                "lte": "now-1d/d",
                            }
                        }
                    },
                    {
                        "term": {
                            "agent.name": "wazuh-manager"
                        }
                    },
                ],
                "must_not": [
                    {
                        "term": {
                            "location": "sca"
                        }
                    }
                ],
            }
        },
    }

    response = client.search(index="wazuh-alerts-4.x-*", body=query)
    return [parse_wazuh_alert(hit) for hit in response["hits"]["hits"]]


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
