# agent_tools.py
import ssl

from agents import function_tool
from langchain_core.tools import tool
from opensearchpy import OpenSearch, RequestsHttpConnection
from pydantic import json
import re
from typing import Any, Optional

VALID_FIELD_RE = re.compile(r"^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*$")


@function_tool(strict_mode=False)
def get_latest_24h_alerts_wazuh() -> str:
    """Returns the latest 24h of wazuh alerts."""

    host = '100.114.197.22'
    port = 9200
    auth = ('admin', 'GM24Dcvwql2XmQxcRKkWT1*Ed2GIZw1N')
    #ca_certs_path = '/full/path/to/root-ca.pem'

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    client = OpenSearch(
        hosts=[{'host': host, 'port': port}],
        http_compress=True,  # enables gzip compression for request bodies
        http_auth=auth,
        use_ssl=True,
        ssl_context=ctx,
        verify_certs=False,
        ssl_assert_hostname=False,
        ssl_show_warn=False,
        connection_class=RequestsHttpConnection,
        #ca_certs=ca_certs_path
    )

    query = {
        "size": 100,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {
            "range": {
                "timestamp": {
                    "gte": "now-24h",
                    "lte": "now"
                }
            }
        }
    }

    response = client.search(
        index="wazuh-alerts-4.x-*",
        body=query
    )

    return response

@function_tool(strict_mode=False)
def get_latest_24h_alerts_wazuh_severity_filtered(severity: int = 0) -> str:
    """
    Returns Wazuh alerts from the last 24h filtered by severity.
    Args:
        severity (int, optional): Severity corresponds to Wazuh rule.level. (default: 0)
    Example: severity=10 will return alerts with level >=10.
    """

    host = "100.114.197.22"
    port = 9200
    auth = ("admin", "GM24Dcvwql2XmQxcRKkWT1*Ed2GIZw1N")

    client = OpenSearch(
        hosts=[{'host': host, 'port': port}],
        http_compress=True,  # enables gzip compression for request bodies
        http_auth=auth,
        use_ssl=True,
        verify_certs=False,
        ssl_assert_hostname=False,
        ssl_show_warn=False,
        # ca_certs=ca_certs_path
    )

    query = {
        "size": 100,
        "sort": [
            {"timestamp": {"order": "desc"}}
        ],
        "query": {
            "bool": {
                "filter": [
                    {
                        "range": {
                            "timestamp": {
                                "gte": "now-24h",
                                "lte": "now"
                            }
                        }
                    },
                    {
                        "range": {
                            "rule.level": {
                                "gte": severity
                            }
                        }
                    }
                ]
            }
        }
    }

    response = client.search(
        index="wazuh-alerts-4.x-*",
        body=query
    )

    return response["hits"]["hits"]


def _build_filter_clause(field: str, value: Any) -> dict:
    """
    Build a valid OpenSearch clause from a flat JSON-path field and a scalar/list value.
    """

    if not VALID_FIELD_RE.match(field):
        raise ValueError(
            f"Invalid field '{field}'. Use a flat JSON path in dot notation, "
            f"for example: 'predecoder.program_name', 'rule.id', 'data.command'."
        )

    if isinstance(value, dict):
        raise ValueError(
            f"Invalid value for field '{field}': nested objects are not allowed. "
            f"Use dot notation instead, e.g. 'syscheck.path': '/etc/resolv.conf'."
        )

    if value is None:
        raise ValueError(f"Invalid value for field '{field}': None is not allowed.")

    # Strings -> match_phrase
    if isinstance(value, str):
        return {"match_phrase": {field: value}}

    # Numeric / bool -> term
    if isinstance(value, (int, float, bool)):
        return {"term": {field: value}}

    # Lists -> OR over the same field
    if isinstance(value, list):
        if not value:
            raise ValueError(f"Invalid value for field '{field}': empty lists are not allowed.")
        if any(isinstance(v, (dict, list)) for v in value):
            raise ValueError(
                f"Invalid list for field '{field}': list elements must be scalars only."
            )

        string_values = [v for v in value if isinstance(v, str)]
        non_string_values = [v for v in value if not isinstance(v, str)]

        should_clauses = []
        for v in string_values:
            should_clauses.append({"match_phrase": {field: v}})
        if non_string_values:
            should_clauses.append({"terms": {field: non_string_values}})

        return {
            "bool": {
                "should": should_clauses,
                "minimum_should_match": 1
            }
        }

    raise ValueError(
        f"Unsupported value type for field '{field}': {type(value).__name__}. "
        f"Use only str, int, float, bool or list of scalars."
    )


@function_tool(strict_mode=False)
def search_wazuh_archives_same_agent(
    agent_name: str,
    filters: Optional[dict[str, Any]] = None,
    gte: str = "now-24h",
    lte: str = "now",
) -> list:
    """
    Search documents in `wazuh-archives-*` for a specific agent name and optional JSON-field filters.

    IMPORTANT RULES FOR `filters`:
    - `filters` must be a FLAT dictionary of valid JSON field paths -> value.
    - Keys must use DOT NOTATION for nested fields.
    - Only real JSON paths from the document are allowed.
    - Nested dicts are NOT allowed.

    Valid examples:
    - {"predecoder.program_name": "sudo"}
    - {"data.command": "/bin/bash"}
    - {"rule.id": "5402"}
    - {"location": "journald"}
    - {"rule.groups": "sudo"}
    - {"syscheck.path": "/etc/resolv.conf"}

    Invalid examples:
    - {"syscheck": {"path": "/etc/resolv.conf"}}   # INVALID
    - {"rule": {"id": "5402"}}                     # INVALID
    - {"data": {"command": "/bin/bash"}}           # INVALID

    Value types supported:
    - str   -> match_phrase
    - int/float/bool -> term
    - list of scalars -> OR on the same field

    Semantics:
    - All filters in `filters` are combined with AND.
    - `agent_name` is always matched as exact term on `agent.name`.
    - Time filter is applied to `timestamp`.

    Args:
        :param agent_name: Exact value of `agent.name` (example: "wazuh-manager").
        :param filters: Flat dict of JSON-path filters.
        :param gte: Start of time range on `timestamp`.
        :param lte: End of time range on `timestamp`.

    Returns:
        JSON string with the matching hits.
    """

    host = "100.114.197.22"
    port = 9200
    auth = ("admin", "GM24Dcvwql2XmQxcRKkWT1*Ed2GIZw1N")

    client = OpenSearch(
        hosts=[{"host": host, "port": port}],
        http_compress=True,
        http_auth=auth,
        use_ssl=True,
        verify_certs=False,
        ssl_assert_hostname=False,
        ssl_show_warn=False,
        connection_class=RequestsHttpConnection,
    )

    must_clauses = [{"term": {"agent.name": agent_name}}]

    if filters:
        if not isinstance(filters, dict):
            raise ValueError("`filters` must be a dictionary.")
        for field, value in filters.items():
            must_clauses.append(_build_filter_clause(field, value))

    query = {
        "size": 100,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "must": must_clauses,
                "filter": [
                    {
                        "range": {
                            "timestamp": {
                                "gte": gte,
                                "lte": lte
                            }
                        }
                    }
                ]
            }
        }
    }

    response = client.search(
        index="wazuh-archives-*",
        body=query
    )

    return response["hits"]["hits"]


# List of tools to be imported by the graph
tools = [get_latest_24h_alerts_wazuh, get_latest_24h_alerts_wazuh_severity_filtered, search_wazuh_archives_same_agent]