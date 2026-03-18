"""
Agent tools for investigating individual hosts.

Provides:

* :func:`normalize_wazuh_agent_id` — normalise an agent ID to a zero-padded
  three-digit string.
* :func:`list_available_log_search_fields` — explore searchable log field
  groups.
* :func:`search_host_historical_logs` — query Wazuh archive logs for a host.
* :func:`list_available_host_info_categories` — list Syscollector endpoints.
* :func:`search_host_system_details` — fetch static host state from
  Syscollector.
"""

import re
from typing import Any, Literal, Annotated

from agents import function_tool
from opensearchpy import RequestsHttpConnection
from pydantic import Field

from src.tools.connections import get_wazuh_connection, get_opensearch_client
from src.wazuh.api import WazuhAPISyscollector
from src.wazuh.fields import (
    WAZUH_GROUP_DESCRIPTIONS,
    WAZUH_FIELD_GROUPS,
    validate_wazuh_filter_fields,
)

VALID_FIELD_RE = re.compile(r"^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*$")


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def normalize_wazuh_agent_id(agent_id: Any) -> str:
    """Normalise *agent_id* to a zero-padded three-digit numeric string.

    Strips surrounding quotes, validates that the result is purely numeric,
    and left-pads with zeros to at least three digits.
    """
    if agent_id is None:
        raise ValueError("agent_id cannot be None")

    value = str(agent_id).strip()

    if len(value) >= 2 and (
        (value[0] == '"' and value[-1] == '"')
        or (value[0] == "'" and value[-1] == "'")
    ):
        value = value[1:-1].strip()

    if not value:
        raise ValueError("agent_id is empty after normalization")

    if not value.isdigit():
        raise ValueError(
            f"agent_id must be numeric after normalization, got: {value!r}"
        )

    return value.zfill(3)


def _build_filter_clause(field: str, value: Any) -> dict:
    """Build a valid OpenSearch query clause from a dot-notation field and value."""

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

    if isinstance(value, str):
        return {"match_phrase": {field: value}}

    if isinstance(value, (int, float, bool)):
        return {"term": {field: value}}

    if isinstance(value, list):
        if not value:
            raise ValueError(
                f"Invalid value for field '{field}': empty lists are not allowed."
            )
        if any(isinstance(v, (dict, list)) for v in value):
            raise ValueError(
                f"Invalid list for field '{field}': list elements must be scalars only."
            )

        string_values = [v for v in value if isinstance(v, str)]
        non_string_values = [v for v in value if not isinstance(v, str)]

        should_clauses = [{"match_phrase": {field: v}} for v in string_values]
        if non_string_values:
            should_clauses.append({"terms": {field: non_string_values}})

        return {
            "bool": {
                "should": should_clauses,
                "minimum_should_match": 1,
            }
        }

    raise ValueError(
        f"Unsupported value type for field '{field}': {type(value).__name__}. "
        f"Use only str, int, float, bool or list of scalars."
    )


# ---------------------------------------------------------------------------
# Exported tools
# ---------------------------------------------------------------------------

@function_tool
def list_available_log_search_fields(
    action: str = "list_groups",
    group: str | None = None,
    contains: str | None = None,
) -> dict[str, Any]:
    """
    Explore the available log fields you can use to filter log searches.
    ALWAYS use this tool before calling 'search_host_historical_logs' if you
    are unsure of the exact JSON path to query.

    Actions:
    - list_groups: return all available groups and field counts
    - get_group: return all fields for one specific group
    - search_fields: search all fields by substring to find the exact field name you need
    - suggest_groups: suggest groups that contain fields matching a substring
    - validate_group: validate that a group exists

    Args:
        :param action: One of list_groups, get_group, search_fields, suggest_groups, validate_group
        :param group: Group name for get_group or validate_group
        :param contains: Substring used by search_fields or suggest_groups

    Returns:
        Dictionary with the requested field information.
    """
    if action == "list_groups":
        return {
            "groups": {
                name: {
                    "count": len(fields),
                    "description": WAZUH_GROUP_DESCRIPTIONS.get(name, ""),
                }
                for name, fields in WAZUH_FIELD_GROUPS.items()
            }
        }

    if action == "get_group":
        if not group:
            return {"error": "group is required for action=get_group"}
        if group not in WAZUH_FIELD_GROUPS:
            return {
                "error": "unknown group",
                "group": group,
                "valid_groups": sorted(WAZUH_FIELD_GROUPS.keys()),
            }
        return {
            "group": group,
            "description": WAZUH_GROUP_DESCRIPTIONS.get(group, ""),
            "count": len(WAZUH_FIELD_GROUPS[group]),
            "fields": WAZUH_FIELD_GROUPS[group],
        }

    if action == "search_fields":
        if not contains:
            return {"error": "contains is required for action=search_fields"}

        needle = contains.lower()
        matches = {
            group_name: [field for field in fields if needle in field.lower()]
            for group_name, fields in WAZUH_FIELD_GROUPS.items()
        }
        matches = {k: v for k, v in matches.items() if v}
        return {"query": contains, "matches": matches}

    if action == "suggest_groups":
        if not contains:
            return {"error": "contains is required for action=suggest_groups"}

        needle = contains.lower()
        scored: list[tuple[str, int]] = [
            (group_name, sum(1 for field in fields if needle in field.lower()))
            for group_name, fields in WAZUH_FIELD_GROUPS.items()
        ]
        scored = [(name, score) for name, score in scored if score > 0]
        scored.sort(key=lambda item: item[1], reverse=True)

        return {
            "query": contains,
            "suggested_groups": [name for name, _ in scored],
            "scores": {name: score for name, score in scored},
        }

    if action == "validate_group":
        if not group:
            return {"error": "group is required for action=validate_group"}
        return {
            "group": group,
            "exists": group in WAZUH_FIELD_GROUPS,
            "valid_groups": sorted(WAZUH_FIELD_GROUPS.keys()),
        }

    return {
        "error": "invalid action",
        "valid_actions": [
            "list_groups",
            "get_group",
            "search_fields",
            "suggest_groups",
            "validate_group",
        ],
    }


@function_tool(strict_mode=False)
def search_host_historical_logs(
    agent_id: Annotated[
        str | int,
        Field(description="The unique Wazuh agent ID of the host."),
    ],
    filters: dict[str, Any] | None = None,
    gte: str = "now-24h",
    lte: str = "now",
) -> dict[str, str | list[str]] | Any:
    """
    Search the historical security logs and events for a specific host (using agent_id).
    Use this tool to find concrete evidence of malicious activity, verify hypotheses,
    or trace events.

    IMPORTANT RULES FOR `filters`:
    - `filters` must be a FLAT dictionary of valid JSON field paths -> value.
    - Keys must use DOT NOTATION for nested fields.
    - Only real JSON paths from the document are allowed.
      If unsure, use list_available_log_search_fields() first.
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
    - `agent_id` is always matched as exact term on `agent.id`.
    - Time filter is applied to `timestamp`.

    Args:
        :param agent_id: The numeric Wazuh agent ID to query (agent.id field).
        :param filters: Flat dict of JSON-path filters.
        :param gte: Start of time range on `timestamp`.
        :param lte: End of time range on `timestamp`.

    Returns:
        JSON string with the matching hits.
    """
    filters = filters or {}
    ok, invalid = validate_wazuh_filter_fields(filters)
    if not ok:
        return {
            "error": "invalid filter fields",
            "invalid_fields": invalid,
            "hint": "Use list_available_log_search_fields() to inspect valid fields and groups.",
        }

    client = get_opensearch_client()

    try:
        normalized_agent_id = normalize_wazuh_agent_id(agent_id)
        must_clauses = [{"term": {"agent.id": normalized_agent_id}}]

        if filters:
            if not isinstance(filters, dict):
                raise ValueError("`filters` must be a dictionary.")
            for field, value in filters.items():
                must_clauses.append(_build_filter_clause(field, value))

        print(must_clauses)
        print("gte", gte)
        print("lte", lte)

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
                                    "lte": lte,
                                }
                            }
                        }
                    ],
                }
            },
        }

        response = client.search(index="wazuh-archives-*", body=query)
        return response["hits"]["hits"]

    except Exception as e:
        return {
            "error": str(e),
            "agent_id_received": agent_id,
            "agent_id_normalized": (
                normalize_wazuh_agent_id(agent_id) if agent_id is not None else None
            ),
        }


@function_tool(strict_mode=False)
def list_available_host_info_categories() -> dict[str, Any]:
    """
    List the available categories of static system data (e.g., ports, processes,
    packages) that can be collected from a host.

    Call this tool to understand what context you can fetch before calling
    'search_host_system_details'.
    """
    return {
        "available_endpoints": [
            {"name": "hardware", "description": "Hardware inventory"},
            {"name": "os", "description": "Operating system information"},
            {"name": "packages", "description": "Installed packages/software"},
            {"name": "ports", "description": "Listening/open ports"},
            {"name": "processes", "description": "Running processes"},
            {"name": "netaddr", "description": "Network addresses"},
            {"name": "netiface", "description": "Network interfaces"},
            {"name": "netproto", "description": "Network protocols"},
            {"name": "users", "description": "Local users"},
            {"name": "groups", "description": "Local groups"},
            {"name": "hotfixes", "description": "Installed hotfixes/patches"},
        ]
    }


@function_tool(strict_mode=False)
def search_host_system_details(
    agent_id: Annotated[
        str | int,
        Field(description="The unique Wazuh agent ID of the host."),
    ],
    endpoint: Literal[
        "hardware",
        "os",
        "packages",
        "ports",
        "processes",
        "netaddr",
        "netiface",
        "netproto",
        "users",
        "groups",
        "hotfixes",
    ],
) -> dict[str, Any]:
    """
    Fetch static system state and configuration details for a specific host (agent_id).

    Behavior for the model:
    - If you do not know the exact endpoint name, call
      'list_available_host_info_categories' first.
    - Use this tool to gather critical host context during an investigation.

    Tactical Guidance:
    - For authentication or privilege escalation alerts -> query 'users', 'groups', 'os'
    - For suspicious execution or malware alerts -> query 'processes', 'packages'
    - For network beacons or lateral movement alerts -> query 'ports', 'netaddr', 'netiface'

    Args:
        :param agent_id: Required. The numeric Wazuh agent ID to query.
        :param endpoint: Required. The specific category of data to fetch
            (e.g., 'ports', 'processes').

    Returns:
        A structured dictionary containing the requested system state data.
    """
    syscollector = WazuhAPISyscollector(get_wazuh_connection())

    try:
        normalized_agent_id = normalize_wazuh_agent_id(agent_id)
        return syscollector.fetch(agent_id=normalized_agent_id, endpoint=endpoint)

    except Exception as e:
        return {
            "error": str(e),
            "agent_id_received": agent_id,
            "agent_id_normalized": (
                normalize_wazuh_agent_id(agent_id) if agent_id is not None else None
            ),
            "endpoint": endpoint,
        }
