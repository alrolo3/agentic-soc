# agent_tools.py
import ssl
from typing import Any, Literal, Annotated

from agents import function_tool
from langchain_core.tools import tool
from opensearchpy import OpenSearch, RequestsHttpConnection
from pydantic import json, BaseModel, Field
import re
from collections import defaultdict

from src.wazuh import WAZUH_GROUP_DESCRIPTIONS, WAZUH_FIELD_GROUPS, validate_wazuh_filter_fields
from src.wazuhapi import WazuhAPIConnection, WazuhAPISyscollector

VALID_FIELD_RE = re.compile(r"^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*$")

class AlertRecord(BaseModel):
    alert_id: str

    host: str
    agent_id: str | None = None
    agent_ip: str | None = None
    manager: str | None = None

    timestamp: str
    severity: int

    rule_id: str | None = None
    rule_description: str
    rule_groups: list[str] = []

    location: str | None = None
    decoder_name: str | None = None

    mitre_tactic: list[str] = []
    mitre_technique: list[str] = []
    mitre_id: list[str] = []

    category: str | None = None
    summary: str | None = None

    full_log: str | None = None


def parse_wazuh_alert(item: dict[str, Any]) -> AlertRecord:
    src = item.get("_source", {})
    rule = src.get("rule", {})
    agent = src.get("agent", {})
    manager = src.get("manager", {})
    decoder = src.get("decoder", {})
    syscheck = src.get("syscheck", {})
    mitre = rule.get("mitre", {})

    return AlertRecord(
        alert_id=str(src.get("id", item.get("_id", ""))),
        host=agent.get("name", "unknown"),
        agent_id=agent.get("id"),
        manager=manager.get("name"),

        timestamp=src.get("timestamp", ""),
        severity=int(rule.get("level", 0)),

        rule_id=str(rule.get("id")) if rule.get("id") is not None else None,
        rule_description=rule.get("description", ""),
        rule_groups=rule.get("groups", []) or [],

        location=src.get("location"),
        decoder_name=decoder.get("name"),

        mitre_tactic=mitre.get("tactic", []) or [],
        mitre_technique=mitre.get("technique", []) or [],
        mitre_id=mitre.get("id", []) or [],

        full_log=src.get("full_log"),
    )

def group_alerts_by_host(alerts: list[AlertRecord]) -> dict[str, list[AlertRecord]]:
    grouped: dict[str, list[AlertRecord]] = defaultdict(list)

    for alert in alerts:
        host = alert.host or "unknown"
        grouped[host].append(alert)

    return dict(grouped)

#@function_tool(strict_mode=False)
def get_latest_24h_alerts_wazuh() -> list[AlertRecord]:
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
        "size": 1000,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "must": [
                    {
                        "range": {
                            "timestamp": {
                                "gte": "now-1d/d-2d",
                                "lte": "now-1d/d"
                            }
                        }
                    },
                    {
                        "term": {
                            "agent.name": "wazuh-manager"
                        }
                    }
                ],
                "must_not": [
                    {
                        "term": {
                            "location": "sca"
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

    alerts = []
    for hit in response["hits"]["hits"]:
        alert = parse_wazuh_alert(hit)
        alerts.append(alert)
    return alerts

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


@function_tool
def list_available_log_search_fields(
    action: str = "list_groups",
    group: str | None = None,
    contains: str | None = None,
) -> dict[str, Any]:
    """
    Explore the available log fields you can use to filter log searches.
    ALWAYS use this tool before calling 'search_host_historical_logs' if you are unsure
    of the exact JSON path to query.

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
                    "description": WAZUH_GROUP_DESCRIPTIONS.get(name, "")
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

        return {
            "query": contains,
            "matches": matches,
        }

    if action == "suggest_groups":
        if not contains:
            return {"error": "contains is required for action=suggest_groups"}

        needle = contains.lower()
        scored: list[tuple[str, int]] = []

        for group_name, fields in WAZUH_FIELD_GROUPS.items():
            score = sum(1 for field in fields if needle in field.lower())
            if score > 0:
                scored.append((group_name, score))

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
            Field(description="The unique Wazuh agent ID of the host.")
        ],
    filters: dict[str, Any] | None = None,
    gte: str = "now-24h",
    lte: str = "now",
) -> dict[str, str | list[str]] | Any:
    """
    Search the historical security logs and events for a specific host (using agent_id).
    Use this tool to find concrete evidence of malicious activity, verify hypotheses, or trace events.

    IMPORTANT RULES FOR `filters`:
    - `filters` must be a FLAT dictionary of valid JSON field paths -> value.
    - Keys must use DOT NOTATION for nested fields.
    - Only real JSON paths from the document are allowed. If unsure, use get_valid_log_search_fields() first.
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
            "hint": "Use get_valid_log_search_fields() to inspect valid fields and groups."
        }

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

    try:
        normalized_agent_id = normalize_wazuh_agent_id(agent_id)
        must_clauses = [{"term": {"agent.id": normalized_agent_id}}]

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

    except Exception as e:
        return {
            "error": str(e),
            "agent_id_received": agent_id,
            "agent_id_normalized": normalize_wazuh_agent_id(agent_id) if agent_id is not None else None,
        }


@function_tool(strict_mode=False)
def list_available_host_info_categories() -> dict[str, Any]:
    """
    List the available categories of static system data (e.g., ports, processes, packages)
    that can be collected from a host.
    Call this tool to understand what context you can fetch before calling 'fetch_host_system_details'.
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


def normalize_wazuh_agent_id(agent_id: Any) -> str:
    if agent_id is None:
        raise ValueError("agent_id cannot be None")

    value = str(agent_id).strip()

    if len(value) >= 2 and (
            (value[0] == '"' and value[-1] == '"') or
            (value[0] == "'" and value[-1] == "'")
    ):
        value = value[1:-1].strip()

    if not value:
        raise ValueError("agent_id is empty after normalization")

    if not value.isdigit():
        raise ValueError(f"agent_id must be numeric after normalization, got: {value!r}")

    return value.zfill(3)


@function_tool(strict_mode=False)
def search_host_system_details(
        agent_id: Annotated[
            str | int,
            Field(description="The unique Wazuh agent ID of the host.")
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
    - If you do not know the exact endpoint name, call 'list_available_host_info_categories' first.
    - Use this tool to gather critical host context during an investigation.

    Tactical Guidance:
    - For authentication or privilege escalation alerts -> query 'users', 'groups', 'os'
    - For suspicious execution or malware alerts -> query 'processes', 'packages'
    - For network beacons or lateral movement alerts -> query 'ports', 'netaddr', 'netiface'

    Args:
        :param agent_id: Required. The numeric Wazuh agent ID to query.
        :param endpoint: Required. The specific category of data to fetch (e.g., 'ports', 'processes').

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
            "agent_id_normalized": normalize_wazuh_agent_id(agent_id) if agent_id is not None else None,
            "endpoint": endpoint,
        }


def get_wazuh_connection() -> WazuhAPIConnection:
    host = "100.85.91.26"
    port = 55000
    user = "wazuh"
    password = "+52Z.E.p*4ncb43b*.?XVuhmIB0FVeIT"

    return WazuhAPIConnection(
        host=host,
        port=port,
        user=user,
        password=password,
        verify_ssl=False,
    )


# List of tools to be imported by the graph
#tools_investigator = [search_wazuh_archives_same_agent, get_wazuh_field_catalog, list_wazuh_syscollector_endpoints, fetch_wazuh_syscollector_information]