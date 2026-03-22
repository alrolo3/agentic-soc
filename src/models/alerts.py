"""
Alert data models and parsing helpers.

Provides the :class:`AlertRecord` Pydantic model used throughout the SOC
pipeline, as well as utilities to parse raw OpenSearch hits into
``AlertRecord`` instances and to group them by host.
"""

from collections import defaultdict
from typing import Any

from pydantic import BaseModel


class NormalizedAlert(BaseModel):
    """Normalised representation of a single Wazuh alert."""

    timestamp: str

    alert_id: str | None = None

    agent_id: str | None = None
    agent_name: str | None = None
    agent_ip: str | None = None

    data_srcip: str | None = None
    data_srcuser: str | None = None
    data_dstip: str | None = None
    data_dstuser: str | None = None

    rule_id: str | None = None
    rule_level: int | None = None
    rule_description: str
    rule_groups: list[str] = []

    syscheck_path: str | None = None
    #syscheck.event

    location: str | None = None

    data_win_system_message: str | None = None
    data_win_system_eventID: str | None = None

    mitre_tactic: list[str] = []
    mitre_technique: list[str] = []
    mitre_id: list[str] = []

    #full_log: str | None = None


def normalize_wazuh_alert(item: dict[str, Any]) -> NormalizedAlert:
    """Convert a raw OpenSearch hit into an :class:`AlertRecord`."""

    src = item.get("_source", {})
    rule = src.get("rule", {})
    agent = src.get("agent", {})
    manager = src.get("manager", {})
    data = src.get("data", {})
    decoder = src.get("decoder", {})
    syscheck = src.get("syscheck", {})

    mitre = rule.get("mitre", {})

    return NormalizedAlert(
        alert_id=str(src.get("id", item.get("_id", ""))),

        agent_name=agent.get("name", "unknown"),
        agent_id=agent.get("id"),

        timestamp=src.get("timestamp", ""),
        rule_level=int(rule.get("level", 0)),
        rule_id=str(rule.get("id")) if rule.get("id") is not None else None,
        rule_description=rule.get("description", ""),
        rule_groups=rule.get("groups", []) or [],

        location=src.get("location"),

        mitre_tactic=mitre.get("tactic", []) or [],
        mitre_technique=mitre.get("technique", []) or [],
        mitre_id=mitre.get("id", []) or [],

        data_win_system_message=data.get("win",{}).get("system", {}).get("message"),
        data_win_system_eventID=data.get("win",{}).get("system", {}).get("eventID"),

        data_srcip=data.get("srcip"),
        data_srcuser=data.get("srcuser"),
        data_dstip=data.get("dstip"),
        data_dstuser=data.get("dstuser"),

        syscheck_path=syscheck.get("path"),

        #full_log=src.get("full_log"),
    )

def normalize_alerts_batch(itens: list[dict[str, Any]]) -> list[NormalizedAlert]:
    """Convert a list of raw OpenSearch hits into a list of :class:`NormalizedAlert`."""

    normalized_alerts = []
    for item in itens:
        normalized_alerts.append(normalize_wazuh_alert(item))

    return normalized_alerts

def sort_alerts_by_timestamp(alerts: list[NormalizedAlert]) -> list[NormalizedAlert]:
    """Sort a list of :class:`AlertRecord` objects by timestamp."""
    return sorted(alerts, key=lambda x: x.timestamp, reverse=True)


def group_alerts_by_host(alerts: list[NormalizedAlert]) -> dict[str, list[NormalizedAlert]]:
    """Group a flat list of :class:`AlertRecord` objects by hostname."""

    grouped: dict[str, list[NormalizedAlert]] = defaultdict(list)
    for alert in alerts:
        host = alert.agent_name or "unknown"
        grouped[host].append(alert)
    return dict(grouped)
