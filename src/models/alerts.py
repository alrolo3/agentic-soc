"""
Alert data models and parsing helpers.

Provides the :class:`AlertRecord` Pydantic model used throughout the SOC
pipeline, as well as utilities to parse raw OpenSearch hits into
``AlertRecord`` instances and to group them by host.
"""

from collections import defaultdict
from typing import Any

from pydantic import BaseModel


class AlertRecord(BaseModel):
    """Normalised representation of a single Wazuh alert."""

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
    """Convert a raw OpenSearch hit into an :class:`AlertRecord`."""

    src = item.get("_source", {})
    rule = src.get("rule", {})
    agent = src.get("agent", {})
    manager = src.get("manager", {})
    decoder = src.get("decoder", {})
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
    """Group a flat list of :class:`AlertRecord` objects by hostname."""

    grouped: dict[str, list[AlertRecord]] = defaultdict(list)
    for alert in alerts:
        host = alert.host or "unknown"
        grouped[host].append(alert)
    return dict(grouped)
