from typing import Literal

from pydantic import BaseModel, Field


class IncidentFact(BaseModel):
    fact_id: str
    category: Literal[
        "authentication",
        "session",
        "privilege_use",
        "file_change",
        "network_exposure",
        "connection_error",
        "service_state",
        "configuration_change",
        "other",
    ]
    title: str
    summary: str

    related_alert_ids: list[str] = Field(min_length=1)

    hosts: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    files: list[str] = Field(default_factory=list)
    processes: list[str] = Field(default_factory=list)

    time_start: str
    time_end: str

    suspiciousness: Literal["low", "medium", "high"]
    benign_explanation_possible: bool = True
    benign_explanation: str | None = None


class FactExtractionResult(BaseModel):
    facts: list[IncidentFact]
    dropped_alert_ids: list[str] = Field(default_factory=list)
    extraction_notes: list[str] = Field(default_factory=list)