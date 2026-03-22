from typing import Literal
from pydantic import BaseModel, Field

class IncidentCaseSeed(BaseModel):
    case_id: str

    title: str = Field(min_length=1, max_length=250)
    summary: str = Field(min_length=1, max_length=1000)

    # Changed from fact_ids to observation_ids
    related_alert_ids: list[str] = Field(default_factory=list)

    hosts: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    files: list[str] = Field(default_factory=list)
    processes: list[str] = Field(default_factory=list)

    time_start: str
    time_end: str

    case_type: Literal[
        "authentication_activity",
        "privilege_activity",
        "file_integrity_activity",
        "configuration_activity",
        "service_activity",
        "multi_stage_activity",
        "operational_noise",
        "other",
    ]

    severity: Literal["low", "medium", "high", "critical"]

    hypothesis: str
    rationale: str

    benign_explanation_possible: bool = True
    benign_explanation: str | None = None

    recommended_action: Literal[
        "close",
        "monitor",
        "investigate",
        "escalate",
        "split",
    ] = "investigate"


class CaseBuildResult(BaseModel):
    thinking_process: str
    cases: list[IncidentCaseSeed]
    # Changed from unassigned_fact_ids to unassigned_observation_ids
    unassigned_ids: list[str] = Field(default_factory=list)
    build_notes: list[str] = Field(default_factory=list)