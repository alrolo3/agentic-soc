from typing import Literal
from pydantic import BaseModel, Field, model_validator


class IncidentFactV2(BaseModel):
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
    title: str = Field(min_length=1, max_length=180)
    summary: str = Field(min_length=1, max_length=800)

    related_alert_ids: list[str] = Field(min_length=1)

    hosts: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    files: list[str] = Field(default_factory=list)
    processes: list[str] = Field(default_factory=list)

    time_start: str
    time_end: str

    suspiciousness: Literal["low", "medium", "high"]
    confidence: Literal["low", "medium", "high"] = "medium"

    benign_explanation_possible: bool = True
    benign_explanation: str | None = None

    aggregation_kind: Literal[
        "single_alert",
        "multi_alert_same_event",
        "repeated_pattern",
    ] = "single_alert"

    absorbed_alert_ids: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_benign_explanation(self):
        if self.benign_explanation_possible and not (self.benign_explanation and self.benign_explanation.strip()):
            raise ValueError("benign_explanation must be present when benign_explanation_possible is True")
        return self


class FactExtractionResultV2(BaseModel):
    facts: list[IncidentFactV2] = Field(default_factory=list)
    dropped_alert_ids: list[str] = Field(default_factory=list)
    consumed_alert_ids: list[str] = Field(default_factory=list)
    extraction_notes: list[str] = Field(default_factory=list)