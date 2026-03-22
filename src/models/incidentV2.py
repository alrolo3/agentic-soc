from typing import Literal
from pydantic import BaseModel, Field, model_validator

from src.models import NormalizedAlert


class IncidentObservationV2(BaseModel):
    # Notice: thinking_process was removed from here
    observation_id: str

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

    benign_explanation_possible: bool = True
    benign_explanation: str | None = None

    @model_validator(mode="after")
    def validate_benign_explanation(self):
        if self.benign_explanation_possible and not (self.benign_explanation and self.benign_explanation.strip()):
            raise ValueError("benign_explanation must be present when benign_explanation_possible is True")
        return self


class IncidentObservationResultV2(BaseModel):
    #thinking_process: str = Field(
    #   description="Analyze the raw alerts, explain how you will group the alert IDs, and map out the observations before generating them."
    #)

    observations: list[IncidentObservationV2] = Field(default_factory=list)

    dropped_alert_ids: list[str] = Field(default_factory=list)
    extraction_notes: list[str] = Field(default_factory=list)
