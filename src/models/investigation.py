"""
Investigation plan and result models.

Defines the Pydantic models used to represent a planning context
(:class:`HostPlan`, :class:`PlannerHostContext`) and the output of a
host investigation (:class:`HostInvestigation`).
"""

from pydantic import BaseModel, Field, field_validator, model_validator
from pydantic.dataclasses import dataclass

from src.models.alerts import NormalizedAlert


class TriggeringAlertRef(BaseModel):
    alert_id: str


class HostPlan(BaseModel):
    """Investigation plan produced by the Planner agent for a single host."""

    host: str
    triggering_alerts: list[str] = Field(min_length=1)
    alert_summary: str = Field(min_length=1)
    hypotheses: list[str] = Field(min_length=1)
    hunting_objectives: list[str] = Field(min_length=1)
    evidence_to_collect: list[str] = Field(min_length=1)
    success_criteria: list[str] = Field(min_length=1)
    priority: int = Field(ge=1, le=5)

    @field_validator("host")
    @classmethod
    def host_must_not_be_empty(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("host cannot be empty")
        return v

    @field_validator("hypotheses")
    @classmethod
    def hypotheses_must_include_benign_option(cls, v: list[str]) -> list[str]:
        benign_markers = [
            "false positive",
            "benign",
            "admin activity",
            "it admin",
            "misconfiguration",
            "legitimate",
            "maintenance",
        ]
        joined = " ".join(x.lower() for x in v)
        if not any(marker in joined for marker in benign_markers):
            raise ValueError("hypotheses must include at least one benign/false-positive hypothesis")
        return v

    @model_validator(mode="after")
    def no_empty_strings_in_lists(self):
        for field_name in [
            "triggering_alerts",
            "hypotheses",
            "hunting_objectives",
            "evidence_to_collect",
            "success_criteria",
        ]:
            values = getattr(self, field_name)
            if any(not str(x).strip() for x in values):
                raise ValueError(f"{field_name} contains empty items")
        return self


@dataclass
class PlannerHostContext:
    """Runtime context passed to the planner guardrails."""

    host: str
    alerts: list[NormalizedAlert]


class HostInvestigation(BaseModel):
    """Structured result produced by the Reporter agent after an investigation."""

    host: str = Field(
        description="The exact hostname or identifier of the investigated machine."
    )
    scope: str = Field(
        description="The specific focus area of the investigation, derived from the HostPlan."
    )
    evidence: list[str] = Field(
        default_factory=list,
        description=(
            "Concrete data (log snippets, active ports, processes) retrieved EXCLUSIVELY via tools. "
            "DO NOT hallucinate evidence. If tools return nothing, state 'No evidence found'."
        ),
    )
    hypotheses_tested: list[str] = Field(
        default_factory=list,
        description=(
            "Which hypotheses from the plan were actively investigated, "
            "and whether they were confirmed or disproved."
        ),
    )
    findings: list[str] = Field(
        default_factory=list,
        description="Factual observations deduced strictly from the gathered evidence.",
    )
    verdict: str = Field(
        description=(
            "Final conclusion regarding the host "
            "(e.g., 'True Positive - Compromised', 'False Positive - Benign', 'Inconclusive')."
        ),
    )
    confidence: str = Field(
        description=(
            "Confidence level in the verdict (e.g., 'Low', 'Medium', 'High') "
            "based on the quality of evidence gathered."
        ),
    )
    next_actions: list[str] = Field(
        default_factory=list,
        description="Recommended escalation steps, containment actions, or further tracking.",
    )
