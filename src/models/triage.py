"""
Triage data models.

Defines the Pydantic models used by Stage 3 (SOC Triage & Routing) to score,
prioritise, and route cases produced by the Case Builder.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


# ── Severity / action weights ────────────────────────────────────────────────

SEVERITY_SCORE: dict[str, int] = {
    "critical": 100,
    "high": 75,
    "medium": 50,
    "low": 25,
}

CASE_TYPE_BOOST: dict[str, int] = {
    "multi_stage_activity": 15,
    "privilege_activity": 10,
    "authentication_activity": 10,
    "file_integrity_activity": 5,
    "configuration_activity": 5,
    "service_activity": 0,
    "operational_noise": -20,
    "other": 0,
}

ACTION_PRIORITY: dict[str, int] = {
    "escalate": 20,
    "investigate": 10,
    "monitor": 0,
    "close": -10,
    "split": 5,
}


# ── Models ───────────────────────────────────────────────────────────────────

ActionType = Literal["close", "monitor", "investigate", "escalate"]


class TriageDecision(BaseModel):
    """Routing decision for a single IncidentCaseSeed."""

    case_id: str
    host: str

    priority_score: int = Field(
        description="Computed priority score (higher = more urgent)."
    )
    action: ActionType = Field(
        description="Resolved routing action for this case."
    )
    rationale: str = Field(
        description="Human-readable explanation for the routing decision."
    )


class TriageResult(BaseModel):
    """Aggregated output of the triage stage for all cases."""

    decisions: list[TriageDecision] = Field(default_factory=list)

    # ── Convenience accessors ────────────────────────────────────────────

    @property
    def close_queue(self) -> list[TriageDecision]:
        return [d for d in self.decisions if d.action == "close"]

    @property
    def monitor_queue(self) -> list[TriageDecision]:
        return [d for d in self.decisions if d.action == "monitor"]

    @property
    def escalate_queue(self) -> list[TriageDecision]:
        return [d for d in self.decisions if d.action == "escalate"]

    @property
    def investigate_queue(self) -> list[TriageDecision]:
        return [d for d in self.decisions if d.action == "investigate"]

    @property
    def sorted_by_priority(self) -> list[TriageDecision]:
        return sorted(self.decisions, key=lambda d: d.priority_score, reverse=True)
