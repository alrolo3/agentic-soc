"""
Action handlers for each triage routing decision.

Each handler receives an IncidentCaseSeed and a TriageDecision and performs the
appropriate action.  For now these are structured stubs that log and return a
result dict — they will be extended with real integrations (ticketing, alerting,
investigation queue) as the system grows.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from src.models.case import IncidentCaseSeed
from src.models.triage import TriageDecision

logger = logging.getLogger(__name__)


# ── Base ─────────────────────────────────────────────────────────────────────

@dataclass
class HandlerResult:
    """Standard return type for every action handler."""

    case_id: str
    action: str
    success: bool
    detail: str
    metadata: dict[str, Any] = field(default_factory=dict)


class ActionHandler(ABC):
    """Interface that every action handler must implement."""

    @abstractmethod
    def handle(
        self,
        case: IncidentCaseSeed,
        decision: TriageDecision,
    ) -> HandlerResult:
        ...


# ── Close ────────────────────────────────────────────────────────────────────

class AutoCloseHandler(ActionHandler):
    """
    Auto-closes the case.

    Logs the rationale and benign explanation (if any) for audit purposes.
    In production this would update the case status in a ticketing system.
    """

    def handle(
        self,
        case: IncidentCaseSeed,
        decision: TriageDecision,
    ) -> HandlerResult:
        detail = (
            f"Case '{case.title}' auto-closed. "
            f"Severity: {case.severity}. "
            f"Benign explanation: {case.benign_explanation or 'N/A'}."
        )
        logger.info("[CLOSE] %s — %s", case.case_id, detail)

        return HandlerResult(
            case_id=case.case_id,
            action="close",
            success=True,
            detail=detail,
            metadata={
                "benign_explanation": case.benign_explanation,
                "rationale": decision.rationale,
            },
        )


# ── Monitor ──────────────────────────────────────────────────────────────────

class MonitorHandler(ActionHandler):
    """
    Places the case into a monitoring pool.

    The pool watches for recurrence or evolution over subsequent alert
    ingestion cycles.  For now this logs and returns a tracking reference.
    """

    def handle(
        self,
        case: IncidentCaseSeed,
        decision: TriageDecision,
    ) -> HandlerResult:
        detail = (
            f"Case '{case.title}' added to monitor pool. "
            f"Severity: {case.severity}. "
            f"Will track hosts: {case.hosts}, IPs: {case.ips}."
        )
        logger.info("[MONITOR] %s — %s", case.case_id, detail)

        return HandlerResult(
            case_id=case.case_id,
            action="monitor",
            success=True,
            detail=detail,
            metadata={
                "watch_hosts": case.hosts,
                "watch_ips": case.ips,
                "watch_users": case.users,
                "rationale": decision.rationale,
            },
        )


# ── Escalate ─────────────────────────────────────────────────────────────────

class EscalationHandler(ActionHandler):
    """
    Escalates the case to a human analyst.

    In production this would create a ticket (Jira, ServiceNow, etc.) and
    send a notification (Slack, PagerDuty, email).
    """

    def handle(
        self,
        case: IncidentCaseSeed,
        decision: TriageDecision,
    ) -> HandlerResult:
        detail = (
            f"Case '{case.title}' ESCALATED. "
            f"Severity: {case.severity}. "
            f"Hypothesis: {case.hypothesis}. "
            f"Priority score: {decision.priority_score}."
        )
        logger.warning("[ESCALATE] %s — %s", case.case_id, detail)

        return HandlerResult(
            case_id=case.case_id,
            action="escalate",
            success=True,
            detail=detail,
            metadata={
                "priority_score": decision.priority_score,
                "hypothesis": case.hypothesis,
                "rationale": decision.rationale,
            },
        )


# ── Investigate ──────────────────────────────────────────────────────────────

class InvestigationHandler(ActionHandler):
    """
    Enqueues the case for autonomous investigation (Stage 4).

    Returns the case data packaged for the investigation pipeline.
    """

    def handle(
        self,
        case: IncidentCaseSeed,
        decision: TriageDecision,
    ) -> HandlerResult:
        detail = (
            f"Case '{case.title}' queued for investigation. "
            f"Severity: {case.severity}. "
            f"Priority score: {decision.priority_score}."
        )
        logger.info("[INVESTIGATE] %s — %s", case.case_id, detail)

        return HandlerResult(
            case_id=case.case_id,
            action="investigate",
            success=True,
            detail=detail,
            metadata={
                "priority_score": decision.priority_score,
                "case_data": case.model_dump(mode="json"),
                "rationale": decision.rationale,
            },
        )


# ── Handler registry ─────────────────────────────────────────────────────────

HANDLER_REGISTRY: dict[str, ActionHandler] = {
    "close": AutoCloseHandler(),
    "monitor": MonitorHandler(),
    "escalate": EscalationHandler(),
    "investigate": InvestigationHandler(),
}


def dispatch_to_handler(
    case: IncidentCaseSeed,
    decision: TriageDecision,
) -> HandlerResult:
    """Look up the handler for the decision's action and execute it."""
    handler = HANDLER_REGISTRY.get(decision.action)
    if handler is None:
        raise ValueError(f"No handler registered for action: {decision.action}")
    return handler.handle(case, decision)
