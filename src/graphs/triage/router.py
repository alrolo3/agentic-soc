"""
SOC Triage & Routing pipeline (Stage 3).

Receives HostCaseResult[] from the Case Builder (Stage 2), computes a priority
score for each IncidentCaseSeed, resolves the final routing action, sorts the
queue, and dispatches each case to the appropriate handler.

The pipeline is a LangGraph StateGraph with three nodes:
    1. score_and_prioritise — compute priority scores and resolve actions
    2. sort_queue — sort decisions by priority (descending)
    3. dispatch — fan-out each decision to its action handler

Usage:
    result = run_triage(host_case_results)
"""

from __future__ import annotations

import logging
import operator
from typing import Annotated

from langgraph.graph import StateGraph, START, END
from langgraph.types import Send
from pydantic import BaseModel, Field
from typing_extensions import TypedDict

from src.graphs.case_builder.pipeline import HostCaseResult
from src.models.case import IncidentCaseSeed
from src.models.triage import (
    ActionType,
    TriageDecision,
    TriageResult,
    SEVERITY_SCORE,
    CASE_TYPE_BOOST,
    ACTION_PRIORITY,
)
from src.graphs.triage.handlers import HandlerResult, dispatch_to_handler

logger = logging.getLogger(__name__)


# ── Scoring helpers ──────────────────────────────────────────────────────────

def _compute_priority_score(case: IncidentCaseSeed) -> int:
    """
    Deterministic priority score based on severity, case type, recommended
    action, and alert volume.

    Formula:
        base (severity)  +  type_boost  +  action_boost  +  alert_count_bonus
    """
    base = SEVERITY_SCORE.get(case.severity, 25)
    type_boost = CASE_TYPE_BOOST.get(case.case_type, 0)
    action_boost = ACTION_PRIORITY.get(case.recommended_action, 0)
    alert_bonus = min(len(case.related_alert_ids) * 2, 20)  # cap at 20

    return base + type_boost + action_boost + alert_bonus


def _resolve_action(case: IncidentCaseSeed) -> ActionType:
    """
    Resolves the final routing action from the case's recommended_action.

    The CaseBuilder can recommend "split" which is not a routing target.
    Split cases are sent to investigate so the investigation planner can
    decompose them further.
    """
    action = case.recommended_action
    if action == "split":
        return "investigate"
    return action  # type: ignore[return-value]


# ── Pipeline state ───────────────────────────────────────────────────────────

class TriageState(TypedDict):
    # Input
    host_case_results: list[HostCaseResult]

    # Built during scoring
    cases: list[IncidentCaseSeed]
    decisions: list[TriageDecision]

    # Built during dispatch
    handler_results: Annotated[list[HandlerResult], operator.add]


# ── Node 1: Score & prioritise ──────────────────────────────────────────────

def score_and_prioritise(state: TriageState) -> dict:
    """
    Flatten all IncidentCaseSeed from every host, compute a priority score
    for each, and build TriageDecision objects.
    """
    all_cases: list[IncidentCaseSeed] = []
    decisions: list[TriageDecision] = []

    for hcr in state["host_case_results"]:
        for case in hcr.case_result.cases:
            all_cases.append(case)

            score = _compute_priority_score(case)
            action = _resolve_action(case)

            rationale_parts = [
                f"severity={case.severity} ({SEVERITY_SCORE.get(case.severity, 0)})",
                f"type={case.case_type} (+{CASE_TYPE_BOOST.get(case.case_type, 0)})",
                f"action={case.recommended_action}→{action} (+{ACTION_PRIORITY.get(case.recommended_action, 0)})",
                f"alerts={len(case.related_alert_ids)} (+{min(len(case.related_alert_ids) * 2, 20)})",
                f"total={score}",
            ]

            decisions.append(TriageDecision(
                case_id=case.case_id,
                host=case.hosts[0] if case.hosts else "unknown",
                priority_score=score,
                action=action,
                rationale=" | ".join(rationale_parts),
            ))

    logger.info(
        "Scored %d cases: %d investigate, %d escalate, %d monitor, %d close",
        len(decisions),
        sum(1 for d in decisions if d.action == "investigate"),
        sum(1 for d in decisions if d.action == "escalate"),
        sum(1 for d in decisions if d.action == "monitor"),
        sum(1 for d in decisions if d.action == "close"),
    )

    return {"cases": all_cases, "decisions": decisions}


# ── Node 2: Sort queue ──────────────────────────────────────────────────────

def sort_queue(state: TriageState) -> dict:
    """Sort decisions by priority score descending."""
    sorted_decisions = sorted(
        state["decisions"],
        key=lambda d: d.priority_score,
        reverse=True,
    )

    for i, d in enumerate(sorted_decisions, 1):
        logger.info(
            "  #%d [%s] %s — score=%d, action=%s",
            i, d.host, d.case_id, d.priority_score, d.action,
        )

    return {"decisions": sorted_decisions}


# ── Node 3: Dispatch (fan-out via Send) ──────────────────────────────────────

def fan_out_dispatch(state: TriageState) -> list[Send]:
    """Create a Send() for each (case, decision) pair to dispatch in parallel."""
    case_lookup = {c.case_id: c for c in state["cases"]}

    sends = []
    for decision in state["decisions"]:
        case = case_lookup.get(decision.case_id)
        if case is None:
            logger.error("Decision references unknown case_id: %s", decision.case_id)
            continue
        sends.append(Send("run_handler", {"case": case, "decision": decision}))

    return sends


def run_handler(state: dict) -> dict:
    """Execute the appropriate action handler for a single case."""
    case: IncidentCaseSeed = state["case"]
    decision: TriageDecision = state["decision"]

    result = dispatch_to_handler(case, decision)
    return {"handler_results": [result]}


# ── Graph ────────────────────────────────────────────────────────────────────

def build_triage_pipeline() -> object:
    builder = StateGraph(TriageState)

    builder.add_node("score_and_prioritise", score_and_prioritise)
    builder.add_node("sort_queue", sort_queue)
    builder.add_node("fan_out_dispatch", lambda s: {})
    builder.add_node("run_handler", run_handler)

    builder.add_edge(START, "score_and_prioritise")
    builder.add_edge("score_and_prioritise", "sort_queue")
    builder.add_edge("sort_queue", "fan_out_dispatch")
    builder.add_conditional_edges("fan_out_dispatch", fan_out_dispatch)
    builder.add_edge("run_handler", END)

    return builder.compile()


triage_pipeline = build_triage_pipeline()


# ── Entry point ──────────────────────────────────────────────────────────────

def run_triage(
    host_case_results: list[HostCaseResult],
) -> tuple[TriageResult, list[HandlerResult]]:
    """
    Run the full triage pipeline.

    Returns:
        (TriageResult, list[HandlerResult]) — the routing decisions and handler outcomes.
    """
    result = triage_pipeline.invoke(
        {
            "host_case_results": host_case_results,
            "cases": [],
            "decisions": [],
            "handler_results": [],
        }
    )

    triage_result = TriageResult(decisions=result["decisions"])
    handler_results: list[HandlerResult] = result["handler_results"]

    return triage_result, handler_results
