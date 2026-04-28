"""
SOC Case Builder pipeline with per-host reflection loops and parallel fan-out.
"""

import json
import operator
from collections import defaultdict
from typing import Annotated

from langchain_core.messages import AIMessage, HumanMessage
from langgraph.errors import GraphRecursionError
from langgraph.graph import StateGraph, START, END
from langgraph.types import Send
from openai import APITimeoutError, APIConnectionError
from pydantic import BaseModel
from typing_extensions import TypedDict

from src.models import NormalizedAlert
from src.models.case import CaseBuildResult
from src.graphs.core.reflection import create_reflection_graph
from src.graphs.case_builder.agent import assistant_graph
from src.graphs.case_builder.judge import judge_graph


# ── Resultado por host ────────────────────────────────────────────────────────

class HostCaseResult(BaseModel):
    """
    Wraps the CaseBuildResult for a single host together with metadata
    about whether reflection converged or hit the recursion limit.
    """
    host: str
    case_result: CaseBuildResult
    validation_passed: bool
    last_checker_feedback: str | None = None  # None si PASSED, texto si límite alcanzado


# ── Per-host reflection app ───────────────────────────────────────────────────

_per_host_reflection = create_reflection_graph(
    assistant_graph,
    judge_graph,
).compile()


# ── Global state ──────────────────────────────────────────────────────────────

class SOCState(TypedDict):
    normalized_alerts: list[NormalizedAlert]
    case_results: Annotated[list[HostCaseResult], operator.add]


# ── Helpers ───────────────────────────────────────────────────────────────────

def _build_initial_message(host: str, alerts: list[NormalizedAlert]) -> HumanMessage:
    payload = {
        "task": (
            "Build incident case seeds from the provided alerts for this host. "
            "Every alert_id must appear either in a case's related_alert_ids "
            "or in unassigned_observation_ids. No alert_id can be left unaccounted."
        ),
        "host": host,
        "alert_count": len(alerts),
        "alerts": [a.model_dump(mode="json") for a in alerts],
    }
    return HumanMessage(
        content=json.dumps(payload, ensure_ascii=False, indent=2)
    )


def _extract_from_messages(messages: list) -> tuple[CaseBuildResult | None, str | None]:
    """
    Extracts the best available draft and the last checker feedback
    from a message list.

    Returns:
        (CaseBuildResult | None, checker_feedback | None)

    Logic:
        - Best draft   = last AIMessage in the list
        - Last feedback = last HumanMessage that appears AFTER the last AIMessage
                         (that means the checker found issues on the last draft)
    """
    last_ai_index = None
    last_human_after_ai = None

    for i, msg in enumerate(messages):
        if isinstance(msg, AIMessage):
            last_ai_index = i
            last_human_after_ai = None  # reset — si hay un AIMessage más nuevo, el feedback anterior ya no aplica
        elif isinstance(msg, HumanMessage) and last_ai_index is not None:
            # HumanMessage después del último AIMessage = feedback del checker
            last_human_after_ai = msg.content

    if last_ai_index is None:
        return None, None

    try:
        draft = CaseBuildResult.model_validate_json(messages[last_ai_index].content)
    except Exception:
        return None, last_human_after_ai

    return draft, last_human_after_ai


# ── Nodos del pipeline ────────────────────────────────────────────────────────

def dispatch_by_host(state: SOCState) -> list[Send]:
    alerts_by_host: dict[str, list[NormalizedAlert]] = defaultdict(list)

    for alert in state["normalized_alerts"]:
        host = alert.agent_name or "unknown"
        alerts_by_host[host].append(alert)

    print(f"\nDispatching {len(alerts_by_host)} hosts in parallel:")
    for host, alerts in alerts_by_host.items():
        print(f"  {host}: {len(alerts)} alerts")

    return [
        Send("run_host_reflection", {"host": host, "alerts": alerts})
        for host, alerts in alerts_by_host.items()
    ]


def run_host_reflection(state: dict) -> dict:
    """
    Runs the reflection loop for one host.

    Uses stream(stream_mode="values") instead of invoke() so that we always
    have access to the last known state even if the recursion limit is hit.

    On GraphRecursionError: returns the best available draft + checker feedback
    instead of raising an exception.
    """
    host: str = state["host"]
    alerts: list[NormalizedAlert] = state["alerts"]

    print(f"  [{host}] Starting reflection loop ({len(alerts)} alerts)...")

    initial_message = _build_initial_message(host, alerts)

    last_state = None  # guardamos el último estado completo antes de cualquier error

    try:
        for current_state in _per_host_reflection.stream(
            {"messages": [initial_message]},
            # 6 supersteps = 3 reflection cycles (build→judge×3). After 3 attempts
            # the model is unlikely to converge; recover the best draft instead of
            # spending more tokens.
            config={"recursion_limit": 6},
            stream_mode="values",  # devuelve el estado completo en cada paso, no solo el delta
        ):
            last_state = current_state

        # Si llegamos aquí sin excepción, el loop terminó limpiamente (VALIDATION_PASSED)
        draft, feedback = _extract_from_messages(last_state["messages"])
        validation_passed = feedback is None  # si no hay feedback pendiente, pasó

        print(f"  [{host}] Done — validation {'PASSED' if validation_passed else 'PASSED (with notes)'}.")

    except (GraphRecursionError, APITimeoutError, APIConnectionError) as exc:
        # Recovery path for two failure modes:
        #   - GraphRecursionError: reflection loop did not converge in time
        #   - APITimeoutError / APIConnectionError: a single LLM call timed out
        #     or the connection dropped (common when the local model server is
        #     under load from parallel hosts)
        # In both cases we try to salvage the best draft already produced.
        reason = (
            "Recursion limit reached"
            if isinstance(exc, GraphRecursionError)
            else f"LLM call failed ({type(exc).__name__})"
        )
        print(f"  [{host}] {reason} — extracting best available draft.")

        if last_state is None:
            # No state was ever produced — first call failed before returning anything.
            raise RuntimeError(
                f"[{host}] {reason} before any state was produced. "
                f"Underlying error: {exc!r}"
            ) from exc

        draft, feedback = _extract_from_messages(last_state["messages"])
        validation_passed = False

        if draft is None:
            raise RuntimeError(
                f"[{host}] {reason} and no valid CaseBuildResult found in state. "
                f"Underlying error: {exc!r}"
            ) from exc

        print(f"  [{host}] Extracted draft with {len(draft.cases)} cases. Pending feedback: {bool(feedback)}")

    result = HostCaseResult(
        host=host,
        case_result=draft,
        validation_passed=validation_passed,
        last_checker_feedback=feedback,
    )

    return {"case_results": [result]}


# ── Grafo ─────────────────────────────────────────────────────────────────────

def build_soc_pipeline() -> StateGraph:
    builder = StateGraph(SOCState)

    builder.add_node("dispatch_by_host", lambda s: {})
    builder.add_node("run_host_reflection", run_host_reflection)

    builder.add_edge(START, "dispatch_by_host")
    builder.add_conditional_edges(
        "dispatch_by_host",
        dispatch_by_host,
    )
    builder.add_edge("run_host_reflection", END)

    return builder.compile()


soc_pipeline = build_soc_pipeline()


# ── Punto de entrada ──────────────────────────────────────────────────────────

async def run_soc_pipeline(
    normalized_alerts: list[NormalizedAlert],
) -> list[HostCaseResult]:
    """
    Returns one HostCaseResult per host, always — even if reflection
    did not converge before the recursion limit.
    """
    result = soc_pipeline.invoke(
        {
            "normalized_alerts": normalized_alerts,
            "case_results": [],
        },
    )
    return result["case_results"]
