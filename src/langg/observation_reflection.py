"""
Reflection pipeline for SOC Incident Observation.

Assembles the assistant_graph and judge_graph using create_reflection_graph
from the langgraph-reflection library, and exposes the main entry point:
    run_extract_incident_observations()

Replaces the AgentAI SDK Runner.run() call in the original pipeline.
"""

import json

from dotenv import load_dotenv
from langchain_core.messages import AIMessage, HumanMessage


from src.langg.observation_judge_graph import judge_graph
from src.langg.observation_main_graph import assistant_graph
from src.langg.reflection import create_reflection_graph
from src.models import NormalizedAlert
from src.models.incidentV2 import IncidentObservationResultV2
# ── 1. Ensamblar el grafo de reflection ───────────────────────────────────────

reflection_app = create_reflection_graph(assistant_graph, judge_graph).compile()


# ── 2. Helpers ────────────────────────────────────────────────────────────────

def _build_initial_message(normalized_alerts: list[NormalizedAlert]) -> HumanMessage:
    """
    Converts the normalized alert batch into the first HumanMessage
    that kicks off the reflection loop.

    Equivalent to the payload_input dict passed to Runner.run() before.
    """
    payload = {
        "task": (
            "Extract incident observations from the provided alerts. "
            "Every alert_id must appear either in an observation's "
            "related_alert_ids or in dropped_alert_ids. "
            "No alert_id can be left unaccounted."
        ),
        "normalized_alerts": [
            a.model_dump(mode="json") for a in normalized_alerts
        ],
    }
    return HumanMessage(
        content=json.dumps(payload, ensure_ascii=False, indent=2)
    )


def _extract_final_result(invoke_result: dict) -> IncidentObservationResultV2:
    """
    Extracts and parses the final IncidentObservationResultV2 from the
    last AIMessage in the finished state.

    The approved draft is always the last AIMessage in the message history
    (the judge returned None on it, meaning it passed validation).
    """
    messages = invoke_result["messages"]

    for message in reversed(messages):
        if isinstance(message, AIMessage):
            return IncidentObservationResultV2.model_validate_json(message.content)

    raise ValueError(
        "No AIMessage found in the final reflection state. "
        "The pipeline may have failed before producing any output."
    )


# ── 3. Punto de entrada principal ─────────────────────────────────────────────

async def run_extract_incident_observations(
    normalized_alerts: list[NormalizedAlert],
) -> IncidentObservationResultV2:
    """
    Main entry point for the SOC observation pipeline.

    Replaces:
        await Runner.run(observation_agentV2, input=..., max_turns=8)

    Args:
        normalized_alerts: the full batch of normalized Wazuh alerts.

    Returns:
        A validated IncidentObservationResultV2 instance.
    """
    initial_message = _build_initial_message(normalized_alerts)

    invoke_result = reflection_app.invoke(
        {"messages": [initial_message]},
        config={"recursion_limit": 50},
        # recursion_limit=10 permite ~3-4 ciclos completos
        # assistant → judge → assistant → judge...
    )

    return _extract_final_result(invoke_result)