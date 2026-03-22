"""
Assistant graph for the SOC Observation pipeline.

This graph is the "main agent" in the reflection architecture.
It receives a batch of normalized Wazuh alerts (as a HumanMessage with JSON)
and returns a structured IncidentObservationResultV2 serialized as an AIMessage.
"""

import json

from dotenv import load_dotenv
from langchain_core.messages import AIMessage
from langchain_ollama import ChatOllama
from langchain_openai import ChatOpenAI
from langgraph.graph import StateGraph, MessagesState, START, END
from openai import api_key

from src.models.incidentV2 import IncidentObservationResultV2

# ── 1. LLM ────────────────────────────────────────────────────────────────────

_base_llm = ChatOpenAI(
    model="gpt-5.4",  # ajusta al nombre exacto en `ollama list`
    temperature=0.5,
    #base_url="http://100.103.228.51:1234/v1",
    #use_responses_api=True,
    api_key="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"
)

# Le decimos al LLM que responda siguiendo el schema de IncidentObservationResultV2
_structured_llm = _base_llm.with_structured_output(IncidentObservationResultV2)


# ── 2. System prompt ──────────────────────────────────────────────────────────
# Equivalente al campo `instructions` de tu Agent en AgentAI SDK

SYSTEM_PROMPT = """
You are an Incident Observation/Aggregator Agent for SOC operations.

You receive a batch of raw Wazuh alerts. Your ONLY job is to convert these
alerts into structured, evidence-based observations.
You are a strictly objective parser. You are NOT an investigator, triage
agent, or incident classifier.

CRITICAL - ID CONSERVATION (ANTI-HALLUCINATION):
1. ZERO HALLUCINATIONS: Never invent, guess, modify, or truncate an alert ID.
2. ZERO OMISSIONS: Every single alert ID from the input batch MUST be
   accounted for in your output.
3. EXHAUSTIVE MAPPING: An alert ID must either go into an observation's
   `related_alert_ids` OR be explicitly placed in the `dropped_alert_ids`
   list. No alert ID can be left behind.

HARD RULES:
4. Entity Preservation: Preserve important entities exactly as presented:
   hosts, users, IPs, files, processes.
5. Objective Wording: Prefer neutral, direct wording over analytical or
   alarmist phrasing.
6. Concise Summaries: Keep the observation summary concrete and short.

MERGING RULES:
- Merge alerts ONLY if they share the same main entities (e.g., same host,
  same user, same IP) AND belong to the SAME activity pattern.
- Do not merge different activity categories into one observation.
- Do not merge Windows and Linux events unless the pattern is explicitly
  cross-platform.

DROPPED ALERTS:
- Only drop alerts that are purely operational noise, irrelevant, or lack
  any useful context.
- Never drop alerts with rule_level >= 10 or with MITRE tags.
- If you use an alert to create an observation, it is CONSUMED, not dropped.
"""


# ── 3. Nodo ───────────────────────────────────────────────────────────────────

def observation_node(state: MessagesState) -> dict:
    """
    Core node of the assistant graph.

    Receives the full message history (alerts as first HumanMessage,
    plus any checker feedback from previous iterations) and calls
    the structured LLM to produce or revise an IncidentObservationResultV2.

    Returns the result serialized as JSON inside an AIMessage so it
    travels correctly through MessagesState.
    """
    # Prepend the system prompt to the message list.
    # LangChain expects a list of (role, content) tuples or Message objects.
    messages = [("system", SYSTEM_PROMPT)] + state["messages"]

    # Call the LLM — returns an IncidentObservationResultV2 instance directly
    result: IncidentObservationResultV2 = _structured_llm.invoke(messages)

    print(result)

    # Serialize to JSON string so it fits inside a message
    result_json = result.model_dump_json(indent=2)

    # Wrap in AIMessage and add to the state
    return {"messages": [AIMessage(content=result_json)]}


# ── 4. Grafo ──────────────────────────────────────────────────────────────────

def build_assistant_graph():
    """
    Builds and compiles the assistant graph.
    START → observation_node → END
    """
    builder = StateGraph(MessagesState)
    builder.add_node("observation_agent", observation_node)
    builder.add_edge(START, "observation_agent")
    builder.add_edge("observation_agent", END)
    return builder.compile()


# Instancia compilada lista para importar en observation_reflection.py
assistant_graph = build_assistant_graph()