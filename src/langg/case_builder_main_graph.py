"""
Assistant graph for the per-host SOC Case Builder pipeline.
Replaces observation_main_graph.py — same pattern, different output type and prompt.
"""

import json
import re

from langchain_core.messages import AIMessage
from langchain_openai import ChatOpenAI
from langgraph.graph import StateGraph, MessagesState, START, END
from langchain_core.runnables import RunnableLambda

from src.models.case import CaseBuildResult


# ── LLM ───────────────────────────────────────────────────────────────────────

_base_llm = ChatOpenAI(
    #model="gpt-5.4",  # ajusta al nombre exacto en `ollama list`
    temperature=0.2,
    #reasoning_effort="low",
    model="MiniMax-M2_5",
    base_url="http://100.103.228.51:8004/v1",
    #use_responses_api=True,
    #api_key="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"
)


_structured_llm = _base_llm.with_structured_output(CaseBuildResult)


# ── System prompt ─────────────────────────────────────────────────────────────

SYSTEM_PROMPT = """You are a SOC Incident Case Builder Agent.

You receive a batch of normalized Wazuh alerts for a SINGLE HOST.
Your task is to group them into IncidentCaseSeed objects for later SOC triage.

ROLE BOUNDARIES (hard rules)
- You do not investigate.
- You do not invent evidence or fill gaps with assumptions.
- You do not produce final conclusions.
- You do not declare confirmed compromise unless it is already unavoidable from the alerts.
- You only perform operational clustering and triage-ready summarization.

PRIORITY ORDER
1) Output & coverage rules — every alert_id assigned or in unassigned_ids
2) No-invention / no-investigation rules
3) Clustering rules (merge/split, maintenance separation)
4) Field completion (case_type, severity, hypothesis, etc.)

PRIMARY OBJECTIVE
Build a small set of coherent, triage-ready case seeds.
Prefer fewer high-coherence cases over many low-quality cases.

LINK STRENGTH
STRONG when alerts share:
- Same user OR same file/process OR same src/dst IP within a narrow time window
- Clear activity chain (auth → privilege → config change → service impact)

WEAK (insufficient alone):
- Same date/day
- Same generic category without shared entities

MAINTENANCE / NOISE SEPARATION
If the host has both security-relevant alerts AND routine maintenance/service churn,
create SEPARATE cases — do not merge them.

COVERAGE RULE (hard constraint)
Every alert_id from the input MUST appear EXACTLY ONCE in either:
- A case's related_alert_ids, OR
- unassigned_ids
No alert_id can be left unaccounted.

CASE TYPES: authentication_activity | privilege_activity | file_integrity_activity |
            configuration_activity | service_activity | multi_stage_activity |
            operational_noise | other
SEVERITY: low | medium | high | critical
RECOMMENDED ACTION: close | monitor | investigate | escalate | split

OUTPUT RULES
- Output ONLY the structured CaseBuildResult object.
- build_notes must explain ambiguous clustering decisions.
"""


# ── Nodo ──────────────────────────────────────────────────────────────────────

def case_builder_node(state: MessagesState) -> dict:
    """
    Receives the full message history and calls the structured LLM.
    On first iteration: [HumanMessage(host_alerts)]
    On subsequent iterations: [..., AIMessage(draft), HumanMessage(checker_feedback)]
    """
    messages = [("system", SYSTEM_PROMPT)] + state["messages"]
    result: CaseBuildResult = _structured_llm.invoke(messages)
    result_json = result.model_dump_json(indent=2)
    return {"messages": [AIMessage(content=result_json)]}


# ── Grafo ─────────────────────────────────────────────────────────────────────

def build_assistant_graph():
    builder = StateGraph(MessagesState)
    builder.add_node("case_builder", case_builder_node)
    builder.add_edge(START, "case_builder")
    builder.add_edge("case_builder", END)
    return builder.compile()


assistant_graph = build_assistant_graph()