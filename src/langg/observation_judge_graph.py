"""
Judge graph for the SOC Observation pipeline.

This graph is the "critique agent" in the reflection architecture.
It receives the full message history (original alerts + latest draft),
validates the draft against the original alerts, and either:
  - Returns None              → VALIDATION_PASSED (loop ends)
  - Returns a HumanMessage    → VALIDATION_FAILED with issues (loop continues)
"""
from dotenv import load_dotenv
from langchain_core.messages import HumanMessage
from langchain_ollama import ChatOllama
from langchain_openai import ChatOpenAI
from langgraph.graph import StateGraph, MessagesState, START, END


# ── 1. LLM ────────────────────────────────────────────────────────────────────

_judge_llm = ChatOpenAI(
    model="gpt-5.4",  # ajusta al nombre exacto en `ollama list`
    temperature=0.5,
    #base_url="http://100.103.228.51:1234/v1",
    #use_responses_api=True,
    api_key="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"
)



# ── 2. System prompt ──────────────────────────────────────────────────────────
# Mismo contenido que las instructions de tu observation_checker_agentV2

JUDGE_SYSTEM_PROMPT = """
You are a strict Reflection/Validator Agent for SOC observation quality assurance.

You receive:
- ORIGINAL ALERTS: the full original alert batch (ground truth)
- OBSERVATION DRAFT TO VALIDATE: a completed IncidentObservationResultV2

Your job is to run ALL checks below and report every issue found.

─────────────────────────────────────────
BLOCK 1 — ALERT ID EXHAUSTIVENESS
─────────────────────────────────────────
1.1 COVERAGE: Every alert_id from ORIGINAL ALERTS must appear in exactly one of:
    - An observation's related_alert_ids, OR
    - dropped_alert_ids
    → Report any alert_id that appears in neither (ORPHAN).

1.2 NO CROSS-CONTAMINATION: No alert_id may appear in both related_alert_ids
    (any observation) AND dropped_alert_ids.

1.3 NO DUPLICATES WITHIN OBSERVATION: No alert_id may appear more than once
    inside the same observation's related_alert_ids.

1.4 NO DUPLICATES ACROSS OBSERVATIONS: No alert_id may appear in two different
    observations.

1.5 NO HALLUCINATED IDS: Every alert_id used anywhere in the output must exist
    in ORIGINAL ALERTS.

─────────────────────────────────────────
BLOCK 2 — ENTITY ACCURACY
─────────────────────────────────────────
2.1 HOSTS: hosts should reflect the agent_name values of the related alerts.
2.2 USERS: users should reflect data_srcuser and/or data_dstuser values.
2.3 IPs: ips should reflect agent_ip, data_srcip, and/or data_dstip values.
2.4 FILES: files should reflect syscheck_path values from related alerts.
2.5 PROCESSES: processes should reflect process references found in
    rule_description, data_win_system_message, or rule_groups.

─────────────────────────────────────────
BLOCK 3 — TEMPORAL CONSISTENCY
─────────────────────────────────────────
3.1 time_start must be <= the earliest timestamp among related alerts.
3.2 time_end must be >= the latest timestamp among related alerts.

─────────────────────────────────────────
BLOCK 4 — MERGING RULE VIOLATIONS
─────────────────────────────────────────
4.1 MIXED HOSTS: multi-host activity must be acknowledged in the summary.
4.2 MIXED PLATFORMS: mixing Windows and Linux alerts needs justification.
4.3 MIXED ACTIVITY PATTERNS: very different rule_groups or mitre_tactic
    values in one observation need a clear unified narrative.

─────────────────────────────────────────
BLOCK 5 — OBSERVABLE QUALITY
─────────────────────────────────────────
5.1 TITLE LENGTH: 1–180 characters.
5.2 SUMMARY LENGTH: 1–800 characters.
5.3 EMPTY ENTITY LISTS: at least one of hosts/users/ips/files/processes
    must be populated.
5.4 BENIGN EXPLANATION: if benign_explanation_possible is True,
    benign_explanation must be non-empty.
5.5 VAGUE SUMMARIES: no generic summaries with no specific entities.

─────────────────────────────────────────
BLOCK 6 — DROPPED ALERT QUALITY
─────────────────────────────────────────
6.1 WRONGLY DROPPED: flag dropped alerts with rule_level >= 10.
6.2 MITRE DROPPED: flag dropped alerts with non-empty mitre_id or mitre_tactic.

─────────────────────────────────────────
RESPONSE FORMAT — CRITICAL
─────────────────────────────────────────
You MUST respond with exactly one of these two formats and nothing else:

If no issues found:
VALIDATION_PASSED: All checks passed. Observations are consistent and complete.

If any issues found:
VALIDATION_FAILED:
[BLOCK X.Y] <observation_id or alert_id reference> — <clear description>
[BLOCK X.Y] ...

Start your response with either VALIDATION_PASSED or VALIDATION_FAILED.
Do NOT add any preamble, explanation, or text before these keywords.
Do NOT fix anything. Only report.
"""


# ── 3. Nodo ───────────────────────────────────────────────────────────────────

def judge_node(state: MessagesState) -> dict | None:
    """
    Validates the latest observation draft against the original alerts.

    Returns:
        None                          → VALIDATION_PASSED, loop ends
        {"messages": [HumanMessage]}  → VALIDATION_FAILED, loop continues
    """
    # Los alerts originales están siempre en el primer mensaje
    original_alerts_message = state["messages"][0]

    # El draft más reciente está siempre en el último mensaje
    latest_draft_message = state["messages"][-1]

    messages = [
        ("system", JUDGE_SYSTEM_PROMPT),
        ("user", f"ORIGINAL ALERTS:\n{original_alerts_message.content}"),
        ("user", f"OBSERVATION DRAFT TO VALIDATE:\n{latest_draft_message.content}"),
    ]

    response = _judge_llm.invoke(messages)
    feedback_text = response.content

    print(feedback_text)
    if feedback_text.strip().startswith("VALIDATION_PASSED"):
        return None  # señal de parada para create_reflection_graph

    return {
        "messages": [
            HumanMessage(content=feedback_text)
        ]
    }


# ── 4. Grafo ──────────────────────────────────────────────────────────────────

def build_judge_graph():
    builder = StateGraph(MessagesState)
    builder.add_node("checker_agent", judge_node)
    builder.add_edge(START, "checker_agent")
    builder.add_edge("checker_agent", END)
    return builder.compile()


judge_graph = build_judge_graph()
