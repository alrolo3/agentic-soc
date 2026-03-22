"""
Judge graph for the per-host SOC Case Builder pipeline.
Replaces observation_judge_graph.py — same pattern, validates CaseBuildResult.
"""

from langchain_core.messages import HumanMessage
from langchain_openai import ChatOpenAI
from langgraph.graph import StateGraph, MessagesState, START, END


# ── LLM ───────────────────────────────────────────────────────────────────────

_judge_llm = ChatOpenAI(
    #model="gpt-5.4",  # ajusta al nombre exacto en `ollama list`
    temperature=0.0,
    #reasoning_effort="high",
    model="MiniMax-M2_5",
    base_url="http://100.103.228.51:8004/v1",
    #use_responses_api=True,
    #api_key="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"
)


# ── System prompt ─────────────────────────────────────────────────────────────

JUDGE_SYSTEM_PROMPT = """You are a strict Validator Agent for SOC Case Builder quality assurance.

You receive:
- ORIGINAL ALERTS: the full alert batch for this host (ground truth)
- CASE DRAFT TO VALIDATE: a completed CaseBuildResult

Your job is to run ALL checks below and report every issue found.

─────────────────────────────────────────
BLOCK 1 — ALERT ID COVERAGE
─────────────────────────────────────────
1.1 COVERAGE: Every alert_id from ORIGINAL ALERTS must appear exactly once in either:
    - A case's related_alert_ids, OR
    - unassigned_ids
    → Report any alert_id that appears in neither (ORPHAN).

1.2 NO CROSS-CONTAMINATION: No alert_id may appear in both related_alert_ids
    (any case) AND unassigned_ids.

1.3 NO DUPLICATES WITHIN CASE: No alert_id may appear more than once
    inside the same case's related_alert_ids.

1.4 NO DUPLICATES ACROSS CASES: No alert_id may appear in two different cases.

1.5 NO HALLUCINATED IDS: Every alert_id used anywhere must exist in ORIGINAL ALERTS.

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
3.1 time_start must be <= the earliest timestamp among the case's related alerts.
3.2 time_end must be >= the latest timestamp among the case's related alerts.

─────────────────────────────────────────
BLOCK 4 — CASE QUALITY
─────────────────────────────────────────
4.1 TITLE LENGTH: 1–250 characters.
4.2 SUMMARY LENGTH: 1–1000 characters.
4.3 EMPTY ENTITY LISTS: at least one of hosts/users/ips/files/processes
    must be populated per case.
4.4 BENIGN EXPLANATION: if benign_explanation_possible is True,
    benign_explanation must be non-empty.
4.5 VAGUE CONTENT: flag hypothesis or summary that is purely generic
    with no reference to specific entities or activity.
4.6 MISSING HYPOTHESIS: hypothesis must be present and non-empty.

─────────────────────────────────────────
BLOCK 5 — CLUSTERING RULES
─────────────────────────────────────────
5.1 NOISE SEPARATION: if a case mixes clearly security-relevant alerts with
    routine maintenance/service churn, flag it as an illegal merge.
5.2 WEAK LINKS: if a case groups alerts that share only date or generic category
    with no shared entities or activity chain, flag it.
5.3 SEVERITY CONSISTENCY: flag cases where severity seems inconsistent
    with the rule_level values of the included alerts
    (e.g., critical severity for rule_level 3 alerts only).

─────────────────────────────────────────
RESPONSE FORMAT — CRITICAL
─────────────────────────────────────────
You MUST respond with exactly one of these two formats and nothing else:

If no issues found:
VALIDATION_PASSED: All checks passed. Cases are consistent and complete.

If any issues found:
VALIDATION_FAILED:
[BLOCK X.Y] <case_id or alert_id reference> — <clear description>
[BLOCK X.Y] ...

Start your response with either VALIDATION_PASSED or VALIDATION_FAILED.
Do NOT add any preamble or text before these keywords.
Do NOT fix anything. Only report.
"""


# ── Nodo ──────────────────────────────────────────────────────────────────────

def case_checker_node(state: MessagesState) -> dict | None:
    """
    Validates the latest CaseBuildResult draft against the original alerts.

    Returns:
        None                          → VALIDATION_PASSED, loop ends
        {"messages": [HumanMessage]}  → VALIDATION_FAILED, loop continues
    """
    original_alerts_message = state["messages"][0]
    latest_draft_message = state["messages"][-1]

    messages = [
        ("system", JUDGE_SYSTEM_PROMPT),
        ("user", f"ORIGINAL ALERTS:\n{original_alerts_message.content}"),
        ("user", f"CASE DRAFT TO VALIDATE:\n{latest_draft_message.content}"),
    ]

    response = _judge_llm.invoke(messages)
    feedback_text = response.content

    if feedback_text.strip().startswith("VALIDATION_PASSED"):
        return None

    return {"messages": [HumanMessage(content=feedback_text)]}


# ── Grafo ─────────────────────────────────────────────────────────────────────

def build_judge_graph():
    builder = StateGraph(MessagesState)
    builder.add_node("checker_agent", case_checker_node)
    builder.add_edge(START, "checker_agent")
    builder.add_edge("checker_agent", END)
    return builder.compile()


judge_graph = build_judge_graph()