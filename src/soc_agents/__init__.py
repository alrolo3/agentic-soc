"""Agents subpackage — planner, investigator, reporter, guardrails, and hooks."""

from src.soc_agents.settings import (
    client,
    model,
    THINKING_GENERAL_TASKS_MODEL_SETTINGS,
    PLANNER_MODEL_SETTINGS,
    INVESTIGATOR_MODEL_SETTINGS,
    REPORTER_MODEL_SETTINGS,
)
from src.soc_agents.hooks import DebugRunHooks, ReporterHooks
from src.soc_agents.guardrails import (
    extract_known_ips,
    planner_input_guardrail,
    planner_output_guardrail,
)
from src.soc_agents.reporter import reporter_agent, reporter_handoff
from src.soc_agents.investigator import investigator_agent
from src.soc_agents.planner import planner_agent

__all__ = [
    "client",
    "model",
    "THINKING_GENERAL_TASKS_MODEL_SETTINGS",
    "PLANNER_MODEL_SETTINGS",
    "INVESTIGATOR_MODEL_SETTINGS",
    "REPORTER_MODEL_SETTINGS",
    "DebugRunHooks",
    "ReporterHooks",
    "extract_known_ips",
    "planner_input_guardrail",
    "planner_output_guardrail",
    "reporter_agent",
    "reporter_handoff",
    "investigator_agent",
    "planner_agent",
]
