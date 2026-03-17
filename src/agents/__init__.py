"""Agents subpackage — planner, investigator, reporter, guardrails, and hooks."""

from src.agents.settings import (
    client,
    model,
    THINKING_GENERAL_TASKS_MODEL_SETTINGS,
    PLANNER_MODEL_SETTINGS,
    INVESTIGATOR_MODEL_SETTINGS,
    REPORTER_MODEL_SETTINGS,
)
from src.agents.hooks import DebugRunHooks, ReporterHooks
from src.agents.guardrails import (
    extract_known_ips,
    planner_input_guardrail,
    planner_output_guardrail,
)
from src.agents.reporter import reporter_agent, reporter_handoff
from src.agents.investigator import investigator_agent
from src.agents.planner import planner_agent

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
