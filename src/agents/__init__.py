"""Agents subpackage — LLM client settings and guardrails for the SOC pipeline."""

from src.agents.settings import (
    client,
    model,
    THINKING_GENERAL_TASKS_MODEL_SETTINGS,
    PLANNER_MODEL_SETTINGS,
    INVESTIGATOR_MODEL_SETTINGS,
    REPORTER_MODEL_SETTINGS,
)
from src.agents.guardrails import (
    extract_known_ips,
    validate_extraction_consistency,
)

__all__ = [
    "client",
    "model",
    "THINKING_GENERAL_TASKS_MODEL_SETTINGS",
    "PLANNER_MODEL_SETTINGS",
    "INVESTIGATOR_MODEL_SETTINGS",
    "REPORTER_MODEL_SETTINGS",
    "extract_known_ips",
    "validate_extraction_consistency",
]
