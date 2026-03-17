"""
Backward-compatibility shim.

This module's content has been split into:
  - ``src/models/investigation.py`` — TriggeringAlertRef, HostPlan, PlannerHostContext, HostInvestigation
  - ``src/agents/settings.py``      — model settings constants, LLM client
  - ``src/agents/guardrails.py``    — planner guardrails
  - ``src/agents/hooks.py``         — DebugRunHooks, ReporterHooks
  - ``src/agents/reporter.py``      — reporter_agent, reporter_handoff
  - ``src/agents/investigator.py``  — investigator_agent
  - ``src/agents/planner.py``       — planner_agent
  - ``src/pipeline/runner.py``      — orchestrator, run_planner*, run_investigation, main*

All symbols are re-exported here so existing imports continue to work.
"""
# ruff: noqa: F401
from src.models.investigation import (
    TriggeringAlertRef,
    HostPlan,
    PlannerHostContext,
    HostInvestigation,
)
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
    planner_input_guardrail,
    planner_output_guardrail,
)
from src.agents.hooks import DebugRunHooks, ReporterHooks
from src.agents.reporter import reporter_agent, reporter_handoff
from src.agents.investigator import investigator_agent
from src.agents.planner import planner_agent
from src.pipeline.runner import (
    INVESTIGATION_MAX_TURNS_SENTINEL,
    planner_input_for_host,
    build_investigation_input,
    alerts_for_investigator,
    orchestrator,
    run_planner_for_host,
    run_planner,
    run_investigation,
    main,
    main_bk,
)

if __name__ == "__main__":
    import asyncio
    asyncio.run(main_bk())
