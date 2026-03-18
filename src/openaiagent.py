"""
Backward-compatibility shim.

This module's content has been split into:
  - ``src/models/investigation.py`` — TriggeringAlertRef, HostPlan, PlannerHostContext, HostInvestigation
  - ``src/soc_agents/settings.py``      — model settings constants, LLM client
  - ``src/soc_agents/guardrails.py``    — planner guardrails
  - ``src/soc_agents/hooks.py``         — DebugRunHooks, ReporterHooks
  - ``src/soc_agents/reporter.py``      — reporter_agent, reporter_handoff
  - ``src/soc_agents/investigator.py``  — investigator_agent
  - ``src/soc_agents/planner.py``       — planner_agent
  - ``src/pipeline/runner.py``      — orchestrator, run_planner*, run_investigation, main*

All symbols are re-exported here so existing imports continue to work.
"""
from src.pipeline import main_bk

if __name__ == "__main__":
    import asyncio
    asyncio.run(main_bk())
