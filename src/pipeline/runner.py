"""
SOC pipeline orchestration and entry-point helpers.

Provides:

* :func:`orchestrator` — fetch and group the latest 24 h alerts.
* :func:`run_planner_for_host` — run the Planner agent for a single host.
* :func:`run_planner` — run the Planner across all grouped hosts sequentially.
* :func:`run_investigation` — run the Investigator → Reporter pipeline for a
  single host plan.
* :func:`main` — lightweight CLI smoke-test entry point.
* :func:`main_bk` — full async pipeline entry point (plan → investigate → report).
"""

import asyncio
import json
import time
from typing import Any

from agents import MaxTurnsExceeded, Runner
from agents import InputGuardrailTripwireTriggered, OutputGuardrailTripwireTriggered

from src.models.alerts import AlertRecord, group_alerts_by_host
from src.models.investigation import HostPlan, HostInvestigation, PlannerHostContext
from src.tools.alert_tools import get_latest_24h_alerts_wazuh
from src.tools.connections import get_wazuh_connection
from src.wazuh.api import WazuhAPISyscollector
from src.soc_agents.planner import planner_agent
from src.soc_agents.investigator import investigator_agent
from src.soc_agents.reporter import reporter_agent
from src.soc_agents.hooks import DebugRunHooks, ReporterHooks

# Attach reporter hooks on import so they are always active.
reporter_agent.hooks = ReporterHooks()

INVESTIGATION_MAX_TURNS_SENTINEL = "__INVESTIGATION_MAX_TURNS_REACHED__"


# ---------------------------------------------------------------------------
# Input helpers
# ---------------------------------------------------------------------------

def planner_input_for_host(host: str, alerts: list[AlertRecord]) -> str:
    """Serialise host + alerts into the JSON string fed to the Planner."""
    payload = {
        "host": host,
        "alerts_for_host": [alert.model_dump() for alert in alerts],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def build_investigation_input(plan: HostPlan, host_alerts: list[AlertRecord]) -> str:
    """Serialise a plan + host alerts into the JSON string fed to the Investigator."""
    payload = {
        "task": (
            "Investigate this host using the provided plan and alerts. "
            "Gather evidence with tools, then hand off to the reporter."
        ),
        "host": plan.host,
        "plan": plan.model_dump(),
        "host_alerts": [alert.model_dump() for alert in host_alerts],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def alerts_for_investigator(alerts: list[AlertRecord]) -> list[dict[str, Any]]:
    """Convert a list of :class:`AlertRecord` objects to plain dicts."""
    return [alert.model_dump() for alert in alerts]


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

def orchestrator() -> dict[str, list[AlertRecord]]:
    """Fetch and group the latest 24 h Wazuh alerts by host."""
    return group_alerts_by_host(get_latest_24h_alerts_wazuh())


# ---------------------------------------------------------------------------
# Planner runner
# ---------------------------------------------------------------------------

async def run_planner_for_host(host: str, alerts: list[AlertRecord]) -> HostPlan:
    """Run the Planner agent for a single host and return the resulting plan."""
    planner_input = planner_input_for_host(host, alerts)

    try:
        result = await Runner.run(
            planner_agent,
            input=planner_input,
            context=PlannerHostContext(host=host, alerts=alerts),
            hooks=DebugRunHooks(),
            max_turns=8,
        )
        return result.final_output

    except InputGuardrailTripwireTriggered as e:
        print("\n[PLANNER INPUT GUARDRAIL TRIGGERED]")
        print("Output info:", e.guardrail_result.output.output_info)
        raise

    except OutputGuardrailTripwireTriggered as e:
        print("\n[PLANNER OUTPUT GUARDRAIL TRIGGERED]")
        print("planner_input:", planner_input)
        print("Output info:", e.guardrail_result.output.output_info)
        raise


async def run_planner(grouped_alerts: dict[str, list[AlertRecord]]) -> list[HostPlan]:
    """Run the Planner for every host in *grouped_alerts* sequentially."""
    host_plans: list[HostPlan] = []

    for host, alerts in grouped_alerts.items():
        print(f"[PLANNER HOST START] host={host}")
        plan = await run_planner_for_host(host, alerts)
        host_plans.append(plan)
        print(f"[PLANNER HOST END] host={host}")

    return host_plans


# ---------------------------------------------------------------------------
# Investigation runner
# ---------------------------------------------------------------------------

async def run_investigation(
    plan: HostPlan,
    grouped_alerts: dict[str, list[AlertRecord]],
) -> HostInvestigation:
    """Run the Investigator → Reporter pipeline for a single host plan."""
    host_alerts = grouped_alerts.get(plan.host, [])
    investigation_input = build_investigation_input(plan, host_alerts)

    try:
        result = await Runner.run(
            investigator_agent,
            input=investigation_input,
            hooks=DebugRunHooks(),
            max_turns=32,
        )

        print("FINAL OUTPUT TYPE:", type(result.final_output).__name__)
        print("FINAL OUTPUT:", result.final_output)

        if isinstance(result.final_output, HostInvestigation):
            return result.final_output

        reporter_input = result.to_input_list() + [
            {
                "role": "user",
                "content": (
                    "Produce exactly one HostInvestigation object from the full history above. "
                    "Do not invent evidence. If something is missing, write 'No evidence gathered'."
                ),
            }
        ]

    except MaxTurnsExceeded:
        print(f"[MAX TURNS EXCEEDED] host={plan.host}")

        reporter_input = [
            {
                "role": "user",
                "content": investigation_input,
            },
            {
                "role": "user",
                "content": (
                    "The investigator reached the maximum number of turns before finishing. "
                    "Produce exactly one HostInvestigation object using only the information "
                    "provided above. Do not invent evidence. If something is missing, write "
                    "'No evidence gathered'."
                ),
            },
        ]

    reporter_result = await Runner.run(
        reporter_agent,
        input=reporter_input,
        hooks=DebugRunHooks(),
        max_turns=4,
    )

    return reporter_result.final_output


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------

async def main_bk() -> None:
    """Full async pipeline: fetch alerts → plan → investigate → report."""
    grouped_alerts = orchestrator()

    for host, host_alerts in grouped_alerts.items():
        print(f"{host} -> {len(host_alerts)} alertas")

    print("=" * 60)
    print("[RUN START] Planner")
    t0 = time.perf_counter()

    host_plans = await run_planner(grouped_alerts)

    print("\n===== HOST PLANS =====\n")
    print(len(host_plans), "host plans generated")
    for plan in host_plans:
        print(plan.model_dump_json(indent=2))

    print("\n" + "=" * 60)
    print("[RUN START] Investigations via investigator -> reporter handoff")

    investigations: list[HostInvestigation] = []

    for plan in host_plans:
        print(f"[INVESTIGATION START] host={plan.host}")
        inv = await run_investigation(plan, grouped_alerts)
        investigations.append(inv)
        print(f"[INVESTIGATION END] host={plan.host}")

    elapsed = time.perf_counter() - t0
    print(f"[ALL DONE] total_elapsed={elapsed:.2f}s")
    print("=" * 60)

    print("\n===== HOST INVESTIGATIONS =====\n")
    for inv in investigations:
        print(inv.model_dump_json(indent=2))


def main() -> None:
    """Lightweight CLI smoke-test: fetch alerts and query syscollector."""
    import json as _json

    alerts = get_latest_24h_alerts_wazuh()
    print(alerts)
    grouped = group_alerts_by_host(alerts)

    for host, host_alerts in grouped.items():
        print(f"{host} -> {len(host_alerts)} alertas")

    conn = get_wazuh_connection()
    syscollector = WazuhAPISyscollector(conn)

    print(syscollector.list_endpoints())
    info = _json.dumps(syscollector.fetch("003", "users"), indent=2)
    print(info)


if __name__ == "__main__":
    asyncio.run(main_bk())
