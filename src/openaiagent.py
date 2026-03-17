"""
SOC N1 Analyst — OpenAI Agents SDK runner (Phase 0: frozen baseline).

Debug hooks log every significant lifecycle event to stdout so that the
flow of a Runner.run() call is fully observable:

  [AGENT START]  <agent_name>
  [TOOL START]   <tool_name>  args=<input_json>
  [TOOL END]     <tool_name>  result_preview=<first 300 chars>
  [AGENT END]    <agent_name>  output_type=<type>

result.final_output is the agent's last text response (a plain str when the
model produces a text message as the final turn, or a structured Pydantic
model instance when output_type is set on the Agent).  For this baseline the
type is always str.
"""

import asyncio
import json
import re
import time
from typing import Any, cast

from agents import Agent, Runner, RunHooks, RunContextWrapper, ModelSettings, OpenAIResponsesModel, handoff, AgentHooks, \
    RunErrorHandlerInput, RunErrorHandlerResult, input_guardrail, GuardrailFunctionOutput, output_guardrail, \
    OutputGuardrailTripwireTriggered, InputGuardrailTripwireTriggered
from agents import OpenAIChatCompletionsModel
from agents.extensions.handoff_prompt import RECOMMENDED_PROMPT_PREFIX
from dotenv import load_dotenv
from openai import AsyncOpenAI
from openai.types import Reasoning
from pydantic import BaseModel, Field
from pydantic.dataclasses import dataclass

from src.wazuhapi import WazuhAPISyscollector
from toolset import group_alerts_by_host, AlertRecord, get_wazuh_connection, search_host_historical_logs, \
    list_available_log_search_fields, list_available_host_info_categories, search_host_system_details, \
    get_latest_24h_alerts_wazuh

INVESTIGATION_MAX_TURNS_SENTINEL = "__INVESTIGATION_MAX_TURNS_REACHED__"

# ---------------------------------------------------------------------------
# LLM client & model
# ---------------------------------------------------------------------------

from pydantic import BaseModel, Field, field_validator, model_validator


THINKING_GENERAL_TASKS_MODEL_SETTINGS = ModelSettings(
    temperature=1.0,
    top_p=0.95,
    presence_penalty=1.5,
    max_tokens=32768,
    extra_body={
        "top_k": 20,
        "min_p": 0.0,
        "repetition_penalty": 1.0,
    }
)


PLANNER_MODEL_SETTINGS = ModelSettings(
    temperature=0.7,
    top_p=0.95,
    verbosity="low",
    presence_penalty=0.2,
    max_tokens=32768,
    extra_body={
        "top_k": 20,
        "min_p": 0.0,
        "repetition_penalty": 1.0,
    }
)

INVESTIGATOR_MODEL_SETTINGS = ModelSettings(
    temperature=0.6,
    top_p=0.95,
    presence_penalty=0.0,
    max_tokens=32768,
    extra_body={
        "top_k": 20,
        "min_p": 0.0,
        "repetition_penalty": 1.0,
    }
)

REPORTER_MODEL_SETTINGS = ModelSettings(
    temperature=0.3,
    top_p=0.95,
    presence_penalty=0.0,
    max_tokens=32768,
    verbosity="low",
    extra_body={
        "top_k": 20,
        "min_p": 0.0,
        "repetition_penalty": 1.0,
    }
)

load_dotenv()

class TriggeringAlertRef(BaseModel):
    alert_id: str

class HostPlan(BaseModel):
    host: str
    triggering_alerts: list[str] = Field(min_length=1)
    alert_summary: str = Field(min_length=1)
    hypotheses: list[str] = Field(min_length=1)
    hunting_objectives: list[str] = Field(min_length=1)
    evidence_to_collect: list[str] = Field(min_length=1)
    success_criteria: list[str] = Field(min_length=1)
    priority: int = Field(ge=1, le=5)

    @field_validator("host")
    @classmethod
    def host_must_not_be_empty(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("host cannot be empty")
        return v

    @field_validator("hypotheses")
    @classmethod
    def hypotheses_must_include_benign_option(cls, v: list[str]) -> list[str]:
        benign_markers = [
            "false positive",
            "benign",
            "admin activity",
            "it admin",
            "misconfiguration",
            "legitimate",
            "maintenance",
        ]
        joined = " ".join(x.lower() for x in v)
        if not any(marker in joined for marker in benign_markers):
            raise ValueError("hypotheses must include at least one benign/false-positive hypothesis")
        return v

    @model_validator(mode="after")
    def no_empty_strings_in_lists(self):
        for field_name in [
            "triggering_alerts",
            "hypotheses",
            "hunting_objectives",
            "evidence_to_collect",
            "success_criteria",
        ]:
            values = getattr(self, field_name)
            if any(not str(x).strip() for x in values):
                raise ValueError(f"{field_name} contains empty items")
        return self

@dataclass
class PlannerHostContext:
    host: str
    alerts: list[AlertRecord]

class HostInvestigation(BaseModel):
    host: str = Field(
        description="The exact hostname or identifier of the investigated machine."
    )
    scope: str = Field(
        description="The specific focus area of the investigation, derived from the HostPlan."
    )
    evidence: list[str] = Field(
        default_factory=list,
        description="Concrete data (log snippets, active ports, processes) retrieved EXCLUSIVELY via tools. DO NOT hallucinate evidence. If tools return nothing, state 'No evidence found'."
    )
    hypotheses_tested: list[str] = Field(
        default_factory=list,
        description="Which hypotheses from the plan were actively investigated, and whether they were confirmed or disproved."
    )
    findings: list[str] = Field(
        default_factory=list,
        description="Factual observations deduced strictly from the gathered evidence."
    )
    verdict: str = Field(
        description="Final conclusion regarding the host (e.g., 'True Positive - Compromised', 'False Positive - Benign', 'Inconclusive')."
    )
    confidence: str = Field(
        description="Confidence level in the verdict (e.g., 'Low', 'Medium', 'High') based on the quality of evidence gathered."
    )
    next_actions: list[str] = Field(
        default_factory=list,
        description="Recommended escalation steps, containment actions, or further tracking."
    )

def alerts_for_investigator(alerts: list[AlertRecord]) -> list[dict]:
    return [alert.model_dump() for alert in alerts]

def on_investigator_max_turns(_data: RunErrorHandlerInput[None]) -> RunErrorHandlerResult:
    return RunErrorHandlerResult(
        final_output=INVESTIGATION_MAX_TURNS_SENTINEL,
        include_in_history=False,
    )

def build_investigation_input(plan: HostPlan, host_alerts: list[AlertRecord]) -> str:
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


def planner_input_for_host(host: str, alerts: list[AlertRecord]) -> str:
    payload = {
        "host": host,
        "alerts_for_host": [alert.model_dump() for alert in alerts],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)

client = AsyncOpenAI(
    base_url="http://192.168.8.166:1234/v1",
    api_key="dummy-key",
)

model = OpenAIChatCompletionsModel(
    "unsloth/qwen3.5-35b-a3b",
    openai_client=client,
)

@input_guardrail(run_in_parallel=False)
async def planner_input_guardrail(
    ctx: RunContextWrapper[PlannerHostContext],
    agent: Agent,
    input_data,
) -> GuardrailFunctionOutput:
    host = ctx.context.host
    alerts = ctx.context.alerts

    if not host or not host.strip():
        return GuardrailFunctionOutput(
            output_info={"reason": "host is empty"},
            tripwire_triggered=True,
        )

    if not alerts:
        return GuardrailFunctionOutput(
            output_info={
                "reason": "alerts list is empty",
                "host": host,
            },
            tripwire_triggered=True,
        )

    return GuardrailFunctionOutput(
        output_info={
            "host": host,
            "alert_count": len(alerts),
        },
        tripwire_triggered=False,
    )



def extract_known_ips(alerts: list[AlertRecord]) -> set[str]:
    ip_pattern = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    ips = set()

    for alert in alerts:
        ips.update(ip_pattern.findall(str(alert.model_dump())))

    return ips


@output_guardrail
async def planner_output_guardrail(
    ctx: RunContextWrapper[PlannerHostContext],
    agent: Agent,
    output: HostPlan,
) -> GuardrailFunctionOutput:
    expected_host = ctx.context.host
    alerts = ctx.context.alerts

    # 1) exact host
    if output.host != expected_host:
        return GuardrailFunctionOutput(
            output_info={
                "reason": "returned host does not match requested host",
                "expected_host": expected_host,
                "returned_host": output.host,
            },
            tripwire_triggered=True,
        )

    # 3) triggering_alerts must reference real alerts
    valid_alert_ids = {alert.alert_id for alert in alerts}

    invalid_triggering_alerts = [
        ref for ref in output.triggering_alerts
        if ref not in valid_alert_ids
    ]

    if invalid_triggering_alerts:
        return GuardrailFunctionOutput(
            output_info={
                "reason": "triggering_alerts must contain only exact alert_id values from alerts_for_host",
                "invalid_triggering_alerts": invalid_triggering_alerts,
                "valid_alert_ids": sorted(valid_alert_ids),
            },
            tripwire_triggered=True,
        )

    # 4) alert_summary must not invent unknown IPs
    known_ips = extract_known_ips(alerts)
    summary_ips = set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", output.alert_summary))
    invented_ips = [ip for ip in summary_ips if ip not in known_ips]

    if invented_ips:
        return GuardrailFunctionOutput(
            output_info={
                "reason": "alert_summary contains IPs not present in source alerts",
                "invented_ips": invented_ips,
            },
            tripwire_triggered=True,
        )

    return GuardrailFunctionOutput(
        output_info={
            "host": expected_host,
            "validated": True,
        },
        tripwire_triggered=False,
    )

# ---------------------------------------------------------------------------
# Agent
# ---------------------------------------------------------------------------


planner_agent = Agent(
    name="Senior Cyber Analyst Planner",
    instructions=(
        "You are a pragmatic, highly realistic Senior SOC Incident Response Planner. "
        "You will receive raw security alerts for exactly one host.\n\n"

        "Your job is to prepare a grounded, realistic investigation plan for a Tier 1 Threat Hunter. "
        "Create exactly ONE HostPlan for the host provided.\n\n"

        "HUNTER TOOLSET CONSTRAINTS (KNOW YOUR INVESTIGATOR'S LIMITS):\n"
        "The N1 Threat Hunter ONLY has access to the following remote data sources:\n"
        "1. Wazuh Historical Logs (wazuh-archives-*): Searchable by specific JSON fields in the target host.\n"
        "2. Wazuh Syscollector: Static host state limited to -> hardware, os, packages, ports, processes, netaddr, netiface, netproto, users, groups, hotfixes.\n"
        "DO NOT instruct the hunter to run manual CLI commands, check 'journalctl', 'syslog', or access raw local files directly.\n\n"

        "DATA SCHEMA INSTRUCTIONS (HOW TO FILL THE HOSTPLAN):\n"
        "- host: The exact hostname (agent.name) of the machine.\n"
        "- triggering_alerts: MUST be a list of exact source alert_id values from alerts_for_host. "
        "Return the exact alert_id strings exactly as provided in alerts_for_host. "
        "Do NOT use rule_id, do NOT use rule_description, do NOT combine ID and description.\n" 
        "- alert_summary: A factual, strictly evidence-based summary of what the alerts actually indicate. No speculation.\n"
        "- hypotheses: Plausible explanations. You MUST include at least one benign/false-positive hypothesis.\n"
        "- hunting_objectives: Clear goals for the N1 threat hunter.\n"
        "- evidence_to_collect: Specific artifacts the investigator should hunt for. STRICT RULE: You MUST restrict these artifacts ONLY to what can be queried via the Wazuh Historical Logs or the Wazuh Syscollector categories listed above.\n"
        "- success_criteria: What factual conclusions must be reached to close this plan.\n"
        "- priority: MUST be an integer from 1 to 5. NEVER output 0.\n\n"

        "ANALYTICAL GUARDRAILS:\n"
        "1. GROUNDING: Base your entire plan STRICTLY on the alerts provided.\n"
        "2. NO HALLUCINATION: Do not invent missing logs, nonexistent alerts, or imaginary IP addresses.\n"
        "3. EXECUTABLE PLANS: Every piece of evidence requested must be fetchable via the restricted toolset.\n"
        "4. PLAN ONLY: Do not attempt to query logs or solve the alerts yourself.\n"
        "5. Return a single HostPlan object only. Do not wrap it in a list. Do not wrap it in {'response': ...}."
    ),
    model=model,
    #model_settings=ModelSettings(reasoning=Reasoning(effort="high"), verbosity="low"),
    model_settings=PLANNER_MODEL_SETTINGS,
    output_type=HostPlan,
    input_guardrails=[planner_input_guardrail],
    output_guardrails=[planner_output_guardrail],
)


reporter_agent = Agent(
    name="SOC N1 Reporter",
    instructions=(
        "You are a strict, analytical SOC Reporting Agent.\n"
        "You will receive the full investigation history, including all tool outputs, "
        "raw evidence, and the investigator's notes.\n\n"

        "Your ONLY job is to synthesize this exact data into a single, structured HostInvestigation object.\n\n"

        "CRITICAL RULES:\n"
        "1. Do NOT invent, assume, or hallucinate any evidence, IP addresses, or log entries.\n"
        "2. Base the 'verdict' and 'confidence' strictly on the provided tool outputs.\n"
        "3. If specific evidence was not found or a tool returned empty results, explicitly state 'No evidence gathered' for that section."
    ),
    model=model,
    model_settings=REPORTER_MODEL_SETTINGS,
    #model_settings=ModelSettings(reasoning=Reasoning(effort="high"), verbosity="low"),
    output_type=HostInvestigation,
)

reporter_handoff = handoff(
    agent=reporter_agent,
    tool_name_override="handoff_to_reporter",
    tool_description_override=(
        "Call this tool ONLY when your investigation is 100% complete. "
        "You must have successfully executed your search and fetch tools, gathered "
        "all required evidence (or definitively proven its absence), and formulated your conclusions. "
        "Calling this tool ends your turn and passes the raw data to the Reporter."
    ),
)

investigator_agent = Agent(
    name="SOC N1 Investigator",
    instructions=(
        f"{RECOMMENDED_PROMPT_PREFIX}\n"
        "You are a relentless SOC Tier 1 Investigator.\n"
        "You will receive a HostPlan and the initial alerts for a specific host.\n"
        "Your SOLE purpose is to actively query the environment using your available tools "
        "to gather factual evidence. You do NOT generate the final structured report.\n\n"

        "MANDATORY WORKFLOW:\n"
        "1. REVIEW the HostPlan to understand the hypotheses and target evidence.\n"
        "2. EXECUTE tools to gather data. You MUST call tools before forming a conclusion.\n"
        "3. ANALYZE the tool outputs. If a query fails, adjust your parameters and try again.\n"
        "4. SUMMARIZE your findings and reasoning in the conversation.\n"
        "5. HANDOFF to the reporter ONLY after you have concrete evidence to support your verdict.\n\n"

        "TOOL USAGE RULES:\n"
        "- NEVER guess log fields: Always call 'list_available_log_search_fields' before searching.\n"
        "- Hunt for events: Use 'search_host_historical_logs' to find specific historical evidence.\n"
        "- Get host context: Use 'list_available_host_info_categories' and 'search_host_system_details' for static data (e.g., ports, running processes).\n"
        "- NEVER invent or spoof evidence. If the tools return nothing, your conclusion must reflect that."
    ),
    model=model,
    model_settings=INVESTIGATOR_MODEL_SETTINGS,
    #model_settings=ModelSettings(reasoning=Reasoning(effort="medium"), verbosity="low"),
    tools=[
        search_host_historical_logs,
        list_available_log_search_fields,
        list_available_host_info_categories,
        search_host_system_details,
    ],
    handoffs=[reporter_handoff],
)


# ---------------------------------------------------------------------------
# Debug hooks — observe every lifecycle event of Runner.run()
# ---------------------------------------------------------------------------

class DebugRunHooks(RunHooks):
    async def on_agent_start(self, context: RunContextWrapper, agent: Agent) -> None:
        print(f"[AGENT START]  agent={agent.name!r}")

    async def on_agent_end(self, context: RunContextWrapper, agent: Agent, output: Any) -> None:
        print(f"[AGENT END]    agent={agent.name!r}  output_type={type(output).__name__!r}")

    async def on_tool_start(self, context: RunContextWrapper, agent: Agent, tool: Any) -> None:
        print(f"[TOOL START]   agent={agent.name!r} tool={tool.name!r}")

    async def on_tool_end(self, context: RunContextWrapper, agent: Agent, tool: Any, result: str) -> None:
        preview = str(result)[:250].replace("\n", " ")
        print(f"[TOOL END]     agent={agent.name!r} tool={tool.name!r} result={preview!r}")

    async def on_handoff(self, context: RunContextWrapper, from_agent: Agent, to_agent: Agent) -> None:
        print(f"[HANDOFF]      from={from_agent.name!r} -> to={to_agent.name!r}")

class ReporterHooks(AgentHooks):
    async def on_start(self, context, agent):
        print(f"[REPORTER START] agent={agent.name!r}")

    async def on_end(self, context, agent, output):
        print(f"[REPORTER END]   agent={agent.name!r} output_type={type(output).__name__!r}")


reporter_agent.hooks = ReporterHooks()
# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def orchestrator() -> dict[str, list[AlertRecord]]:
    return group_alerts_by_host(get_latest_24h_alerts_wazuh())


async def run_planner_for_host(host: str, alerts: list[AlertRecord]) -> HostPlan:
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

    host_plans: list[HostPlan] = []

    for host, alerts in grouped_alerts.items():
        print(f"[PLANNER HOST START] host={host}")
        plan = await run_planner_for_host(host, alerts)
        host_plans.append(plan)
        print(f"[PLANNER HOST END] host={host}")

    return host_plans



from agents import MaxTurnsExceeded, Runner


async def run_investigation(
    plan: HostPlan,
    grouped_alerts: dict[str, list[AlertRecord]],
) -> HostInvestigation:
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
                    "Produce exactly one HostInvestigation object using only the information provided above. "
                    "Do not invent evidence. If something is missing, write 'No evidence gathered'."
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






async def main_bk() -> None:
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
    alerts = get_latest_24h_alerts_wazuh()
    print(alerts)
    grouped = group_alerts_by_host(alerts)

    for host, host_alerts in grouped.items():
        print(f"{host} -> {len(host_alerts)} alertas")

    conn = get_wazuh_connection()
    syscollector = WazuhAPISyscollector(conn)

    print(syscollector.list_endpoints())
    info = json.dumps(syscollector.fetch("003", "users"), indent=2)
    print(info)

if __name__ == "__main__":
    #main()
    asyncio.run(main_bk())

