"""
Investigator agent definition.

The Investigator receives a :class:`~src.models.investigation.HostPlan` and
the triggering alerts for a single host, then uses the available tools to
gather factual evidence before handing off to the Reporter.
"""

from agents import Agent
from agents.extensions.handoff_prompt import RECOMMENDED_PROMPT_PREFIX

from src.soc_agents.settings import model, INVESTIGATOR_MODEL_SETTINGS
from src.soc_agents.reporter import reporter_handoff
from src.tools.host_tools import (
    search_host_historical_logs,
    list_available_log_search_fields,
    list_available_host_info_categories,
    search_host_system_details,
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
        "- Get host context: Use 'list_available_host_info_categories' and "
        "'search_host_system_details' for static data (e.g., ports, running processes).\n"
        "- NEVER invent or spoof evidence. If the tools return nothing, your conclusion must "
        "reflect that."
    ),
    model=model,
    model_settings=INVESTIGATOR_MODEL_SETTINGS,
    tools=[
        search_host_historical_logs,
        list_available_log_search_fields,
        list_available_host_info_categories,
        search_host_system_details,
    ],
    handoffs=[reporter_handoff],
)
