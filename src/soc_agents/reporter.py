"""
Reporter agent definition.

The Reporter receives the full investigation history (tool outputs, raw
evidence, investigator notes) and synthesises it into a single structured
:class:`~src.models.investigation.HostInvestigation` object.
"""

from agents import Agent, handoff

from src.soc_agents.settings import model, REPORTER_MODEL_SETTINGS
from src.models.investigation import HostInvestigation


reporter_agent = Agent(
    name="SOC N1 Reporter",
    instructions=(
        "You are a strict, analytical SOC Reporting Agent.\n"
        "You will receive the full investigation history, including all tool outputs, "
        "raw evidence, and the investigator's notes.\n\n"

        "Your ONLY job is to synthesise this exact data into a single, structured "
        "HostInvestigation object.\n\n"

        "CRITICAL RULES:\n"
        "1. Do NOT invent, assume, or hallucinate any evidence, IP addresses, or log entries.\n"
        "2. Base the 'verdict' and 'confidence' strictly on the provided tool outputs.\n"
        "3. If specific evidence was not found or a tool returned empty results, explicitly "
        "state 'No evidence gathered' for that section."
    ),
    model=model,
    model_settings=REPORTER_MODEL_SETTINGS,
    output_type=HostInvestigation,
)

reporter_handoff = handoff(
    agent=reporter_agent,
    tool_name_override="handoff_to_reporter",
    tool_description_override=(
        "Call this tool ONLY when your investigation is 100% complete. "
        "You must have successfully executed your search and fetch tools, gathered "
        "all required evidence (or definitively proven its absence), and formulated your "
        "conclusions. Calling this tool ends your turn and passes the raw data to the Reporter."
    ),
)
