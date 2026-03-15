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
import time
from typing import Any

from agents import Agent, Runner, RunHooks, RunContextWrapper
from agents import OpenAIChatCompletionsModel
from openai import AsyncOpenAI

from toolset import tools

# ---------------------------------------------------------------------------
# LLM client & model
# ---------------------------------------------------------------------------

client = AsyncOpenAI(
    base_url="http://192.168.1.38:1234/v1",   # tu endpoint OpenAI-compatible
    api_key="dummy-key",                       # el SDK exige api_key aunque tu server lo ignore
)

model = OpenAIChatCompletionsModel(
    "unsloth/qwen3.5-27b",
    openai_client=client,
)

# ---------------------------------------------------------------------------
# Agent
# ---------------------------------------------------------------------------

agent = Agent(
    name="SOC N1 Analyst",
    instructions=(
        "You are a SOC Tier 1 investigation agent. "
        "Fetch recent alerts, group them by affected host, and investigate each host independently. "
        "Use available tools to collect context such as processes, network activity, authentication events, file changes, "
        "and related alerts. "
        "Do not stop at listing alerts; build a short investigation narrative per host. "
        "For each host, output: scope, evidence, hypotheses, verdict, and next actions. "
        "Then produce a final Markdown report with an executive summary and per-host sections."
    ),
    model=model,
    tools=tools,
)

# ---------------------------------------------------------------------------
# Debug hooks — observe every lifecycle event of Runner.run()
# ---------------------------------------------------------------------------

class DebugRunHooks(RunHooks):
    """Prints lifecycle events to stdout for debugging Runner.run() flow."""

    async def on_agent_start(self, context: RunContextWrapper, agent: Agent) -> None:
        print(f"[AGENT START]  agent={agent.name!r}")

    async def on_agent_end(self, context: RunContextWrapper, agent: Agent, output: Any) -> None:
        output_type = type(output).__name__
        print(f"[AGENT END]    agent={agent.name!r}  output_type={output_type!r}")

    async def on_tool_start(self, context: RunContextWrapper, agent: Agent, tool: Any) -> None:
        print(f"[TOOL START]   tool={tool.name!r}")

    async def on_tool_end(self, context: RunContextWrapper, agent: Agent, tool: Any, result: str) -> None:
        preview = str(result)[:300].replace("\n", " ")
        print(f"[TOOL END]     tool={tool.name!r}  result_preview={preview!r}")

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

async def main() -> None:
    print("=" * 60)
    print("[RUN START]  SOC N1 Analyst — Runner.run()")
    t0 = time.perf_counter()

    result = await Runner.run(
        agent,
        "Proceed with analysis of latest 24h alerts with severity greater than 1",
        hooks=DebugRunHooks(),
    )

    elapsed = time.perf_counter() - t0
    print(f"[RUN END]    elapsed={elapsed:.2f}s")
    print("=" * 60)

    # result.final_output: str (plain text) or structured model instance
    print("\n===== FINAL OUTPUT (result.final_output) =====\n")
    print(result.final_output)


if __name__ == "__main__":
    asyncio.run(main())

