"""
Debug lifecycle hooks for the OpenAI Agents SDK Runner.

:class:`DebugRunHooks` logs every significant event to stdout so that the
flow of a ``Runner.run()`` call is fully observable::

    [AGENT START]  agent=<name>
    [TOOL START]   agent=<name>  tool=<tool>
    [TOOL END]     agent=<name>  tool=<tool>  result=<preview>
    [AGENT END]    agent=<name>  output_type=<type>
    [HANDOFF]      from=<name> -> to=<name>

:class:`ReporterHooks` provides additional start/end logging specifically
for the Reporter agent.
"""

from typing import Any

from agents import Agent, RunHooks, RunContextWrapper, AgentHooks


class DebugRunHooks(RunHooks):
    """Log every lifecycle event of a ``Runner.run()`` call to stdout."""

    async def on_agent_start(self, context: RunContextWrapper, agent: Agent) -> None:
        print(f"[AGENT START]  agent={agent.name!r}")

    async def on_agent_end(self, context: RunContextWrapper, agent: Agent, output: Any) -> None:
        print(f"[AGENT END]    agent={agent.name!r}  output_type={type(output).__name__!r}")

    async def on_tool_start(self, context: RunContextWrapper, agent: Agent, tool: Any) -> None:
        print(f"[TOOL START]   agent={agent.name!r} tool={tool.name!r}")

    async def on_tool_end(
        self, context: RunContextWrapper, agent: Agent, tool: Any, result: str
    ) -> None:
        preview = str(result)[:250].replace("\n", " ")
        print(f"[TOOL END]     agent={agent.name!r} tool={tool.name!r} result={preview!r}")

    async def on_handoff(
        self, context: RunContextWrapper, from_agent: Agent, to_agent: Agent
    ) -> None:
        print(f"[HANDOFF]      from={from_agent.name!r} -> to={to_agent.name!r}")


class ReporterHooks(AgentHooks):
    """Additional start/end logging for the Reporter agent."""

    async def on_start(self, context, agent):
        print(f"[REPORTER START] agent={agent.name!r}")

    async def on_end(self, context, agent, output):
        print(f"[REPORTER END]   agent={agent.name!r} output_type={type(output).__name__!r}")
