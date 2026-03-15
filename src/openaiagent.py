import asyncio
from agents import Agent, Runner, OpenAIProvider, OpenAIResponsesModel, OpenAIChatCompletionsModel
from openai import AsyncOpenAI
from toolset import tools
client = AsyncOpenAI(
    base_url="http://192.168.1.38:1234/v1",   # tu endpoint OpenAI-compatible
    api_key="dummy-key",                   # el SDK exige api_key aunque tu server lo ignore
)

model = OpenAIChatCompletionsModel(
    "unsloth/qwen3.5-27b",
    openai_client=client,
)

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
    tools=tools
)
async def main():
    result = await Runner.run(agent, "Proceed with analisys of latest 24h alerts with severity grater than 1")
    print(result.final_output)

if __name__ == "__main__":
    asyncio.run(main())

