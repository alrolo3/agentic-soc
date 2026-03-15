# simple_langgraph_agent.py
from langchain_core.messages import HumanMessage, SystemMessage
from langchain_openai import ChatOpenAI
from langgraph.graph import StateGraph, MessagesState, START
from langgraph.prebuilt import ToolNode, tools_condition

from toolsetlanggraph import tools  # tu lista: tools = [get_latest_24h_alerts_wazuh, ...]

SYSTEM_PROMPT = (
        "You are a SOC Tier 1 investigation agent. "
        "Fetch recent alerts, group them by affected host, and investigate each host independently. "
        "Use available tools to collect context such as processes, network activity, authentication events, file changes, "
        "and related alerts. "
        "Do not stop at listing alerts; build a short investigation narrative per host. "
        "For each host, output: scope, evidence, hypotheses, verdict, and next actions. "
        "Then produce a final Markdown report with an executive summary and per-host sections."
    )

HUMAN_PROMPT = "Proceed with analysis of latest 24h alerts with severity greater than 1"

# Cambia el proveedor/modelo a lo que uses tú
model = ChatOpenAI(
    model="qwen3.5-35b-a3b",
    # stream_usage=True,
    # temperature=None,
    # max_tokens=None,
    # timeout=None,
    # reasoning_effort="low",
    # max_retries=2,
    api_key="aaa",  # If you prefer to pass api key in directly
    base_url="http://192.168.1.38:1234/v1",
    # other params...
)

# El modelo debe tener las tools enlazadas para poder emitir tool calls
model_with_tools = model.bind_tools(tools)


def agent_node(state: MessagesState):
    """Nodo del agente: decide si responder o llamar a una tool."""
    response = model_with_tools.invoke(
        [SystemMessage(content=SYSTEM_PROMPT)] + state["messages"]
    )
    return {"messages": [response]}


# Nodo preconstruido para ejecutar tools
tool_node = ToolNode(tools, handle_tool_errors=True)

# Construcción del grafo
builder = StateGraph(MessagesState)

builder.add_node("agent", agent_node)
builder.add_node("tools", tool_node)

builder.add_edge(START, "agent")

# Si el último mensaje del modelo contiene tool_calls -> va a "tools"
# Si no -> termina
builder.add_conditional_edges("agent", tools_condition)

# Después de ejecutar tools, vuelve al agente
builder.add_edge("tools", "agent")

graph = builder.compile()


if __name__ == "__main__":
    result = graph.invoke(
        {
            "messages": [
                HumanMessage(content=HUMAN_PROMPT)
            ]
        },
        # útil para evitar bucles largos si algo sale raro
        {"recursion_limit": 25},
    )

    print("\n===== RESPUESTA FINAL =====\n")
    print(result["messages"][-1].content)

    # Opcional: ver el grafo en texto Mermaid
    try:
        print("\n===== MERMAID =====\n")
        print(graph.get_graph().draw_mermaid())
    except Exception:
        pass