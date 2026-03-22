from typing import Optional, Type, Any, Literal
from langgraph.graph import END, START, StateGraph, MessagesState
from langgraph.graph.state import CompiledStateGraph
from langgraph.managed import RemainingSteps
from langchain_core.messages import HumanMessage


class MessagesWithSteps(MessagesState):
    remaining_steps: RemainingSteps


def end_or_reflect(state: MessagesWithSteps) -> Literal[END, "graph"]:
    if state["remaining_steps"] < 2:
        return END
    if len(state["messages"]) == 0:
        return END
    last_message = state["messages"][-1]
    if isinstance(last_message, HumanMessage):
        return "graph"
    else:
        return END


def _get_state_class(raw_schema: Any) -> Type:
    """
    Extracts the real state class from what graph.builder.schemas returns.

    In newer versions of langgraph, schemas returns:
        { MessagesState: {"messages": <BinaryOperatorAggregate>} }

    The class we need is the key of the outer dict (MessagesState).
    In older versions it was directly a class, we return it as-is.
    """
    if isinstance(raw_schema, dict):
        # The key of the outer dict IS the state class
        return next(iter(raw_schema.keys()))
    # Older versions: already a class directly
    return raw_schema


def create_reflection_graph(
    graph: CompiledStateGraph,
    reflection: CompiledStateGraph,
    state_schema: Optional[Type[Any]] = None,
    config_schema: Optional[Type[Any]] = None,
) -> StateGraph:
    raw_schema = (
        state_schema
        or getattr(graph.builder, "schema", None)
        or getattr(graph.builder, "schemas", None)
    )

    # Extract the real state class from whatever schemas returns
    state_class = _get_state_class(raw_schema)

    # Now we can safely inspect the class annotations
    annotations = getattr(state_class, "__annotations__", {})

    if "remaining_steps" in annotations:
        raise ValueError(
            "Has key 'remaining_steps' in state_schema, this shadows a built in key"
        )

    if "messages" not in annotations:
        raise ValueError("Missing required key 'messages' in state_schema")

    class StateSchema(state_class):
        remaining_steps: RemainingSteps

    rgraph = StateGraph(StateSchema, config_schema=config_schema)
    rgraph.add_node("graph", graph)
    rgraph.add_node("reflection", reflection)
    rgraph.add_edge(START, "graph")
    rgraph.add_edge("graph", "reflection")
    rgraph.add_conditional_edges("reflection", end_or_reflect)
    return rgraph