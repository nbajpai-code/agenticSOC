from __future__ import annotations

from typing import Optional

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, StateGraph

from .agents.investigation_agent import investigation_agent
from .agents.response_agent import response_agent
from .agents.triage_agent import triage_agent
from .state import AgentState


def triage_routing(state: AgentState) -> str:
    """Route confirmed incidents to investigation and dismiss false positives."""
    decision = state.get("triage_decision")
    if decision == "incident":
        return "investigation"
    print("\n[Graph] Alert routed to archive (False Positive).")
    return END


def build_graph(enable_hitl: bool = False, checkpointer: Optional[object] = None):
    """
    Construct and compile the Agentic SOC LangGraph workflow.

    When `enable_hitl=True`, compiles with a checkpointer (default `MemorySaver`)
    and `interrupt_before=["response"]` so a human analyst can review investigation
    findings and approve containment planning before the Response Agent executes.
    """
    workflow = StateGraph(AgentState)

    workflow.add_node("triage", triage_agent)
    workflow.add_node("investigation", investigation_agent)
    workflow.add_node("response", response_agent)

    workflow.set_entry_point("triage")

    workflow.add_conditional_edges(
        "triage",
        triage_routing,
        {
            "investigation": "investigation",
            END: END,
        },
    )

    workflow.add_edge("investigation", "response")
    workflow.add_edge("response", END)

    if enable_hitl:
        cp = checkpointer if checkpointer is not None else MemorySaver()
        return workflow.compile(checkpointer=cp, interrupt_before=["response"])

    if checkpointer is not None:
        return workflow.compile(checkpointer=checkpointer)

    return workflow.compile()
