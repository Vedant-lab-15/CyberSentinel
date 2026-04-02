"""
LangGraph StateGraph wiring Researcher → Triage → Playbook Writer.
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from typing import TypedDict, Optional
from langgraph.graph import StateGraph, END

from models.schemas import Alert, ResearchResult, TriageResult, Playbook, PipelineOutput
from agents.researcher import run_researcher
from agents.triage import run_triage
from agents.playbook_writer import run_playbook_writer


class AgentState(TypedDict):
    alert: Alert
    research: Optional[ResearchResult]
    triage: Optional[TriageResult]
    playbook: Optional[Playbook]
    error: Optional[str]


def researcher_node(state: AgentState) -> AgentState:
    try:
        research = run_researcher(state["alert"].raw_text)
        return {**state, "research": research}
    except Exception as e:
        return {**state, "error": f"Researcher failed: {e}"}


def triage_node(state: AgentState) -> AgentState:
    if state.get("error"):
        return state
    try:
        triage = run_triage(state["alert"], state["research"])
        return {**state, "triage": triage}
    except Exception as e:
        return {**state, "error": f"Triage failed: {e}"}


def playbook_node(state: AgentState) -> AgentState:
    if state.get("error"):
        return state
    try:
        playbook = run_playbook_writer(state["triage"])
        return {**state, "playbook": playbook}
    except Exception as e:
        return {**state, "error": f"Playbook writer failed: {e}"}


def build_graph() -> StateGraph:
    graph = StateGraph(AgentState)
    graph.add_node("researcher", researcher_node)
    graph.add_node("triage", triage_node)
    graph.add_node("playbook_writer", playbook_node)

    graph.set_entry_point("researcher")
    graph.add_edge("researcher", "triage")
    graph.add_edge("triage", "playbook_writer")
    graph.add_edge("playbook_writer", END)

    return graph.compile()


# Singleton compiled graph
_graph = None


def get_graph():
    global _graph
    if _graph is None:
        _graph = build_graph()
    return _graph


def run_pipeline(alert: Alert) -> PipelineOutput:
    graph = get_graph()
    initial_state: AgentState = {
        "alert": alert,
        "research": None,
        "triage": None,
        "playbook": None,
        "error": None,
    }
    result = graph.invoke(initial_state)

    if result.get("error"):
        raise RuntimeError(result["error"])

    return PipelineOutput(
        alert=result["alert"],
        research=result["research"],
        triage=result["triage"],
        playbook=result["playbook"],
    )
