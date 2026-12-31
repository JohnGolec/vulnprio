"""The research graph (LangGraph), run once per finding.

    START -> plan --tool call--> research -> plan ...
                  --finished---> assess -> validate --rejected once--> assess
                                                    --valid or rejected twice--> END
             plan --step limit or model error--> END

- plan: the model reads the finding and the tool results so far and picks one tool call,
  or finishes. A tool call past ``max_steps`` ends the run with a failure.
- research: runs that one tool call (tools.call_tool) and records the result.
- assess: the model writes the structured assessment.
- validate: checks schema, evidence and consistency (validate.py); on failure, assess is
  retried once with the problem stated, then the run fails.

A failed run becomes an "unknown" result in runner.py. This module imports LangGraph, so it
is only loaded when --agent is used.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from .models import ExploitAssessment, FallbackCause, ValidationIssue
from .protocol import (
    AgentModel,
    AgentModelError,
    AgentOutputError,
    AgentView,
    Finish,
    ToolRequest,
    Turn,
)
from .tools import RunLedger, ToolContext, call_tool
from .validate import validate_assessment

MAX_ASSESS_ATTEMPTS = 2


class AgentState(TypedDict):
    steps: int  # tool calls made
    transcript: list[Turn]
    pending: ToolRequest | None
    raw: str | None
    attempts: int  # assess attempts
    problem: str  # why the last assessment was rejected
    assessment: ExploitAssessment | None
    issues: list[ValidationIssue]  # every rejected assessment
    failure: str  # why the run failed; empty while it has not
    cause: FallbackCause | None  # the kind of failure, with ``failure``


def initial_state() -> AgentState:
    return AgentState(
        steps=0,
        transcript=[],
        pending=None,
        raw=None,
        attempts=0,
        problem="",
        assessment=None,
        issues=[],
        failure="",
        cause=None,
    )


def recursion_limit(max_steps: int) -> int:
    """A backstop above the step limit: two graph steps per tool call plus the final plan,
    two assess/validate rounds and some slack."""
    return 2 * max_steps + 10


@dataclass(frozen=True)
class GraphDeps:
    model: AgentModel
    ctx: ToolContext
    ledger: RunLedger
    finding: dict[str, Any]
    key: str  # the id the assessment must echo: the CVE id, or the advisory id
    max_steps: int


def model_failure(exc: AgentModelError) -> dict[str, Any]:
    if isinstance(exc, AgentOutputError):
        return {"failure": f"unusable model output: {exc}", "cause": FallbackCause.BAD_OUTPUT}
    return {"failure": f"model unavailable: {exc}", "cause": FallbackCause.MODEL_ERROR}


def build_graph(deps: GraphDeps) -> Any:
    def view(state: AgentState, *, citable: bool = False) -> AgentView:
        return AgentView(
            finding=deps.finding,
            transcript=tuple(state["transcript"]),
            max_steps=deps.max_steps,
            citable_urls=tuple(sorted(deps.ledger.fetched)) if citable else (),
            problem=state["problem"],
        )

    async def plan(state: AgentState) -> dict[str, Any]:
        try:
            decision = await deps.model.plan(view(state))
        except AgentModelError as exc:
            return model_failure(exc)
        if isinstance(decision, Finish):
            return {"pending": None}
        if state["steps"] >= deps.max_steps:
            return {
                "failure": f"step limit reached ({deps.max_steps} tool calls)",
                "cause": FallbackCause.STEP_LIMIT,
            }
        return {"pending": decision}

    async def research(state: AgentState) -> dict[str, Any]:
        request = state["pending"]
        if request is None:  # unreachable: routing sends only pending calls here
            return {}
        result = await call_tool(request.name, request.args, deps.ctx, deps.ledger)
        turn = Turn(
            call_id=request.call_id, tool=request.name, args=request.args, result=result.content
        )
        return {
            "transcript": [*state["transcript"], turn],
            "steps": state["steps"] + 1,
            "pending": None,
        }

    async def assess(state: AgentState) -> dict[str, Any]:
        try:
            raw = await deps.model.assess(view(state, citable=True))
        except AgentModelError as exc:
            return {**model_failure(exc), "attempts": state["attempts"] + 1}
        return {"raw": raw, "attempts": state["attempts"] + 1}

    def validate(state: AgentState) -> dict[str, Any]:
        if state["failure"]:
            return {}
        assessment, issue = validate_assessment(
            state["raw"], deps.key, deps.ctx.finding, deps.ledger
        )
        if issue is None:
            return {"assessment": assessment, "problem": ""}
        update: dict[str, Any] = {"problem": issue.message, "issues": [*state["issues"], issue]}
        if state["attempts"] >= MAX_ASSESS_ATTEMPTS:
            update["failure"] = f"assessment rejected twice: {issue.message}"
            update["cause"] = FallbackCause.REJECTED_TWICE
        return update

    def after_plan(state: AgentState) -> str:
        if state["failure"]:
            return "end"
        return "research" if state["pending"] is not None else "assess"

    def after_validate(state: AgentState) -> str:
        if state["failure"] or state["assessment"] is not None:
            return "end"
        return "assess"

    graph = StateGraph(AgentState)
    graph.add_node("plan", plan)
    graph.add_node("research", research)
    graph.add_node("assess", assess)
    graph.add_node("validate", validate)
    graph.add_edge(START, "plan")
    graph.add_conditional_edges(
        "plan", after_plan, {"research": "research", "assess": "assess", "end": END}
    )
    graph.add_edge("research", "plan")
    graph.add_edge("assess", "validate")
    graph.add_conditional_edges("validate", after_validate, {"assess": "assess", "end": END})
    return graph.compile()


async def run_graph(deps: GraphDeps) -> AgentState:
    app = build_graph(deps)
    final: AgentState = await app.ainvoke(
        initial_state(), config={"recursion_limit": recursion_limit(deps.max_steps)}
    )
    return final
