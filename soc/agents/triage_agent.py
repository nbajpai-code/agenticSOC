from __future__ import annotations

from langchain_core.messages import AIMessage
from langchain_core.prompts import ChatPromptTemplate
from langchain_openai import ChatOpenAI

from ..state import AgentState, TriageResult


def triage_agent(state: AgentState) -> dict:
    """
    Analyzes the incoming alert using Pydantic structured output and decides
    whether it warrants further investigation.
    """
    print("\n[Agent] Triage Agent is analyzing the alert...")

    llm = ChatOpenAI(model="gpt-4o", temperature=0)
    structured_llm = llm.with_structured_output(TriageResult)

    prompt = ChatPromptTemplate.from_messages([
        (
            "system",
            "You are a Tier 1 SOC Analyst. Analyze the incoming security alert "
            "and classify it as either 'incident' or 'false_positive'. "
            "Assess its severity ('low', 'medium', 'high', or 'critical'), "
            "provide a confidence score between 0.0 and 1.0, and give a concise rationale.",
        ),
        ("user", "Alert Data: {alert_data}"),
    ])

    chain = prompt | structured_llm
    result: TriageResult = chain.invoke({"alert_data": state["alert_data"]})

    summary = (
        f"Triage Decision: {result.decision.upper()} | "
        f"Severity: {result.severity.upper()} | "
        f"Confidence: {result.confidence:.0%} | "
        f"Rationale: {result.rationale}"
    )
    print(f"[Agent] {summary}")

    return {
        "triage_decision": result.decision,
        "triage_severity": result.severity,
        "triage_confidence": result.confidence,
        "triage_rationale": result.rationale,
        "messages": [AIMessage(content=summary)],
    }
