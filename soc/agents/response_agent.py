from __future__ import annotations

from langchain_core.prompts import ChatPromptTemplate

from ..llm import get_llm
from ..state import AgentState


def response_agent(state: AgentState) -> dict:
    """
    Proposes a response plan based on the investigation findings.
    """
    print("\n[Agent] Response Agent is drafting a remediation plan...")

    llm = get_llm(temperature=0)
    
    prompt = ChatPromptTemplate.from_messages([
        ("system", "You are a SOC Responder. Based on the Investigation Findings, propose a set of remediation actions (e.g., block IP, reset password, isolate host). Output a concise plan."),
        ("user", "Investigation Findings: {investigation_findings}")
    ])
    
    chain = prompt | llm
    
    response = chain.invoke({"investigation_findings": state.get("investigation_findings", "No findings provided.")})
    
    print(f"[Agent] Response Plan: {response.content}")
    
    return {
        "response_plan": response.content,
        "messages": [response]
    }
