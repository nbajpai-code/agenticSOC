from __future__ import annotations

from langchain_core.prompts import ChatPromptTemplate

from ..llm import get_llm
from ..mitre import format_mitre_mappings
from ..state import AgentState


def response_agent(state: AgentState) -> dict:
    """
    Proposes a response plan based on the investigation findings and mapped MITRE ATT&CK techniques.
    """
    print("\n[Agent] Response Agent is drafting a remediation plan...")

    llm = get_llm(temperature=0)
    mitre_summary = format_mitre_mappings(state.get("mitre_techniques") or [])

    prompt = ChatPromptTemplate.from_messages([
        (
            "system",
            "You are a SOC Responder. Based on the Investigation Findings and mapped "
            "MITRE ATT&CK techniques, propose a concise, prioritized remediation plan "
            "(Containment, Eradication, Recovery) referencing the relevant ATT&CK technique IDs.",
        ),
        (
            "user",
            "Investigation Findings:\n{investigation_findings}\n\n"
            "Mapped MITRE ATT&CK Techniques:\n{mitre_techniques}",
        ),
    ])

    chain = prompt | llm

    response = chain.invoke({
        "investigation_findings": state.get("investigation_findings", "No findings provided."),
        "mitre_techniques": mitre_summary,
    })
    
    print(f"[Agent] Response Plan: {response.content}")

    status = "approved" if state.get("human_approved") else "proposed"
    return {
        "response_plan": response.content,
        "containment_status": status,
        "messages": [response],
    }
