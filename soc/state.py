from __future__ import annotations

import operator
from typing import Annotated, List, Literal, TypedDict

from langchain_core.messages import BaseMessage
from pydantic import BaseModel, Field


class TriageResult(BaseModel):
    """Structured triage decision returned by the Tier 1 SOC Triage Agent."""

    decision: Literal["incident", "false_positive"] = Field(
        ...,
        description="Whether the alert represents a true security incident or a false positive.",
    )
    severity: Literal["low", "medium", "high", "critical"] = Field(
        ...,
        description="Assessed alert severity level.",
    )
    confidence: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Confidence score between 0.0 and 1.0 for the triage classification.",
    )
    rationale: str = Field(
        ...,
        description="Concise technical justification for the classification.",
    )


class AgentState(TypedDict, total=False):
    """Represents the shared state of the Agentic SOC workflow."""

    messages: Annotated[List[BaseMessage], operator.add]
    alert_data: dict
    triage_decision: str  # "incident" or "false_positive"
    triage_severity: str
    triage_confidence: float
    triage_rationale: str
    investigation_findings: str
    mitre_techniques: List[dict]
    human_approved: bool
    containment_status: str  # "pending", "approved", "rejected", "proposed"
    response_plan: str
