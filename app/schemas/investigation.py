
from typing import Literal

from pydantic import BaseModel, Field


class InvestigationReport(BaseModel):
    alert_id: str

    incident_summary: str

    confirmed_observations: list[str] = Field(
        default_factory=list
    )

    hypotheses: list[str] = Field(
        default_factory=list
    )

    evidence_references: list[int] = Field(
        default_factory=list
    )

    mitre_attack: list[str] = Field(
        default_factory=list
    )

    risk_assessment: Literal[
        "LOW", "MEDIUM", "HIGH", "CRITICAL", "UNDETERMINED"
    ]

    recommended_next_steps: list[str] = Field(
        default_factory=list
    )

    analyst_conclusion: str

