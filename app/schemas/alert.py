
from datetime import datetime, timezone
from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, Field, IPvAnyAddress


class Evidence(BaseModel):
    username: str
    line_number: int = Field(ge=1)
    timestamp: datetime
    raw_log: str


class SecurityAlert(BaseModel):
    alert_id: UUID = Field(default_factory=uuid4)

    alert_type: str
    title: str
    description: str

    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    confidence: float = Field(ge=0.0, le=1.0)

    source_ip: IPvAnyAddress
    failed_attempts: int = Field(ge=1)

    window_seconds: int = Field(ge=1)
    window_start: datetime
    window_end: datetime

    evidence: list[Evidence]

    recommended_actions: list[str]

    status: Literal["OPEN", "INVESTIGATING", "RESOLVED"] = "OPEN"

    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

