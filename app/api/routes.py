import os
import tempfile

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.schemas.alert import SecurityAlert
from app.schemas.investigation import InvestigationReport
from app.agents.detection_agent import DetectionAgent
from app.services.investigation_agent import investigate_alert
from app.audit.audit_logger import record_event

router = APIRouter(prefix="/api/v1", tags=["SOC"])


class LogAnalysisRequest(BaseModel):
    log_text: str = Field(min_length=1, max_length=1_000_000)
    threshold: int = Field(default=3, ge=1, le=100)
    window_seconds: int = Field(default=120, ge=1, le=86400)
    year: int | None = Field(default=None, ge=2000, le=2100)


@router.post("/analyze", response_model=list[SecurityAlert])
def analyze_logs(request: LogAnalysisRequest):
    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            suffix=".log",
            delete=False,
        ) as temp_file:
            temp_file.write(request.log_text)
            temp_path = temp_file.name

        record_event(
            event_type="LOG_ANALYSIS_STARTED",
            actor="SOC_ANALYST",
            details={"threshold": request.threshold},
        )

        alerts = DetectionAgent().run(
            temp_path,
            threshold=request.threshold,
            window_seconds=request.window_seconds,
            year=request.year,
        )

        record_event(
            event_type="LOG_ANALYSIS_COMPLETED",
            actor="SOC_ANALYST",
            details={"alerts_detected": len(alerts)},
        )

        return alerts

    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    finally:
        if temp_path and os.path.exists(temp_path):
            os.unlink(temp_path)


@router.post("/investigate", response_model=InvestigationReport)
def investigate(alert: SecurityAlert):
    record_event(
        event_type="INVESTIGATION_STARTED",
        actor="SOC_AI_AGENT",
        alert_id=str(alert.alert_id),
        details={"alert_type": alert.alert_type},
    )

    try:
        report = investigate_alert(alert)

        record_event(
            event_type="INVESTIGATION_COMPLETED",
            actor="SOC_AI_AGENT",
            alert_id=str(alert.alert_id),
            details={"risk_assessment": report.risk_assessment},
        )

        return report

    except (httpx.RequestError, httpx.HTTPStatusError) as exc:
        record_event(
            event_type="INVESTIGATION_FAILED",
            actor="SOC_AI_AGENT",
            alert_id=str(alert.alert_id),
            details={"error_type": type(exc).__name__},
        )

        raise HTTPException(
            status_code=502,
            detail="Local AI investigation service is unavailable.",
        )
