from pathlib import Path
from typing import Optional

from app.schemas.alert import SecurityAlert
from app.services.log_analyzer import analyze_auth_logs


class DetectionAgent:
    """Detect suspicious SSH authentication activity."""

    def run(
        self,
        log_path: str | Path,
        threshold: int = 3,
        window_seconds: int = 120,
        year: Optional[int] = None,
    ) -> list[SecurityAlert]:
        """Analyze an SSH log file and return validated security alerts."""

        alerts = analyze_auth_logs(
            log_path,
            threshold=threshold,
            window_seconds=window_seconds,
            year=year,
        )

        return [
            alert if isinstance(alert, SecurityAlert)
            else SecurityAlert.model_validate(alert)
            for alert in alerts
        ]
