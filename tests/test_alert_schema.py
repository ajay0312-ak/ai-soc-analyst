
from datetime import datetime, timezone
from pydantic import ValidationError
import pytest

from app.schemas.alert import SecurityAlert


def test_alert_has_unique_id_and_utc_timestamp():
    first = SecurityAlert(
        alert_type="TEST",
        title="Test alert",
        description="Testing alert creation",
        severity="HIGH",
        confidence=0.85,
        source_ip="192.168.1.50",
        failed_attempts=3,
        window_seconds=120,
        window_start=datetime.now(timezone.utc),
        window_end=datetime.now(timezone.utc),
        evidence=[],
        recommended_actions=["Review the activity"]
    )

    second = SecurityAlert(
        alert_type="TEST",
        title="Test alert",
        description="Testing alert creation",
        severity="HIGH",
        confidence=0.85,
        source_ip="192.168.1.51",
        failed_attempts=3,
        window_seconds=120,
        window_start=datetime.now(timezone.utc),
        window_end=datetime.now(timezone.utc),
        evidence=[],
        recommended_actions=["Review the activity"]
    )

    assert first.alert_id != second.alert_id
    assert first.created_at.tzinfo is not None


def test_reject_invalid_ip():
    with pytest.raises(ValidationError):
        SecurityAlert(
            alert_type="TEST",
            title="Test alert",
            description="Testing alert creation",
            severity="HIGH",
            confidence=0.85,
            source_ip="999.999.999.999",
            failed_attempts=3,
            window_seconds=120,
            window_start=datetime.now(timezone.utc),
            window_end=datetime.now(timezone.utc),
            evidence=[],
            recommended_actions=[]
        )


def test_reject_invalid_confidence():
    with pytest.raises(ValidationError):
        SecurityAlert(
            alert_type="TEST",
            title="Test alert",
            description="Testing alert creation",
            severity="HIGH",
            confidence=1.5,
            source_ip="192.168.1.50",
            failed_attempts=3,
            window_seconds=120,
            window_start=datetime.now(timezone.utc),
            window_end=datetime.now(timezone.utc),
            evidence=[],
            recommended_actions=[]
        )
