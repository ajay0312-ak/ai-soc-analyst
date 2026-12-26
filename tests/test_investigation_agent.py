
import json

from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from app.schemas.alert import SecurityAlert, Evidence
from app.services.investigation_agent import investigate_alert


@pytest.fixture
def sample_alert():
    return SecurityAlert(
        alert_type="REPEATED_FAILED_LOGINS",
        title="Repeated SSH login failures",
        description="Three failed SSH logins detected.",
        severity="HIGH",
        confidence=0.85,
        source_ip="192.168.1.50",
        failed_attempts=3,
        window_seconds=120,
        window_start=datetime.now(timezone.utc),
        window_end=datetime.now(timezone.utc),
        evidence=[
            Evidence(
                username="admin",
                line_number=1,
                timestamp=datetime.now(timezone.utc),
                raw_log="Failed password for admin from 192.168.1.50"
            ),
            Evidence(
                username="admin",
                line_number=2,
                timestamp=datetime.now(timezone.utc),
                raw_log="Failed password for admin from 192.168.1.50"
            ),
        ],
        recommended_actions=["Review authentication activity"]
    )


def test_investigation_agent_returns_report(sample_alert):

    ai_output = {
        "incident_summary": "Repeated SSH authentication failures.",
        "confirmed_observations": [
            "Two supplied log entries show failed SSH logins."
        ],
        "hypotheses": [
            "The activity may indicate a brute-force attempt."
        ],
        "evidence_references": [1, 2],
        "mitre_attack": [],
        "risk_assessment": "HIGH",
        "recommended_next_steps": [
            "Review authentication logs for successful logins."
        ],
        "analyst_conclusion": (
            "Suspicious authentication activity requires review."
        )
    }

    mock_response = {
        "choices": [
            {
                "message": {
                    "content": json.dumps(ai_output)
                }
            }
        ]
    }

    with patch(
        "app.services.investigation_agent.httpx.post"
    ) as mock_post:

        mock_post.return_value.json.return_value = mock_response
        mock_post.return_value.raise_for_status.return_value = None

        report = investigate_alert(sample_alert)

    assert report.alert_id == str(sample_alert.alert_id)
    assert report.risk_assessment == "HIGH"
    assert report.evidence_references == [1, 2]


def test_reject_unknown_evidence_references(sample_alert):

    ai_output = {
        "incident_summary": "Test investigation.",
        "confirmed_observations": [],
        "hypotheses": [],
        "evidence_references": [999],
        "mitre_attack": [],
        "risk_assessment": "HIGH",
        "recommended_next_steps": [],
        "analyst_conclusion": "Needs review."
    }

    mock_response = {
        "choices": [
            {
                "message": {
                    "content": json.dumps(ai_output)
                }
            }
        ]
    }

    with patch(
        "app.services.investigation_agent.httpx.post"
    ) as mock_post:

        mock_post.return_value.json.return_value = mock_response
        mock_post.return_value.raise_for_status.return_value = None

        with pytest.raises(ValueError):
            investigate_alert(sample_alert)
