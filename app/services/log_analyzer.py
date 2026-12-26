
import re
import ipaddress

from datetime import datetime, timezone
from collections import defaultdict

from app.schemas.alert import SecurityAlert


FAILED_LOGIN_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}).*?"
    r"Failed password for (?:invalid user )?(?P<username>\S+) "
    r"from (?P<source_ip>\S+)"
)


def analyze_auth_logs(
    file_path,
    threshold=3,
    window_seconds=120,
    year=None
):
    if threshold < 1:
        raise ValueError("threshold must be at least 1")

    if window_seconds < 1:
        raise ValueError("window_seconds must be at least 1")

    if year is None:
        year = datetime.now(timezone.utc).year

    failures = defaultdict(list)

    with open(file_path, "r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            match = FAILED_LOGIN_PATTERN.search(line)

            if not match:
                continue

            timestamp_text = match.group("timestamp")
            username = match.group("username")
            source_ip = match.group("source_ip")

            try:
                ipaddress.ip_address(source_ip)

                timestamp = datetime.strptime(
                    f"{year} {timestamp_text}",
                    "%Y %b %d %H:%M:%S"
                ).replace(tzinfo=timezone.utc)

            except ValueError:
                continue

            failures[source_ip].append({
                "username": username,
                "timestamp": timestamp,
                "line_number": line_number,
                "evidence": line.strip()
            })

    alerts = []

    for source_ip, events in failures.items():
        events.sort(key=lambda event: event["timestamp"])

        left = 0

        for right, current_event in enumerate(events):
            while (
                current_event["timestamp"] - events[left]["timestamp"]
            ).total_seconds() > window_seconds:
                left += 1

            window_events = events[left:right + 1]

            if len(window_events) >= threshold:
                alert = SecurityAlert(
                    alert_type="REPEATED_FAILED_LOGINS",
                    title="Repeated SSH login failures",
                    description=(
                        f"{len(window_events)} failed SSH login attempts "
                        f"from {source_ip} occurred within "
                        f"{window_seconds} seconds."
                    ),
                    severity="HIGH",
                    confidence=0.85,
                    source_ip=source_ip,
                    failed_attempts=len(window_events),
                    window_seconds=window_seconds,
                    window_start=window_events[0]["timestamp"],
                    window_end=current_event["timestamp"],
                    evidence=[
                        {
                            "username": event["username"],
                            "line_number": event["line_number"],
                            "timestamp": event["timestamp"],
                            "raw_log": event["evidence"]
                        }
                        for event in window_events
                    ],
                    recommended_actions=[
                        "Review authentication activity for this source IP.",
                        "Check whether any login attempts succeeded.",
                        "Verify whether the source IP is authorized.",
                        "Follow incident response procedures if malicious activity is confirmed."
                    ]
                )

                alerts.append(alert.model_dump(mode="json"))
                break

    return alerts
