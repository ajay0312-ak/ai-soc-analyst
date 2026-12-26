
from pathlib import Path

from app.services.log_analyzer import analyze_auth_logs


SAMPLE_LOG = Path("data/samples/auth.log")


def test_detect_repeated_failed_logins():
    alerts = analyze_auth_logs(SAMPLE_LOG, threshold=3)

    assert len(alerts) == 1
    assert alerts[0]["source_ip"] == "192.168.1.50"
    assert alerts[0]["failed_attempts"] == 3


def test_preserve_evidence():
    alerts = analyze_auth_logs(SAMPLE_LOG, threshold=3)

    evidence = alerts[0]["evidence"]

    assert len(evidence) == 3
    assert evidence[0]["username"] == "admin"
    assert evidence[0]["line_number"] == 1


def test_ignore_below_threshold():
    alerts = analyze_auth_logs(SAMPLE_LOG, threshold=4)

    assert alerts == []


def test_ignore_events_outside_time_window(tmp_path):
    log = tmp_path / "auth.log"

    log.write_text(
        "Dec 14 09:00:00 server sshd[1]: Failed password for admin from 192.168.1.50 port 5001 ssh2\n"
        "Dec 14 09:05:00 server sshd[2]: Failed password for admin from 192.168.1.50 port 5002 ssh2\n"
        "Dec 14 09:10:00 server sshd[3]: Failed password for admin from 192.168.1.50 port 5003 ssh2\n"
    )

    alerts = analyze_auth_logs(log, threshold=3, window_seconds=120)

    assert alerts == []


def test_detect_events_within_time_window(tmp_path):
    log = tmp_path / "auth.log"

    log.write_text(
        "Dec 14 09:10:00 server sshd[1]: Failed password for admin from 192.168.1.50 port 5001 ssh2\n"
        "Dec 14 09:10:30 server sshd[2]: Failed password for admin from 192.168.1.50 port 5002 ssh2\n"
        "Dec 14 09:11:00 server sshd[3]: Failed password for root from 192.168.1.50 port 5003 ssh2\n"
    )

    alerts = analyze_auth_logs(log, threshold=3, window_seconds=120)

    assert len(alerts) == 1
    assert alerts[0]["failed_attempts"] == 3


def test_reject_invalid_ip(tmp_path):
    log = tmp_path / "auth.log"

    log.write_text(
        "Dec 14 09:10:00 server sshd[1]: Failed password for admin from 999.999.999.999 port 5001 ssh2\n"
    )

    alerts = analyze_auth_logs(log, threshold=1)

    assert alerts == []


def test_validate_threshold():
    import pytest

    with pytest.raises(ValueError):
        analyze_auth_logs(SAMPLE_LOG, threshold=0)

