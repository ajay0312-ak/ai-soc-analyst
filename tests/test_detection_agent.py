from pathlib import Path

from app.agents.detection_agent import DetectionAgent


def test_detection_agent_returns_alerts(tmp_path: Path):
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Dec 14 09:10:01 server sshd[1001]: Failed password for invalid user admin from 192.168.1.50 port 50221 ssh2\n"
        "Dec 14 09:10:05 server sshd[1002]: Failed password for invalid user admin from 192.168.1.50 port 50222 ssh2\n"
        "Dec 14 09:10:09 server sshd[1003]: Failed password for root from 192.168.1.50 port 50223 ssh2\n",
        encoding="utf-8",
    )

    alerts = DetectionAgent().run(
        log_file,
        threshold=3,
        window_seconds=120,
        year=2026,
    )

    assert len(alerts) == 1
    assert str(alerts[0].source_ip) == "192.168.1.50"
    assert alerts[0].failed_attempts == 3


def test_detection_agent_returns_empty_list_for_no_attacks(tmp_path: Path):
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Dec 14 09:12:01 server sshd[1004]: Accepted password for kanna from 192.168.1.20 port 50224 ssh2\n",
        encoding="utf-8",
    )

    alerts = DetectionAgent().run(log_file, year=2026)

    assert alerts == []
