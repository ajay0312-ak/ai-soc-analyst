import json
import threading
import uuid

from datetime import datetime, timezone
from pathlib import Path
from typing import Any


DEFAULT_AUDIT_PATH = Path("logs/audit.jsonl")
_write_lock = threading.Lock()


def record_event(
    event_type: str,
    actor: str = "system",
    alert_id: str | None = None,
    details: dict[str, Any] | None = None,
    audit_path: Path | None = None,
) -> dict[str, Any]:
    """Append one structured security workflow event to the audit log."""

    if not event_type.strip():
        raise ValueError("event_type cannot be empty")

    if not actor.strip():
        raise ValueError("actor cannot be empty")

    event = {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "actor": actor,
        "alert_id": alert_id,
        "details": details or {},
    }

    destination = Path(audit_path) if audit_path else DEFAULT_AUDIT_PATH
    destination.parent.mkdir(parents=True, exist_ok=True)

    with _write_lock:
        with destination.open("a", encoding="utf-8") as file:
            file.write(json.dumps(event, ensure_ascii=False) + "\n")

    return event
