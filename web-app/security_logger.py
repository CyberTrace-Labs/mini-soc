import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
 
LOG_PATH = (
    Path(__file__).resolve().parent
    / "instance"
    / "security.jsonl"
)
 
 
def log_event(event_type, username=None,
              source_ip=None, outcome=None):
 
    event = {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "source": "web_application",
        "event_type": event_type,
        "username": username,
        "source_ip": source_ip,
        "outcome": outcome
    }
 
    LOG_PATH.parent.mkdir(
        parents=True, exist_ok=True
    )
 
    with LOG_PATH.open(
        "a", encoding="utf-8"
    ) as file:
        file.write(json.dumps(event) + "\n")


