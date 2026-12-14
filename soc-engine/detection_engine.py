
import sqlite3

from collections import defaultdict, deque
from datetime import datetime, timedelta
from event_storage import DB_PATH


FAILED_LOGIN_THRESHOLD = 5
TIME_WINDOW = timedelta(minutes=5)


def detect_threats():

    conn = sqlite3.connect(
        DB_PATH.as_uri() + "?mode=ro",
        uri=True
    )

    conn.row_factory = sqlite3.Row

    try:
        events = conn.execute("""
            SELECT * FROM events
            ORDER BY timestamp
        """).fetchall()

    finally:
        conn.close()

    alerts = []
    failed_attempts = defaultdict(deque)

    for event in events:

        event_type = event["event_type"]
        username = event["username"]
        source_ip = event["source_ip"]

        timestamp = datetime.fromisoformat(
            event["timestamp"]
        )

        # DET-001: Possible Brute Force
        if event_type == "LOGIN_FAILED":

            key = (
                event["source"],
                source_ip,
                username
            )

            attempts = failed_attempts[key]

            while attempts and (
                timestamp - attempts[0][0] > TIME_WINDOW
            ):
                attempts.popleft()

            attempts.append(
                (timestamp, event["event_id"])
            )

            if len(attempts) >= FAILED_LOGIN_THRESHOLD:

                alerts.append({
                    "rule_id": "DET-001",
                    "alert_type": "POSSIBLE_BRUTE_FORCE",
                    "severity": "HIGH",
                    "timestamp": event["timestamp"],
                    "source_ip": source_ip,
                    "username": username,
                    "event_count": len(attempts),
                    "evidence_ids": [
                        item[1] for item in attempts
                    ]
                })

                attempts.clear()

        # DET-002: Unauthorized Access
        elif event_type == "ACCESS_DENIED":

            alerts.append({
                "rule_id": "DET-002",
                "alert_type": "UNAUTHORIZED_ACCESS",
                "severity": "MEDIUM",
                "timestamp": event["timestamp"],
                "source_ip": source_ip,
                "username": username,
                "event_count": 1,
                "evidence_ids": [event["event_id"]]
            })

        # DET-003: CSRF Violation
        elif event_type == "CSRF_REJECTED":

            alerts.append({
                "rule_id": "DET-003",
                "alert_type": "CSRF_VIOLATION",
                "severity": "MEDIUM",
                "timestamp": event["timestamp"],
                "source_ip": source_ip,
                "username": username,
                "event_count": 1,
                "evidence_ids": [event["event_id"]]
            })

    return alerts


if __name__ == "__main__":

    alerts = detect_threats()

    print("\n=== CYBER TRACE: Detection Engine ===")
    print("Total Alerts:", len(alerts))

    for alert in alerts:

        print("\n------------------------------")

        for key, value in alert.items():
            print(f"{key}: {value}")
