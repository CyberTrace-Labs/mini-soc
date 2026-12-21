
import sqlite3

from collections import defaultdict, deque
from datetime import datetime, timedelta
from event_storage import DB_PATH


FAILED_LOGIN_THRESHOLD = 5

TIME_WINDOW = timedelta(minutes=5)


def has_known_value(value):

    return (
        isinstance(value, str)
        and bool(value.strip())
    )


def detect_threats():

    conn = sqlite3.connect(
        DB_PATH.as_uri() + "?mode=ro",
        uri=True
    )

    conn.row_factory = sqlite3.Row

    try:

        events = conn.execute("""
            SELECT * FROM events
            ORDER BY timestamp, event_id
        """).fetchall()

    finally:

        conn.close()

    alerts = []

    failed_attempts = defaultdict(deque)

    recent_brute_force = {}

    for event in events:

        event_type = event["event_type"]

        username = event["username"]

        source_ip = event["source_ip"]

        source = event["source"]

        outcome = event["outcome"]

        timestamp = datetime.fromisoformat(
            event["timestamp"]
        )

        # Multi-event rules require known identifiers
        can_group = (
            has_known_value(source)
            and has_known_value(source_ip)
            and has_known_value(username)
        )

        key = (
            source,
            source_ip,
            username
        ) if can_group else None

        # DET-001: Possible Brute Force

        if event_type == "LOGIN_FAILED":

            if not can_group:
                continue

            if outcome != "failure":
                continue

            attempts = failed_attempts[key]

            while attempts and (
                timestamp - attempts[0][0] > TIME_WINDOW
            ):

                attempts.popleft()

            attempts.append(
                (timestamp, event["event_id"])
            )

            if len(attempts) >= FAILED_LOGIN_THRESHOLD:

                evidence_ids = [
                    item[1] for item in attempts
                ]

                alerts.append({
                    "rule_id": "DET-001",
                    "alert_type": "POSSIBLE_BRUTE_FORCE",
                    "severity": "HIGH",
                    "timestamp": event["timestamp"],
                    "source_ip": source_ip,
                    "username": username,
                    "event_count": len(evidence_ids),
                    "evidence_ids": evidence_ids
                })

                recent_brute_force[key] = {
                    "timestamp": timestamp,
                    "evidence_ids": evidence_ids
                }

                attempts.clear()

        # DET-004: Login Success After Brute Force

        elif event_type == "LOGIN_SUCCESS":

            if not can_group:
                continue

            if outcome != "success":
                continue

            previous_attack = recent_brute_force.pop(
                key,
                None
            )

            if (
                previous_attack is not None
                and timedelta(0)
                <= timestamp - previous_attack["timestamp"]
                <= TIME_WINDOW
            ):

                evidence_ids = (
                    previous_attack["evidence_ids"]
                    + [event["event_id"]]
                )

                alerts.append({
                    "rule_id": "DET-004",
                    "alert_type": "LOGIN_SUCCESS_AFTER_BRUTE_FORCE",
                    "severity": "HIGH",
                    "timestamp": event["timestamp"],
                    "source_ip": source_ip,
                    "username": username,
                    "event_count": len(evidence_ids),
                    "evidence_ids": evidence_ids
                })

            failed_attempts.pop(key, None)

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
                "evidence_ids": [
                    event["event_id"]
                ]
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
                "evidence_ids": [
                    event["event_id"]
                ]
            })


        # External Security Detection Rules
        external_rules = {
            ("suricata", "NETWORK_IDS_ALERT"): (
                "DET-005", "NETWORK_IDS_ALERT", "LOW"
            ),
            ("ufw", "FIREWALL_BLOCK"): (
                "DET-006", "FIREWALL_BLOCK", "LOW"
            ),
            ("wazuh", "AUTHENTICATION_FAILURE"): (
                "DET-007", "AUTHENTICATION_FAILURE", "LOW"
            )
        }

        external_rule = external_rules.get(
            (event["source"].lower(), event_type)
        )

        if external_rule:
            rule_id, alert_type, severity = external_rule

            alerts.append({
                "rule_id": rule_id,
                "alert_type": alert_type,
                "severity": severity,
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
