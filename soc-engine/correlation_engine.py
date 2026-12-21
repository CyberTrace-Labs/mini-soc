
import sqlite3
import uuid

from datetime import datetime, timedelta
from detection_engine import detect_threats
from event_storage import DB_PATH


CORRELATION_WINDOW = timedelta(minutes=10)

SEVERITY_LEVELS = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4
}


def correlate_alerts():

    alerts = detect_threats()

    conn = sqlite3.connect(
        DB_PATH.as_uri() + "?mode=ro",
        uri=True
    )

    conn.row_factory = sqlite3.Row

    try:
        events = {
            row["event_id"]: dict(row)
            for row in conn.execute("SELECT * FROM events")
        }
    finally:
        conn.close()

    incidents = []

    for alert in sorted(
        alerts, key=lambda a: a["timestamp"]
    ):

        timestamp = datetime.fromisoformat(
            alert["timestamp"]
        )

        source = events[
            alert["evidence_ids"][0]
        ]["source"]

        matched_incident = None

        for incident in reversed(incidents):

            last_seen = datetime.fromisoformat(
                incident["last_seen"]
            )

            if (
                (
                    alert["username"]
                    or (
                        source.lower() in {"suricata", "ufw"}
                        and alert["source_ip"]
                        and alert["source_ip"].lower() != "unknown"
                        and incident["alerts"][0]["alert_type"]
                        == alert["alert_type"]
                    )
                )
                and incident["source"] == source
                and incident["source_ip"] == alert["source_ip"]
                and incident["username"] == alert["username"]
                and timedelta(0) <= timestamp - last_seen
                <= CORRELATION_WINDOW
            ):
                matched_incident = incident
                break

        if matched_incident is None:

            matched_incident = {
                "incident_id": str(uuid.uuid5(
                    uuid.NAMESPACE_URL,
                    alert["rule_id"] + ":" +
                    alert["evidence_ids"][0]
                )),
                "source": source,
                "source_ip": alert["source_ip"],
                "username": alert["username"],
                "first_seen": alert["timestamp"],
                "last_seen": alert["timestamp"],
                "severity": alert["severity"],
                "alerts": [],
                "evidence_ids": []
            }

            incidents.append(matched_incident)

        matched_incident["alerts"].append(alert)

        matched_incident["evidence_ids"].extend(
            alert["evidence_ids"]
        )

        matched_incident["last_seen"] = alert["timestamp"]

        if (
            SEVERITY_LEVELS[alert["severity"]]
            > SEVERITY_LEVELS[
                matched_incident["severity"]
            ]
        ):
            matched_incident["severity"] = alert["severity"]

    for incident in incidents:

        incident["evidence_ids"] = list(dict.fromkeys(
            incident["evidence_ids"]
        ))

        timeline = sorted(
            [
                events[event_id]
                for event_id in incident["evidence_ids"]
            ],
            key=lambda event: event["timestamp"]
        )

        incident["timeline"] = timeline
        incident["first_seen"] = timeline[0]["timestamp"]
        incident["last_seen"] = timeline[-1]["timestamp"]

        incident["alert_count"] = len(incident["alerts"])
        incident["evidence_count"] = len(timeline)

    return incidents


if __name__ == "__main__":

    incidents = correlate_alerts()

    print("\n=== CYBER TRACE: Correlation Engine ===")
    print("Total Incidents:", len(incidents))

    for incident in incidents:

        print("\n--------------------------------")

        print("Incident ID:", incident["incident_id"])
        print("Username:", incident["username"])
        print("Source IP:", incident["source_ip"])
        print("Severity:", incident["severity"])
        print("Alerts:", incident["alert_count"])
        print("Evidence:", incident["evidence_count"])
        print("First Seen:", incident["first_seen"])
        print("Last Seen:", incident["last_seen"])

        print("\nRelated Alerts:")

        for alert in incident["alerts"]:
            print("-", alert["alert_type"])

        print("\nIncident Timeline:")

        for event in incident["timeline"]:
            print(
                event["timestamp"],
                event["event_type"]
            )
