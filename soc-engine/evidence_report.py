
import json
import uuid
import hashlib
import pandas as pd

from io import BytesIO
from datetime import datetime, timezone
from correlation_engine import correlate_alerts
from forensics_engine import EVIDENCE_DIR
from log_processor import process_logs
from chain_of_custody import record_custody


def generate_report():

    folders = [
        folder for folder in EVIDENCE_DIR.iterdir()
        if folder.is_dir()
        and (folder / "metadata.json").is_file()
    ]

    if not folders:
        raise FileNotFoundError("No evidence found")

    latest = max(
        folders,
        key=lambda folder:
        (folder / "metadata.json").stat().st_mtime
    )

    metadata = json.loads(
        (latest / "metadata.json").read_text(
            encoding="utf-8"
        )
    )

    evidence_path = latest / metadata["evidence_file"]

    evidence_bytes = evidence_path.read_bytes()

    current_hash = hashlib.sha256(
        evidence_bytes
    ).hexdigest()

    verified = (
        current_hash == metadata["evidence_hash"]
        and current_hash == metadata["original_hash"]
        and metadata["integrity_verified"]
    )

    if not verified:
        raise ValueError("Evidence integrity failed")

    snapshot = process_logs(
        pd.read_json(
            BytesIO(evidence_bytes), lines=True
        )
    )

    snapshot_events = {}

    for _, row in snapshot.iterrows():

        event = {
            key: None if pd.isna(value) else value
            for key, value in row.items()
        }

        event["timestamp"] = (
            row["timestamp"].isoformat()
        )

        snapshot_events[event["event_id"]] = event

    incidents = correlate_alerts()

    for incident in incidents:

        incident["evidence_id"] = metadata["evidence_id"]

        incident["evidence_link_verified"] = all(
            snapshot_events.get(event["event_id"]) == event
            for event in incident["timeline"]
        )

    custody_path = latest / "custody.jsonl"

    custody = []

    if custody_path.exists():

        custody = [
            json.loads(line)
            for line in custody_path.read_text(
                encoding="utf-8"
            ).splitlines()
        ]

    report = {
        "report_id": str(uuid.uuid4()),
        "project": "CYBER TRACE",
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "total_incidents": len(incidents),
        "integrity_verified": verified,
        "evidence": metadata,
        "chain_of_custody": custody,
        "incidents": incidents
    }

    report_path = latest / (
        "report_" + report["report_id"] + ".json"
    )

    with report_path.open(
        "x", encoding="utf-8"
    ) as file:
        json.dump(report, file, indent=4)

    actor = input("Enter analyst ID: ").strip()

    if actor:
        record_custody(
            latest,
            actor,
            "REPORT_GENERATED",
            {"report_id": report["report_id"]}
        )

    print("\n=== CYBER TRACE: Evidence Report ===")

    print("Total Incidents:", len(incidents))
    print("Evidence Integrity:", verified)
    print("Custody Records:", len(custody))

    for incident in incidents:
        print(
            incident["incident_id"],
            "Evidence Link:",
            incident["evidence_link_verified"]
        )

    print("\nReport generated successfully!")
    print("Saved to:", report_path)

    return report


if __name__ == "__main__":
    generate_report()
