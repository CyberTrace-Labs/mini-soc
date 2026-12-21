import time
import json
import hashlib
import uuid

from datetime import datetime, timezone

from log_ingestion import (
    LOG_PATH,
    load_logs,
    load_snapshot
)

from log_processor import process_logs
from event_storage import store_events
from risk_engine import score_incidents

from forensics_engine import (
    collect_evidence,
    EVIDENCE_DIR
)

from chain_of_custody import (
    SYSTEM_ACTOR,
    initialize_custody,
    record_custody,
    load_custody,
    verify_custody_chain
)

from evidence_mapping import (
    has_verified_mapping,
    verify_incident_snapshot,
    link_incident_to_evidence,
    incident_fingerprint,
    get_incident_evidence,
    verify_saved_evidence,
    has_custody_link
)

from evidence_report import generate_report, generate_multi_file_report
from evidence_mapping import (
    resolve_external_evidence_set,
    has_verified_evidence_set,
    verify_multi_file_report_registration
)


CHECK_INTERVAL = 5


def file_signature():

    info = LOG_PATH.stat()

    return info.st_mtime_ns, info.st_size


def find_recoverable_evidence(incident):

    fingerprint = incident_fingerprint(incident)

    links = get_incident_evidence(
        incident["incident_id"]
    )

    for link in links:

        if link["fingerprint"] != fingerprint:
            continue

        try:

            evidence_id = link["evidence_id"]

            if str(uuid.UUID(evidence_id)) != evidence_id:
                continue

            folder = EVIDENCE_DIR / evidence_id

            metadata = json.loads(
                (folder / "metadata.json").read_text(
                    encoding="utf-8"
                )
            )

            if metadata["evidence_id"] != evidence_id:
                continue

            if not verify_saved_evidence(metadata):
                continue

            if not verify_custody_chain(folder):
                continue

            snapshot = (
                folder / "security.jsonl"
            ).read_bytes()

            if hashlib.sha256(snapshot).hexdigest() != metadata["evidence_hash"]:
                continue

            if verify_incident_snapshot(
                incident,
                snapshot
            ):

                return metadata

        except (
            OSError,
            ValueError,
            KeyError,
            TypeError,
            TimeoutError
        ):

            continue

    return None


def complete_incident_link(incident, metadata):

    initialize_custody(metadata)

    folder = EVIDENCE_DIR / metadata["evidence_id"]

    fingerprint = incident_fingerprint(incident)

    records = load_custody(folder)

    already_linked = has_custody_link(
        folder,
        incident
    )

    already_prepared = any(
        record["action"] == "INCIDENT_LINK_PREPARED"
        and record["details"].get("incident_id")
        == incident["incident_id"]
        and record["details"].get("fingerprint")
        == fingerprint
        for record in records
    )

    if not already_linked and not already_prepared:

        record_custody(
            folder,
            SYSTEM_ACTOR,
            "INCIDENT_LINK_PREPARED",
            {
                "incident_id": incident["incident_id"],
                "fingerprint": fingerprint,
                "event_ids": incident["evidence_ids"]
            }
        )

    link = link_incident_to_evidence(
        incident,
        metadata
    )

    if not already_linked:

        record_custody(
            folder,
            SYSTEM_ACTOR,
            "INCIDENT_LINKED",
            {
                "incident_id": incident["incident_id"],
                "fingerprint": link["fingerprint"],
                "event_ids": incident["evidence_ids"],
                "evidence_link_verified": True
            }
        )

    if not has_custody_link(folder, incident):

        raise RuntimeError(
            "Incident custody link verification failed."
        )

    print(
        "Incident linked:",
        incident["incident_id"]
    )

    return link


def ensure_evidence_report(evidence_id, incidents):

    folder = EVIDENCE_DIR / evidence_id

    expected = set()

    for incident in incidents:

        fingerprint = incident_fingerprint(incident)

        links = get_incident_evidence(
            incident["incident_id"]
        )

        if any(
            link["evidence_id"] == evidence_id
            and link["fingerprint"] == fingerprint
            for link in links
        ) and has_custody_link(folder, incident):

            expected.add(fingerprint)

    if not expected:
        return

    if not verify_custody_chain(folder):

        raise RuntimeError(
            "Custody integrity failed."
        )

    metadata = json.loads(
        (folder / "metadata.json").read_text(
            encoding="utf-8"
        )
    )

    if (
        metadata["evidence_id"] != evidence_id
        or not verify_saved_evidence(metadata)
    ):

        raise RuntimeError(
            "Evidence integrity failed."
        )

    records = load_custody(folder)

    for report_path in folder.glob("report_*.json"):

        try:

            report_bytes = report_path.read_bytes()

            report = json.loads(report_bytes)

            report_hash = hashlib.sha256(
                report_bytes
            ).hexdigest()

            report_fingerprints = {
                incident["fingerprint"]
                for incident in report["incidents"]
            }

            recorded = any(
                record["action"] == "REPORT_GENERATED"
                and record["details"].get("report_id")
                == report["report_id"]
                and record["details"].get("report_hash")
                == report_hash
                for record in records
            )

            if (
                recorded
                and report["evidence"]["evidence_id"]
                == evidence_id
                and report_path.name
                == f"report_{report['report_id']}.json"
                and report_fingerprints == expected
            ):

                print("Verified report already exists.")

                return

        except (
            OSError,
            ValueError,
            KeyError,
            TypeError
        ):

            continue

    generate_report(
        evidence_id,
        incidents=incidents,
        actor=SYSTEM_ACTOR
    )


def process_incident_evidence(incidents, snapshot):

    linked_count = 0

    recovered_count = 0

    pending_incidents = []

    for incident in incidents:

        if has_verified_mapping(incident):
            continue

        recovered_metadata = find_recoverable_evidence(
            incident
        )

        if recovered_metadata is not None:

            complete_incident_link(
                incident,
                recovered_metadata
            )

            recovered_count += 1

            print(
                "Recovered evidence link:",
                incident["incident_id"]
            )

            continue

        if not verify_incident_snapshot(
            incident,
            snapshot
        ):

            print(
                "Evidence unavailable or mismatched:",
                incident["incident_id"]
            )

            continue

        pending_incidents.append(incident)

    if not pending_incidents:

        print("No new evidence required.")

        print(
            "Recovered Evidence Links:",
            recovered_count
        )

        return 0

    metadata = collect_evidence(snapshot)

    initialize_custody(metadata)

    for incident in pending_incidents:

        complete_incident_link(
            incident,
            metadata
        )

        linked_count += 1

    print("Evidence ID:", metadata["evidence_id"])

    print("SHA-256:", metadata["evidence_hash"])

    print("Evidence Integrity: Verified")

    print(
        "Recovered Evidence Links:",
        recovered_count
    )

    return linked_count


def ensure_external_reports(incidents):

    generated = 0

    for incident in incidents:

        if not has_verified_evidence_set(incident):
            continue

        evidence_set = resolve_external_evidence_set(incident)
        fingerprint = incident_fingerprint(incident)
        primary = min(
            evidence_set,
            key=lambda item: item["evidence_id"]
        )

        folder = EVIDENCE_DIR / primary["evidence_id"]
        existing = False

        for path in folder.glob("report_*.json"):
            try:
                data = path.read_bytes()
                report = json.loads(data)
                digest = hashlib.sha256(data).hexdigest()

                if report["evidence"]["evidence_id"] != primary["evidence_id"]:
                    continue

                if path.name != f"report_{report['report_id']}.json":
                    continue

                if not any(
                    item["fingerprint"] == fingerprint
                    for item in report["incidents"]
                ):
                    continue

                if not verify_custody_chain(folder):
                    continue

                if not any(
                    record["action"] == "REPORT_GENERATED"
                    and record["details"].get("report_id") == report["report_id"]
                    and record["details"].get("report_hash") == digest
                    for record in load_custody(folder)
                ):
                    continue

                if not verify_multi_file_report_registration(report, digest):
                    continue

                if len(evidence_set) > 1 and report.get("evidence_scope") != "MULTI_FILE":
                    continue

                existing = True
                break

            except (OSError, ValueError, KeyError, TypeError, RuntimeError):
                continue

        if existing:
            continue

        if len(evidence_set) == 1:
            generate_report(
                primary["evidence_id"],
                incidents=[incident]
            )
        else:
            generate_multi_file_report(incident)

        generated += 1

    print("New External Reports:", generated)
    return generated


def run_pipeline():

    before = file_signature()

    snapshot = load_snapshot()

    after = file_signature()

    if before != after:

        print(
            "Logs changed during reading. Retrying..."
        )

        return None

    raw_logs = load_logs(snapshot)

    clean_logs = process_logs(raw_logs)

    store_events(clean_logs)

    incidents = score_incidents()

    total_alerts = sum(
        incident["alert_count"]
        for incident in incidents
    )

    print("\n=== AUTOMATIC SOC ANALYSIS ===")

    print(
        "Updated At:",
        datetime.now(timezone.utc)
    )

    print("Security Alerts:", total_alerts)

    print("Incidents:", len(incidents))

    print("\n=== AUTOMATIC DIGITAL FORENSICS ===")

    linked_count = process_incident_evidence(
        incidents,
        snapshot
    )

    print("New Evidence Links:", linked_count)

    print("\n=== AUTOMATIC FORENSIC REPORTS ===")

    if EVIDENCE_DIR.exists():

        for folder in EVIDENCE_DIR.iterdir():

            if (
                folder.is_dir()
                and not folder.name.startswith(".")
                and (folder / "metadata.json").is_file()
            ):

                ensure_evidence_report(
                    folder.name,
                    incidents
                )

    ensure_external_reports(incidents)

    print("\nPipeline completed successfully!")

    return after


def start_worker():

    last_signature = None

    print("CYBER TRACE SOC Worker started.")

    print("Monitoring security logs every 5 seconds...")

    print("Automatic Digital Forensics enabled.")

    print("Evidence Link Recovery enabled.")

    print("Automatic Forensic Reports enabled.")

    print("Press Ctrl+C to stop.\n")

    try:

        while True:

            try:

                current_signature = file_signature()

                if current_signature != last_signature:

                    result = run_pipeline()

                    if result is not None:

                        last_signature = result

            except Exception as error:

                print("Pipeline error:", error)

                print("Will retry automatically.")

            time.sleep(CHECK_INTERVAL)

    except KeyboardInterrupt:

        print("\nSOC Worker stopped.")


if __name__ == "__main__":

    start_worker()