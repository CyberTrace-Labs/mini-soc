import pandas as pd

from external_normalizer import normalize_evidence_file
from external_evidence import RAW_DIR, file_hash
from acquisition_verifier import (
    ACQUISITION_RECORDS,
    verify_acquisition
)
from log_processor import process_logs
from event_storage import store_events
from forensics_engine import collect_evidence
from chain_of_custody import initialize_custody
from evidence_mapping import (
    register_external_event,
    verify_external_record,
    link_incident_to_evidence_set,
    has_verified_evidence_set
)
from risk_engine import score_incidents
from soc_worker import ensure_external_reports


def load_verified_external_events():

    events = []

    for source in ("suricata", "ufw", "wazuh"):

        filename = ACQUISITION_RECORDS[source][0]
        path = RAW_DIR / filename

        expected_hash = verify_acquisition(source)

        records = normalize_evidence_file(path, source)

        if not records:
            raise ValueError(f"No events: {source}")

        for event in records:

            if event["evidence_hash"] != expected_hash:
                raise ValueError(
                    f"Event evidence hash mismatch: {source}"
                )

            if event["evidence_file"] != filename:
                raise ValueError(
                    f"Evidence filename mismatch: {source}"
                )

        if file_hash(path) != expected_hash:
            raise ValueError(
                f"Evidence changed during import: {source}"
            )

        events.extend(records)

    return events


def integrate_external_events():

    events = load_verified_external_events()
    df = pd.DataFrame(events)

    df["source_ip"] = (
        df["source_ip"]
        .replace("", pd.NA)

    )

    clean_events = process_logs(df)

    if len(clean_events) != len(events):
        raise ValueError(
            "External event count mismatch."
        )

    evidence_metadata = {}

    for source in ("suricata", "ufw", "wazuh"):
        filename = ACQUISITION_RECORDS[source][0]
        path = RAW_DIR / filename
        expected_hash = verify_acquisition(source)

        metadata = collect_evidence(
            source=source,
            source_path=path,
            expected_hash=expected_hash
        )

        initialize_custody(metadata)
        evidence_metadata[source] = metadata

    for event in events:
        metadata = evidence_metadata[event["source"]]

        if not verify_external_record(event, metadata):
            raise RuntimeError(
                "External evidence verification failed."
            )

    store_events(clean_events)

    for event in events:
        register_external_event(
            event,
            evidence_metadata[event["source"]]
        )

    incidents = score_incidents()
    imported_ids = {event["event_id"] for event in events}
    linked_ids = set()
    linked_count = 0

    for incident in incidents:
        evidence_ids = set(incident["evidence_ids"])

        if not evidence_ids.intersection(imported_ids):
            continue

        link_incident_to_evidence_set(incident)

        if not has_verified_evidence_set(incident):
            raise RuntimeError(
                "Incident evidence verification failed: "
                + incident["incident_id"]
            )

        linked_ids.update(evidence_ids & imported_ids)
        linked_count += 1

    if linked_ids != imported_ids:
        raise RuntimeError(
            "Incomplete external incident evidence coverage."
        )

    ensure_external_reports(incidents)

    print("Verified Linked Incidents:", linked_count)
    print("Verified Linked Events:", len(linked_ids))
    print("Evidence Coverage: PASS")

    print("Registered External Events:", len(events))
    print("Registered Evidence Files:", len(evidence_metadata))

    print("\nExternal Integration: SUCCESS")
    print("Integrated Events:", len(clean_events))


if __name__ == "__main__":
    integrate_external_events()
