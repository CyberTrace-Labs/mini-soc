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
    verify_external_record
)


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

    print("Registered External Events:", len(events))
    print("Registered Evidence Files:", len(evidence_metadata))

    print("\nExternal Integration: SUCCESS")
    print("Integrated Events:", len(clean_events))


if __name__ == "__main__":
    integrate_external_events()
