import pandas as pd

from external_normalizer import normalize_evidence_file
from external_evidence import RAW_DIR, file_hash
from acquisition_verifier import (
    ACQUISITION_RECORDS,
    verify_acquisition
)
from log_processor import process_logs
from event_storage import store_events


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

    store_events(clean_events)

    print("\nExternal Integration: SUCCESS")
    print("Integrated Events:", len(clean_events))


if __name__ == "__main__":
    integrate_external_events()
