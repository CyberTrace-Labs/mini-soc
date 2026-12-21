import pandas as pd

from external_normalizer import normalize_events
from log_processor import process_logs
from event_storage import store_events


def integrate_external_events():

    events = normalize_events()
    df = pd.DataFrame(events)

    df["source_ip"] = (
        df["source_ip"]
        .replace("", pd.NA)
        .fillna("unknown")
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
