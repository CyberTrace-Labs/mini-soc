import re

from datetime import datetime, timezone

from external_evidence import (
    load_suricata,
    load_ufw,
    load_wazuh
)


def normalize_timestamp(value, source):

    if source == "suricata":

        return datetime.strptime(
            value, "%Y-%m-%dT%H:%M:%S.%f%z"
        ).astimezone(timezone.utc).isoformat()

    if source == "ufw":

        return datetime.strptime(
            "2026 " + value,
            "%Y %b %d %H:%M:%S"
        ).replace(
            tzinfo=timezone.utc
        ).isoformat()

    if source == "wazuh":

        value = re.sub(
            r"(\.\d{6})\d+",
            r"\1",
            value
        )

        return datetime.strptime(
            value,
            "%b %d, %Y @ %H:%M:%S.%f"
        ).isoformat()

    raise ValueError("Unsupported source")


def normalize_evidence_file(file_path, source):

    loaders = {
        "suricata": load_suricata,
        "ufw": load_ufw,
        "wazuh": load_wazuh
    }

    source = source.lower()

    if source not in loaders:
        raise ValueError(f"Unsupported source: {source}")

    events = loaders[source](file_path)

    return normalize_records(events)


def normalize_events():

    events = (
        load_suricata()
        + load_ufw()
        + load_wazuh()
    )

    return normalize_records(events)


def normalize_records(events):

    normalized = []

    for event in events:

        event = event.copy()

        event["original_timestamp"] = event["timestamp"]

        event["timestamp"] = normalize_timestamp(
            event["timestamp"],
            event["source"]
        )

        if event["source"] == "suricata":

            event["outcome"] = "unknown"

        if event["source"] == "wazuh":

            event["timestamp_status"] = "timezone_unconfirmed"

        else:

            event["timestamp_status"] = "utc"

        normalized.append(event)

    return normalized


if __name__ == "__main__":

    events = normalize_events()

    print("=== CYBER TRACE Event Normalization ===")

    for event in events:

        print(
            event["source"],
            event["timestamp"],
            event["event_type"],
            event["outcome"]
        )

    print("\nNormalized Events:", len(events))

    print("Normalization: SUCCESS")
