import re

from datetime import datetime, timezone

from external_evidence import (
    load_suricata,
    load_ufw,
    load_wazuh
)


# Verified against historical journal on 2026-12-21.
# All 11 records matched the UTC journal for 2026-12-13.
VERIFIED_UFW_CONTEXT = {
    "6a26a46dd1352be512194a420295772c2ca68c35b0a82958f1fee4eefd6bc42a": {
        "year": 2026,
        "timezone": timezone.utc
    }
}


def normalize_timestamp(value, source, evidence_hash=None):

    if source == "suricata":

        return datetime.strptime(
            value, "%Y-%m-%dT%H:%M:%S.%f%z"
        ).astimezone(timezone.utc).isoformat()

    if source == "ufw":

        context = VERIFIED_UFW_CONTEXT.get(evidence_hash)

        if context is None:
            return value

        return datetime.strptime(
            str(context["year"]) + " " + value,
            "%Y %b %d %H:%M:%S"
        ).replace(
            tzinfo=context["timezone"]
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
            event["source"],
            event.get("evidence_hash")
        )

        if event["source"] == "suricata":

            event["outcome"] = "unknown"

        if event["source"] == "wazuh":

            event["timestamp_status"] = "timezone_unconfirmed"

        elif (
            event["source"] == "ufw"
            and event.get("evidence_hash")
            not in VERIFIED_UFW_CONTEXT
        ):

            event["timestamp_status"] = "year_timezone_unconfirmed"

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
