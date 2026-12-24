from contextlib import closing

import hashlib
import json
import sqlite3
import uuid

import pandas as pd

from datetime import datetime, timezone

from forensics_engine import (
    EVIDENCE_DIR,
    calculate_hash,
    get_evidence_path,
    verify_evidence_metadata
)

from log_ingestion import load_logs
from log_processor import process_logs

from chain_of_custody import (
    load_custody,
    verify_custody_chain
)


MAPPING_DB = (
    EVIDENCE_DIR.parent / "evidence_mapping.db"
)


EVENT_FIELDS = (
    "event_id",
    "timestamp",
    "source",
    "event_type",
    "username",
    "source_ip",
    "outcome"
)


def normalize_event(event):

    normalized = {}

    for field in EVENT_FIELDS:

        value = event[field]

        if pd.isna(value):
            normalized[field] = None

        elif field == "timestamp":

            normalized[field] = pd.to_datetime(
                value,
                utc=True
            ).isoformat()

        else:
            normalized[field] = str(value)

    return normalized


def incident_fingerprint(incident):

    timeline = sorted(
        [
            normalize_event(event)
            for event in incident["timeline"]
        ],
        key=lambda event: event["event_id"]
    )

    payload = {
        "incident_id": incident["incident_id"],
        "timeline": timeline
    }

    serialized = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":")
    )

    return hashlib.sha256(
        serialized.encode("utf-8")
    ).hexdigest()


def initialize_mapping_db():

    MAPPING_DB.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with closing(sqlite3.connect(
        MAPPING_DB,
        timeout=30
    )) as conn, conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS evidence_links (
                incident_id TEXT NOT NULL,
                evidence_id TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                linked_at TEXT NOT NULL,

                PRIMARY KEY (
                    incident_id,
                    evidence_id,
                    fingerprint
                )
            )
        """)


def initialize_external_mapping_db():

    initialize_mapping_db()

    with closing(sqlite3.connect(
        MAPPING_DB,
        timeout=30
    )) as conn, conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS external_event_links (
                event_id TEXT PRIMARY KEY,
                evidence_id TEXT NOT NULL,
                source TEXT NOT NULL,
                evidence_file TEXT NOT NULL,
                evidence_hash TEXT NOT NULL,
                record_number INTEGER NOT NULL
                    CHECK(record_number > 0),
                event_payload TEXT NOT NULL,
                linked_at TEXT NOT NULL
            )
        """)



def verify_external_record(event, metadata):
    """
    Verify an external event against the preserved raw evidence.
    """

    try:
        from external_normalizer import normalize_evidence_file
        from log_processor import process_logs

        if not verify_evidence_metadata(metadata):
            return False

        source = metadata.get("source")

        if source not in {"suricata", "ufw", "wazuh"}:
            return False

        if event.get("source") != source:
            return False

        if event.get("evidence_file") != metadata.get("filename"):
            return False

        if event.get("evidence_hash") != metadata.get("original_hash"):
            return False

        number = event.get("record_number")

        if isinstance(number, bool):
            return False

        if not isinstance(number, int) or number < 1:
            return False

        evidence_path = get_evidence_path(metadata)

        records = normalize_evidence_file(
            evidence_path,
            source
        )

        matches = [
            record for record in records
            if record["record_number"] == number
            and record["event_id"] == event["event_id"]
            and record["evidence_hash"] == event["evidence_hash"]
            and record["evidence_file"] == event["evidence_file"]
        ]

        if len(matches) != 1:
            return False

        record = matches[0]

        if record.get("timestamp_status") != "utc":
            return False

        timestamp = pd.Timestamp(record["timestamp"])

        if timestamp.tzinfo is None:
            return False

        expected = process_logs(
            pd.DataFrame([
                {field: record[field] for field in EVENT_FIELDS}
            ])
        )

        supplied = process_logs(
            pd.DataFrame([
                {field: event[field] for field in EVENT_FIELDS}
            ])
        )

        if len(expected) != 1 or len(supplied) != 1:
            return False

        if normalize_event(expected.iloc[0]) != normalize_event(
            supplied.iloc[0]
        ):
            return False

        return verify_evidence_metadata(metadata)

    except (
        ImportError,
        OSError,
        ValueError,
        TypeError,
        KeyError,
        RuntimeError
    ):
        return False


def register_external_event(event, metadata):

    if not verify_external_record(event, metadata):
        raise RuntimeError(
            "External raw record verification failed."
        )


    if not verify_evidence_metadata(metadata):
        raise RuntimeError(
            "External evidence integrity verification failed."
        )

    folder = EVIDENCE_DIR / metadata["evidence_id"]

    stored_metadata = json.loads(
        (folder / "metadata.json").read_text(
            encoding="utf-8"
        )
    )

    if stored_metadata != metadata:
        raise ValueError("Evidence metadata mismatch.")

    if not verify_custody_chain(folder):
        raise RuntimeError("Invalid chain of custody.")

    source = event["source"]
    filename = event["evidence_file"]
    digest = event["evidence_hash"]
    number = event["record_number"]

    if source not in {"wazuh", "suricata", "ufw"}:
        raise ValueError("Unsupported external event source.")

    if (
        isinstance(number, bool)
        or not isinstance(number, int)
        or number < 1
    ):
        raise ValueError("Invalid evidence record number.")

    if source != metadata.get("source"):
        raise ValueError("Evidence source mismatch.")

    if filename != metadata.get("filename"):
        raise ValueError("Evidence filename mismatch.")

    if digest != metadata["original_hash"]:
        raise ValueError("Evidence hash mismatch.")

    expected_id = hashlib.sha256(
        f"{source}:{digest}:{number}".encode("utf-8")
    ).hexdigest()

    if event["event_id"] != expected_id:
        raise ValueError("External event ID mismatch.")

    payload = json.dumps(
        normalize_event(event),
        sort_keys=True,
        separators=(",", ":")
    )

    values = (
        event["event_id"],
        metadata["evidence_id"],
        source,
        filename,
        digest,
        number,
        payload
    )

    initialize_external_mapping_db()

    with closing(sqlite3.connect(
        MAPPING_DB,
        timeout=30
    )) as conn, conn:

        conn.execute("BEGIN IMMEDIATE")

        existing = conn.execute(
            """
            SELECT event_id, evidence_id, source,
                   evidence_file, evidence_hash,
                   record_number, event_payload
            FROM external_event_links
            WHERE event_id = ?
            """,
            (event["event_id"],)
        ).fetchone()

        if existing is not None:

            if existing != values:
                raise ValueError(
                    "Conflicting external evidence mapping."
                )

            return False

        conn.execute(
            """
            INSERT INTO external_event_links (
                event_id,
                evidence_id,
                source,
                evidence_file,
                evidence_hash,
                record_number,
                event_payload,
                linked_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            values + (
                datetime.now(timezone.utc).isoformat(),
            )
        )

    return True


def get_external_event_mapping(event_id):

    initialize_external_mapping_db()

    with closing(sqlite3.connect(
        MAPPING_DB,
        timeout=30
    )) as conn, conn:

        conn.row_factory = sqlite3.Row

        row = conn.execute(
            """
            SELECT *
            FROM external_event_links
            WHERE event_id = ?
            """,
            (event_id,)
        ).fetchone()

        return dict(row) if row is not None else None



def verify_external_incident(incident, metadata):
    """
    Verify complete incident attribution to one external evidence file.
    """

    try:
        if not verify_evidence_metadata(metadata):
            return False

        folder = EVIDENCE_DIR / metadata["evidence_id"]

        stored_metadata = json.loads(
            (folder / "metadata.json").read_text(
                encoding="utf-8"
            )
        )

        if stored_metadata != metadata:
            return False

        if not verify_custody_chain(folder):
            return False

        timeline = incident.get("timeline", [])
        evidence_ids = incident.get("evidence_ids", [])

        if not timeline or not evidence_ids:
            return False

        timeline_ids = [
            event["event_id"] for event in timeline
        ]

        if len(timeline_ids) != len(set(timeline_ids)):
            return False

        if set(timeline_ids) != set(evidence_ids):
            return False

        for event in timeline:

            mapping = get_external_event_mapping(
                event["event_id"]
            )

            if mapping is None:
                return False

            if mapping["evidence_id"] != metadata["evidence_id"]:
                return False

            if mapping["source"] != metadata.get("source"):
                return False

            if mapping["evidence_file"] != metadata.get("filename"):
                return False

            if mapping["evidence_hash"] != metadata["original_hash"]:
                return False

            candidate = dict(event)

            candidate["evidence_file"] = mapping["evidence_file"]
            candidate["evidence_hash"] = mapping["evidence_hash"]
            candidate["record_number"] = mapping["record_number"]

            if not verify_external_record(candidate, metadata):
                return False

            from log_processor import process_logs

            processed = process_logs(
                pd.DataFrame([
                    {
                        field: event[field]
                        for field in EVENT_FIELDS
                    }
                ])
            )

            if len(processed) != 1:
                return False

            stored_event = json.loads(
                mapping["event_payload"]
            )

            stored_event["outcome"] = (
                stored_event.get("outcome") or "unknown"
            )

            if normalize_event(processed.iloc[0]) != stored_event:
                return False

        return (
            verify_evidence_metadata(metadata)
            and verify_custody_chain(folder)
        )

    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        RuntimeError,
        sqlite3.Error
    ):
        return False


def verify_incident_snapshot(incident, snapshot):

    raw_events = load_logs(snapshot)

    clean_events = process_logs(raw_events)

    snapshot_events = {
        str(row["event_id"]): normalize_event(row)
        for row in clean_events.to_dict("records")
    }

    timeline = incident["timeline"]

    if not timeline:
        return False

    timeline_ids = {
        str(event["event_id"])
        for event in timeline
    }

    expected_ids = {
        str(event_id)
        for event_id in incident["evidence_ids"]
    }

    if timeline_ids != expected_ids:
        return False

    return all(
        snapshot_events.get(str(event["event_id"]))
        == normalize_event(event)
        for event in timeline
    )


def verify_saved_evidence(metadata):

    return verify_evidence_metadata(metadata)


def get_incident_evidence(incident_id):

    initialize_mapping_db()

    with closing(sqlite3.connect(
        MAPPING_DB,
        timeout=30
    )) as conn, conn:

        conn.row_factory = sqlite3.Row

        rows = conn.execute(
            """
            SELECT *
            FROM evidence_links
            WHERE incident_id = ?
            ORDER BY linked_at DESC
            """,
            (incident_id,)
        ).fetchall()

        return [dict(row) for row in rows]


def has_custody_link(folder, incident):

    if not verify_custody_chain(folder):
        return False

    fingerprint = incident_fingerprint(incident)

    expected_ids = {
        str(event_id)
        for event_id in incident["evidence_ids"]
    }

    records = load_custody(folder)

    return any(
        record["action"] == "INCIDENT_LINKED"
        and record["details"].get("incident_id")
        == incident["incident_id"]
        and record["details"].get("fingerprint")
        == fingerprint
        and record["details"].get(
            "evidence_link_verified"
        ) is True
        and {
            str(event_id)
            for event_id in record["details"].get(
                "event_ids", []
            )
        } == expected_ids
        for record in records
    )



def verify_incident_evidence(incident, metadata):
    """
    Verify incident evidence using its source-specific format.
    """

    try:

        if not verify_saved_evidence(metadata):
            return False

        folder = EVIDENCE_DIR / metadata["evidence_id"]

        stored_metadata = json.loads(
            (folder / "metadata.json").read_text(
                encoding="utf-8"
            )
        )

        if stored_metadata != metadata:
            return False

        source = metadata.get(
            "source", "web_application"
        )

        if source == "web_application":

            snapshot = get_evidence_path(
                metadata
            ).read_bytes()

            digest = hashlib.sha256(
                snapshot
            ).hexdigest()

            if (
                digest != metadata["original_hash"]
                or digest != metadata["evidence_hash"]
            ):
                return False

            return verify_incident_snapshot(
                incident, snapshot
            )

        if source in {"suricata", "ufw", "wazuh"}:

            return verify_external_incident(
                incident, metadata
            )

        return False

    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        RuntimeError,
        sqlite3.Error
    ):
        return False


def has_verified_mapping(incident):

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

            if (
                verify_incident_evidence(
                    incident, metadata
                )
                and has_custody_link(
                    folder, incident
                )
            ):
                return True

        except (
            OSError,
            ValueError,
            KeyError,
            TypeError,
            TimeoutError,
            RuntimeError,
            sqlite3.Error
        ):
            continue

    return False


def link_incident_to_evidence(incident, metadata):

    if not verify_saved_evidence(metadata):

        raise RuntimeError(
            "Evidence integrity verification failed."
        )

    folder = EVIDENCE_DIR / metadata["evidence_id"]

    if not verify_custody_chain(folder):

        raise RuntimeError(
            "Chain of custody verification failed."
        )

    if not verify_incident_evidence(
        incident, metadata
    ):

        raise RuntimeError(
            "Incident events do not match evidence."
        )

    fingerprint = incident_fingerprint(incident)

    initialize_mapping_db()

    with closing(sqlite3.connect(
        MAPPING_DB,
        timeout=30
    )) as conn, conn:

        conn.execute(
            """
            INSERT INTO evidence_links (
                incident_id,
                evidence_id,
                fingerprint,
                linked_at
            )
            VALUES (?, ?, ?, ?)
            ON CONFLICT DO NOTHING
            """,
            (
                incident["incident_id"],
                metadata["evidence_id"],
                fingerprint,
                datetime.now(timezone.utc).isoformat()
            )
        )

    return {
        "incident_id": incident["incident_id"],
        "evidence_id": metadata["evidence_id"],
        "fingerprint": fingerprint,
        "evidence_link_verified": True
    }


if __name__ == "__main__":

    initialize_mapping_db()

    print("\n=== CYBER TRACE: Evidence Mapping ===\n")

    print("Mapping database initialized successfully.")

    with closing(sqlite3.connect(MAPPING_DB)) as conn, conn:

        count = conn.execute(
            "SELECT COUNT(*) FROM evidence_links"
        ).fetchone()[0]

    print("Total Evidence Links:", count)



def verify_incident_evidence_set(incident, evidence_set):
    """
    Verify complete incident attribution across multiple
    external evidence files without modifying stored data.
    """

    try:
        timeline = incident.get("timeline", [])
        event_ids = incident.get("evidence_ids", [])

        if not timeline or not event_ids or not evidence_set:
            return False

        timeline_ids = [
            event["event_id"] for event in timeline
        ]

        if len(timeline_ids) != len(set(timeline_ids)):
            return False

        if len(event_ids) != len(set(event_ids)):
            return False

        if set(timeline_ids) != set(event_ids):
            return False

        metadata_by_id = {}

        for metadata in evidence_set:

            evidence_id = metadata["evidence_id"]

            if str(uuid.UUID(evidence_id)) != evidence_id:
                return False

            if evidence_id in metadata_by_id:
                return False

            if metadata.get("source") not in {
                "suricata", "ufw", "wazuh"
            }:
                return False

            if not verify_saved_evidence(metadata):
                return False

            folder = EVIDENCE_DIR / evidence_id

            stored_metadata = json.loads(
                (folder / "metadata.json").read_text(
                    encoding="utf-8"
                )
            )

            if stored_metadata != metadata:
                return False

            if not verify_custody_chain(folder):
                return False

            metadata_by_id[evidence_id] = metadata

        grouped_events = {
            evidence_id: []
            for evidence_id in metadata_by_id
        }

        for event in timeline:

            mapping = get_external_event_mapping(
                event["event_id"]
            )

            if mapping is None:
                return False

            evidence_id = mapping["evidence_id"]

            if evidence_id not in metadata_by_id:
                return False

            grouped_events[evidence_id].append(event)

        for evidence_id, events in grouped_events.items():

            if not events:
                return False

            subset = dict(incident)

            subset["timeline"] = events

            subset["evidence_ids"] = [
                event["event_id"]
                for event in events
            ]

            if not verify_external_incident(
                subset,
                metadata_by_id[evidence_id]
            ):
                return False

        return all(
            verify_saved_evidence(metadata)
            and verify_custody_chain(
                EVIDENCE_DIR / evidence_id
            )
            for evidence_id, metadata
            in metadata_by_id.items()
        )

    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        RuntimeError,
        TimeoutError,
        sqlite3.Error
    ):
        return False



def resolve_external_evidence_set(incident):
    """
    Resolve evidence automatically from registered event mappings.
    """

    metadata_by_id = {}

    for event in incident.get("timeline", []):

        mapping = get_external_event_mapping(
            event["event_id"]
        )

        if mapping is None:
            raise RuntimeError(
                "Missing external event attribution."
            )

        evidence_id = mapping["evidence_id"]

        if str(uuid.UUID(evidence_id)) != evidence_id:
            raise ValueError("Invalid evidence ID.")

        if evidence_id not in metadata_by_id:

            folder = EVIDENCE_DIR / evidence_id

            metadata = json.loads(
                (folder / "metadata.json").read_text(
                    encoding="utf-8"
                )
            )

            if metadata["evidence_id"] != evidence_id:
                raise ValueError("Evidence ID mismatch.")

            metadata_by_id[evidence_id] = metadata

    return [
        metadata_by_id[evidence_id]
        for evidence_id in sorted(metadata_by_id)
    ]


def build_evidence_set_details(incident, evidence_set):
    """
    Build a deterministic attribution manifest.
    """

    grouped = {
        metadata["evidence_id"]: []
        for metadata in evidence_set
    }

    for event in incident["timeline"]:

        mapping = get_external_event_mapping(
            event["event_id"]
        )

        if mapping is None:
            raise RuntimeError("Missing event attribution.")

        grouped[mapping["evidence_id"]].append({
            "event_id": mapping["event_id"],
            "record_number": mapping["record_number"]
        })

    manifest = []

    for metadata in sorted(
        evidence_set,
        key=lambda item: item["evidence_id"]
    ):

        evidence_id = metadata["evidence_id"]

        manifest.append({
            "evidence_id": evidence_id,
            "source": metadata["source"],
            "evidence_file": metadata["filename"],
            "evidence_hash": metadata["original_hash"],
            "events": sorted(
                grouped[evidence_id],
                key=lambda item: item["event_id"]
            )
        })

    serialized = json.dumps(
        manifest,
        sort_keys=True,
        separators=(",", ":")
    )

    set_hash = hashlib.sha256(
        serialized.encode("utf-8")
    ).hexdigest()

    return manifest, set_hash


def has_verified_evidence_set(incident):
    """
    Verify complete attribution, database links and custody.
    """

    try:

        evidence_set = resolve_external_evidence_set(
            incident
        )

        if not verify_incident_evidence_set(
            incident, evidence_set
        ):
            return False

        fingerprint = incident_fingerprint(incident)

        manifest, set_hash = build_evidence_set_details(
            incident, evidence_set
        )

        expected_ids = {
            item["evidence_id"]
            for item in manifest
        }

        linked_ids = {
            link["evidence_id"]
            for link in get_incident_evidence(
                incident["incident_id"]
            )
            if link["fingerprint"] == fingerprint
        }

        if linked_ids != expected_ids:
            return False

        for item in manifest:

            folder = EVIDENCE_DIR / item["evidence_id"]

            if not verify_custody_chain(folder):
                return False

            expected_details = {
                "incident_id": incident["incident_id"],
                "fingerprint": fingerprint,
                "evidence_set_hash": set_hash,
                "evidence_ids": sorted(expected_ids),
                "evidence_link_verified": True,
                "attribution": item
            }

            if not any(
                record["action"] == "INCIDENT_EVIDENCE_SET_LINKED"
                and record["details"] == expected_details
                for record in load_custody(folder)
            ):
                return False

        return verify_incident_evidence_set(
            incident, evidence_set
        )

    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        RuntimeError,
        TimeoutError,
        sqlite3.Error
    ):
        return False


def link_incident_to_evidence_set(
    incident,
    actor="SYSTEM_SOC_WORKER"
):
    """
    Automatically link registered external evidence files.

    Partial operations are not considered verified.
    Retrying can complete missing custody records.
    """

    from chain_of_custody import (
        custody_lock,
        _load_custody_unlocked,
        _verify_records,
        _record_custody_unlocked
    )

    if not isinstance(actor, str) or not actor.strip():
        raise ValueError("Invalid custody actor.")

    evidence_set = resolve_external_evidence_set(
        incident
    )

    if not verify_incident_evidence_set(
        incident, evidence_set
    ):
        raise RuntimeError(
            "Complete evidence verification failed."
        )

    fingerprint = incident_fingerprint(incident)

    manifest, set_hash = build_evidence_set_details(
        incident, evidence_set
    )

    evidence_ids = sorted(
        item["evidence_id"]
        for item in manifest
    )

    initialize_mapping_db()

    with closing(sqlite3.connect(
        MAPPING_DB,
        timeout=30
    )) as conn, conn:

        conn.execute("BEGIN IMMEDIATE")

        existing_ids = {
            row[0]
            for row in conn.execute(
                """
                SELECT evidence_id
                FROM evidence_links
                WHERE incident_id = ?
                AND fingerprint = ?
                """,
                (
                    incident["incident_id"],
                    fingerprint
                )
            ).fetchall()
        }

        if not existing_ids.issubset(set(evidence_ids)):
            raise RuntimeError(
                "Conflicting incident evidence links."
            )

        linked_at = datetime.now(
            timezone.utc
        ).isoformat()

        conn.executemany(
            """
            INSERT INTO evidence_links (
                incident_id,
                evidence_id,
                fingerprint,
                linked_at
            )
            VALUES (?, ?, ?, ?)
            ON CONFLICT DO NOTHING
            """,
            [
                (
                    incident["incident_id"],
                    evidence_id,
                    fingerprint,
                    linked_at
                )
                for evidence_id in evidence_ids
            ]
        )

    for item in manifest:

        folder = EVIDENCE_DIR / item["evidence_id"]

        details = {
            "incident_id": incident["incident_id"],
            "fingerprint": fingerprint,
            "evidence_set_hash": set_hash,
            "evidence_ids": evidence_ids,
            "evidence_link_verified": True,
            "attribution": item
        }

        with custody_lock(folder):

            records = _load_custody_unlocked(folder)

            if not _verify_records(folder, records):
                raise RuntimeError(
                    "Invalid evidence custody chain."
                )

            already_linked = any(
                record["action"]
                == "INCIDENT_EVIDENCE_SET_LINKED"
                and record["details"] == details
                for record in records
            )

            if not already_linked:

                _record_custody_unlocked(
                    folder,
                    actor,
                    "INCIDENT_EVIDENCE_SET_LINKED",
                    details
                )

    if not has_verified_evidence_set(incident):
        raise RuntimeError(
            "Evidence set linking is incomplete."
        )

    return {
        "incident_id": incident["incident_id"],
        "fingerprint": fingerprint,
        "evidence_ids": evidence_ids,
        "evidence_count": len(evidence_ids),
        "evidence_set_hash": set_hash,
        "evidence_link_verified": True,
        "attribution": manifest
    }



def verify_report_evidence_set(report):
    """
    Verify all evidence referenced by a multi-file report.
    Legacy reports retain their existing verification path.
    """

    try:

        if report.get("evidence_scope") != "MULTI_FILE":

            return not any(
                field in report
                for field in (
                    "evidence_set",
                    "evidence_set_hash"
                )
            )

        evidence_set = report["evidence_set"]
        incidents = report["incidents"]

        if not isinstance(evidence_set, list):
            return False

        if len(evidence_set) < 2:
            return False

        if not isinstance(incidents, list):
            return False

        if len(incidents) != 1:
            return False

        if report["total_incidents"] != len(incidents):
            return False

        incident = incidents[0]

        if report["integrity_verified"] is not True:
            return False

        if report["custody_integrity_verified"] is not True:
            return False

        if not verify_incident_evidence_set(
            incident, evidence_set
        ):
            return False

        if not has_verified_evidence_set(incident):
            return False

        manifest, set_hash = build_evidence_set_details(
            incident, evidence_set
        )

        if report["evidence_set_hash"] != set_hash:
            return False

        if incident["evidence_set_hash"] != set_hash:
            return False

        if incident["fingerprint"] != (
            incident_fingerprint(incident)
        ):
            return False

        if incident["evidence_link_verified"] is not True:
            return False

        if incident["event_attribution"] != manifest:
            return False

        expected_ids = sorted(
            item["evidence_id"]
            for item in manifest
        )

        if incident["evidence_file_ids"] != expected_ids:
            return False

        primary = report["evidence"]

        if primary["evidence_id"] != expected_ids[0]:
            return False

        if primary not in evidence_set:
            return False

        if report["evidence_sha256"] != (
            primary["original_hash"]
        ):
            return False

        if report["evidence_source"] != primary["source"]:
            return False

        if report["evidence_filename"] != primary["filename"]:
            return False

        if report["evidence_size_bytes"] != primary["file_size"]:
            return False

        if report["hash_algorithm"] != "SHA-256":
            return False

        return True

    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        RuntimeError,
        TimeoutError,
        AttributeError,
        sqlite3.Error
    ):
        return False



def verify_multi_file_report_registration(
    report,
    report_hash,
    primary_records=None
):
    """
    Verify report attribution and custody registration
    across every referenced evidence file.
    """

    try:

        if report.get("evidence_scope") != "MULTI_FILE":
            return verify_report_evidence_set(report)

        if not verify_report_evidence_set(report):
            return False

        evidence_ids = sorted(
            metadata["evidence_id"]
            for metadata in report["evidence_set"]
        )

        primary_id = report["evidence"]["evidence_id"]

        expected = {
            "report_id": report["report_id"],
            "report_hash": report_hash,
            "algorithm": "SHA-256",
            "evidence_scope": "MULTI_FILE",
            "evidence_set_hash": report["evidence_set_hash"],
            "evidence_ids": evidence_ids,
            "primary_evidence_id": primary_id,
            "total_incidents": 1,
            "report_status": "PENDING_REVIEW"
        }

        for evidence_id in evidence_ids:

            folder = EVIDENCE_DIR / evidence_id

            action = (
                "REPORT_GENERATED"
                if evidence_id == primary_id
                else "REPORT_EVIDENCE_REFERENCED"
            )

            if (
                evidence_id == primary_id
                and primary_records is not None
            ):
                records = primary_records

            else:

                if not verify_custody_chain(folder):
                    return False

                records = load_custody(folder)

            if not any(
                record["action"] == action
                and record["details"] == expected
                for record in records
            ):
                return False

        return True

    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        RuntimeError,
        TimeoutError,
        AttributeError,
        sqlite3.Error
    ):
        return False
