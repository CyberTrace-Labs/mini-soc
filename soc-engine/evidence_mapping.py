from contextlib import closing

import hashlib
import json
import sqlite3
import uuid

import pandas as pd

from datetime import datetime, timezone

from forensics_engine import EVIDENCE_DIR
from forensics_engine import calculate_hash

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

    try:

        evidence_id = metadata["evidence_id"]

        if str(uuid.UUID(evidence_id)) != evidence_id:
            return False

        folder = EVIDENCE_DIR / evidence_id

        evidence_path = folder / "security.jsonl"

        if not evidence_path.is_file():
            return False

        current_hash = calculate_hash(evidence_path)

        return (
            metadata["integrity_verified"] is True
            and metadata["algorithm"] == "SHA-256"
            and evidence_path.stat().st_size
            == metadata["file_size"]
            and current_hash == metadata["original_hash"]
            and current_hash == metadata["evidence_hash"]
        )

    except (OSError, ValueError, KeyError, TypeError):
        return False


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

            if not verify_saved_evidence(metadata):
                continue

            snapshot = (
                folder / "security.jsonl"
            ).read_bytes()

            snapshot_hash = hashlib.sha256(
                snapshot
            ).hexdigest()

            if (
                snapshot_hash == metadata["original_hash"]
                and snapshot_hash == metadata["evidence_hash"]
                and verify_incident_snapshot(
                    incident,
                    snapshot
                )
                and has_custody_link(
                    folder,
                    incident
                )
            ):

                return True

        except (
            OSError,
            ValueError,
            KeyError,
            TypeError,
            TimeoutError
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

    snapshot = (
        folder / "security.jsonl"
    ).read_bytes()

    snapshot_hash = hashlib.sha256(
        snapshot
    ).hexdigest()

    if (
        snapshot_hash != metadata["original_hash"]
        or snapshot_hash != metadata["evidence_hash"]
    ):

        raise RuntimeError(
            "Evidence changed during verification."
        )

    if not verify_incident_snapshot(
        incident,
        snapshot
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