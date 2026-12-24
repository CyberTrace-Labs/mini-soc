
import json
import uuid
import hashlib
import os

from datetime import datetime, timezone
from filelock import FileLock

from forensics_engine import (
    EVIDENCE_DIR,
    verify_evidence_metadata
)


SYSTEM_ACTOR = "SYSTEM_SOC_WORKER"

GENESIS_HASH = "0" * 64

LOCK_TIMEOUT = 30


def custody_lock(folder):

    return FileLock(
        str(folder / ".custody.lock"),
        timeout=LOCK_TIMEOUT
    )


def calculate_record_hash(record):

    payload = {
        key: value
        for key, value in record.items()
        if key != "record_hash"
    }

    serialized = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    )

    return hashlib.sha256(
        serialized.encode("utf-8")
    ).hexdigest()


def _load_custody_unlocked(folder):

    custody_path = folder / "custody.jsonl"

    if not custody_path.exists():
        return []

    records = []

    with custody_path.open(
        "r", encoding="utf-8"
    ) as file:

        for line in file:

            if line.strip():
                records.append(json.loads(line))

    return records


def load_custody(folder):

    if not folder.is_dir():
        raise FileNotFoundError(
            "Evidence folder not found."
        )

    with custody_lock(folder):

        return _load_custody_unlocked(folder)


def _verify_records(folder, records):

    previous_hash = GENESIS_HASH

    for record in records:

        if record["evidence_id"] != folder.name:
            return False

        if record["previous_hash"] != previous_hash:
            return False

        if record["record_hash"] != calculate_record_hash(
            record
        ):
            return False

        previous_hash = record["record_hash"]

    return bool(records)


def verify_custody_chain(folder):

    try:

        records = load_custody(folder)

        return _verify_records(folder, records)

    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        TimeoutError
    ):

        return False


def _record_custody_unlocked(
    folder,
    actor,
    action,
    details
):

    if not isinstance(actor, str) or not actor.strip():
        raise ValueError("Actor is required.")

    if not isinstance(action, str) or not action.strip():
        raise ValueError("Action is required.")

    if not (folder / "metadata.json").is_file():
        raise FileNotFoundError(
            "Evidence metadata not found."
        )

    records = _load_custody_unlocked(folder)

    if records and not _verify_records(folder, records):

        raise RuntimeError(
            "Chain of custody integrity check failed."
        )

    previous_hash = (
        records[-1]["record_hash"]
        if records
        else GENESIS_HASH
    )

    record = {
        "record_id": str(uuid.uuid4()),
        "evidence_id": folder.name,
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "actor": actor,
        "action": action,
        "details": details,
        "previous_hash": previous_hash
    }

    record["record_hash"] = calculate_record_hash(
        record
    )

    custody_path = folder / "custody.jsonl"

    with custody_path.open(
        "a", encoding="utf-8"
    ) as file:

        file.write(
            json.dumps(
                record,
                ensure_ascii=False
            ) + "\n"
        )

        file.flush()

        os.fsync(file.fileno())

    return record


def record_custody(
    folder,
    actor,
    action,
    details
):

    if not folder.is_dir():
        raise FileNotFoundError(
            "Evidence folder not found."
        )

    with custody_lock(folder):

        return _record_custody_unlocked(
            folder,
            actor,
            action,
            details
        )


def initialize_custody(metadata):

    evidence_id = metadata["evidence_id"]

    if str(uuid.UUID(evidence_id)) != evidence_id:
        raise ValueError("Invalid evidence ID.")

    folder = EVIDENCE_DIR / evidence_id

    if not folder.is_dir():
        raise FileNotFoundError(
            "Evidence folder not found."
        )

    with custody_lock(folder):

        stored_metadata = json.loads(
            (folder / "metadata.json").read_text(
                encoding="utf-8"
            )
        )

        if stored_metadata != metadata:
            raise ValueError(
                "Evidence metadata mismatch."
            )

        records = _load_custody_unlocked(folder)

        if records and not _verify_records(
            folder, records
        ):

            raise RuntimeError(
                "Existing custody chain is invalid."
            )

        if not any(
            record["action"] == "EVIDENCE_COLLECTED"
            for record in records
        ):

            _record_custody_unlocked(
                folder,
                SYSTEM_ACTOR,
                "EVIDENCE_COLLECTED",
                {
                    "collected_at": metadata["collected_at"],
                    "source": metadata.get(
                        "source", "web_application"
                    ),
                    "filename": metadata.get(
                        "filename", "security.jsonl"
                    ),
                    "original_source": metadata["original_source"],
                    "original_hash": metadata["original_hash"],
                    "file_size": metadata["file_size"],
                    "algorithm": "SHA-256"
                }
            )

        verified = verify_evidence_metadata(
            metadata
        )

        records = _load_custody_unlocked(folder)

        already_verified = any(
            record["action"] == "INTEGRITY_VERIFICATION"
            and record["actor"] == SYSTEM_ACTOR
            and record["details"].get(
                "integrity_verified"
            ) is True
            for record in records
        )

        if not already_verified or not verified:

            _record_custody_unlocked(
                folder,
                SYSTEM_ACTOR,
                "INTEGRITY_VERIFICATION",
                {
                    "algorithm": "SHA-256",
                    "integrity_verified": verified
                }
            )

        if not verified:

            raise RuntimeError(
                "Evidence integrity check failed."
            )

        return _load_custody_unlocked(folder)


if __name__ == "__main__":

    folders = []

    if EVIDENCE_DIR.exists():

        folders = [
            folder
            for folder in EVIDENCE_DIR.iterdir()
            if folder.is_dir()
            and (folder / "metadata.json").is_file()
            and not folder.name.startswith(".")
        ]

    if not folders:

        print("No evidence found.")

    else:

        print(
            "\n=== CYBER TRACE: Chain of Custody ==="
        )

        for folder in folders:

            print("\nEvidence ID:", folder.name)

            print(
                "Custody Integrity:",
                verify_custody_chain(folder)
            )

            for record in load_custody(folder):

                print("\n---------------------------")

                for key, value in record.items():

                    print(f"{key}: {value}")
                    
