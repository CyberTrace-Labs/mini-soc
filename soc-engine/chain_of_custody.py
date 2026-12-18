
import json
import uuid

from datetime import datetime, timezone
from forensics_engine import EVIDENCE_DIR
from evidence_verifier import verify_evidence


def record_custody(folder, actor, action, details):

    record = {
        "record_id": str(uuid.uuid4()),
        "evidence_id": folder.name,
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "actor": actor,
        "action": action,
        "details": details
    }

    custody_path = folder / "custody.jsonl"

    with custody_path.open(
        "a", encoding="utf-8"
    ) as file:

        file.write(json.dumps(record) + "\n")

    return record


if __name__ == "__main__":

    folders = [
        folder for folder in EVIDENCE_DIR.iterdir()
        if folder.is_dir()
        and (folder / "metadata.json").is_file()
    ]

    if not folders:
        raise FileNotFoundError("No evidence found")

    latest = max(
        folders,
        key=lambda folder:
        (folder / "metadata.json").stat().st_mtime
    )

    with open(
        latest / "metadata.json",
        encoding="utf-8"
    ) as file:

        metadata = json.load(file)

    actor = input("Enter analyst ID: ").strip()

    if not actor:
        raise ValueError("Analyst ID is required")

    if not (latest / "custody.jsonl").exists():

        record_custody(
            latest,
            actor,
            "ACQUISITION_METADATA_IMPORTED",
            {
                "collected_at":
                    metadata["collected_at"],
                "original_source":
                    metadata["original_source"],
                "original_hash":
                    metadata["original_hash"]
            }
        )

    verified = verify_evidence(
        latest / metadata["evidence_file"],
        metadata["evidence_hash"]
    )

    record_custody(
        latest,
        actor,
        "INTEGRITY_VERIFICATION",
        {
            "algorithm": "SHA-256",
            "integrity_verified": verified
        }
    )

    print("\n=== CYBER TRACE: Chain of Custody ===")

    with open(
        latest / "custody.jsonl",
        encoding="utf-8"
    ) as file:

        for line in file:

            record = json.loads(line)

            print("\n---------------------------")

            for key, value in record.items():
                print(f"{key}: {value}")
