
import hashlib
import json
import uuid
import shutil

from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent

LOG_PATH = (
    BASE_DIR / "web-app" / "instance"
    / "security.jsonl"
)

EVIDENCE_DIR = (
    BASE_DIR / "soc-engine" / "instance"
    / "evidence"
)


def calculate_hash(file_path):

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:

        for chunk in iter(
            lambda: file.read(65536), b""
        ):
            sha256.update(chunk)

    return sha256.hexdigest()


def collect_evidence():

    if not LOG_PATH.exists():
        raise FileNotFoundError("Log file not found")

    evidence_id = str(uuid.uuid4())

    evidence_folder = EVIDENCE_DIR / evidence_id

    evidence_folder.mkdir(
        parents=True, exist_ok=False
    )

    evidence_path = evidence_folder / "security.jsonl"

    original_hash = calculate_hash(LOG_PATH)

    shutil.copyfile(LOG_PATH, evidence_path)

    evidence_hash = calculate_hash(evidence_path)

    verified = (
        original_hash == evidence_hash
        and original_hash == calculate_hash(LOG_PATH)
    )

    metadata = {
        "evidence_id": evidence_id,
        "original_source": str(
            LOG_PATH.relative_to(BASE_DIR)
        ),
        "evidence_file": evidence_path.name,
        "collected_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "algorithm": "SHA-256",
        "original_hash": original_hash,
        "evidence_hash": evidence_hash,
        "file_size": evidence_path.stat().st_size,
        "integrity_verified": verified
    }

    metadata_path = evidence_folder / "metadata.json"

    with open(
        metadata_path, "x", encoding="utf-8"
    ) as file:

        json.dump(metadata, file, indent=4)

    return metadata


if __name__ == "__main__":

    evidence = collect_evidence()

    print("\n=== CYBER TRACE: Digital Forensics ===\n")

    for key, value in evidence.items():
        print(f"{key}: {value}")

    if evidence["integrity_verified"]:
        print("\nINTEGRITY VERIFIED")
    else:
        print("\nINTEGRITY FAILED")
