
import hashlib

import json

import shutil
import uuid

from pathlib import Path
from datetime import datetime, timezone



BASE_DIR = Path(__file__).resolve().parent.parent

LOG_PATH = (
    BASE_DIR / "web-app" / "instance" / "security.jsonl"
)

EVIDENCE_DIR = (
    BASE_DIR / "soc-engine" / "instance" / "evidence"
)


def calculate_hash(file_path):

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:

        for chunk in iter(lambda: file.read(65536), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def find_existing_evidence(source_hash):

    if not EVIDENCE_DIR.exists():
        return None

    for metadata_path in EVIDENCE_DIR.glob("*/metadata.json"):

        evidence_folder = metadata_path.parent

        if evidence_folder.name.startswith("."):
            continue

        try:

            if str(uuid.UUID(evidence_folder.name)) != evidence_folder.name:
                continue

            metadata = json.loads(
                metadata_path.read_text(encoding="utf-8")
            )

            evidence_path = (
                evidence_folder / "security.jsonl"
            )

            if (
                metadata["evidence_id"] == evidence_folder.name
                and metadata["algorithm"] == "SHA-256"
                and metadata["original_hash"] == source_hash
                and metadata["evidence_hash"] == source_hash
                and metadata["integrity_verified"] is True
                and evidence_path.is_file()
                and evidence_path.stat().st_size == metadata["file_size"]
                and calculate_hash(evidence_path) == source_hash
            ):

                return metadata

        except (OSError, ValueError, KeyError, TypeError):
            continue

    return None


def collect_evidence(snapshot=None):

    if snapshot is None:

        if not LOG_PATH.exists():
            raise FileNotFoundError(
                "Security log file not found."
            )

        before = LOG_PATH.stat()
        snapshot = LOG_PATH.read_bytes()
        after = LOG_PATH.stat()

        if (
            before.st_mtime_ns != after.st_mtime_ns
            or before.st_size != after.st_size
            or len(snapshot) != after.st_size
        ):

            raise RuntimeError(
                "Source log changed during acquisition."
            )

    if not isinstance(snapshot, bytes):
        raise TypeError("Evidence snapshot must be bytes.")

    if not snapshot.strip():
        raise ValueError("Cannot collect empty evidence.")

    original_hash = hashlib.sha256(snapshot).hexdigest()

    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

    existing = find_existing_evidence(original_hash)

    if existing is not None:
        return existing

    evidence_id = str(uuid.uuid4())

    evidence_folder = EVIDENCE_DIR / evidence_id

    staging_folder = (
        EVIDENCE_DIR / f".pending-{evidence_id}"
    )

    staging_folder.mkdir(exist_ok=False)

    evidence_path = staging_folder / "security.jsonl"

    try:

        with evidence_path.open("xb") as file:
            file.write(snapshot)

        evidence_hash = calculate_hash(evidence_path)

        if original_hash != evidence_hash:

            raise RuntimeError(
                "Evidence integrity verification failed."
            )

        metadata = {
            "evidence_id": evidence_id,
            "original_source": str(
                LOG_PATH.relative_to(BASE_DIR)
            ),
            "evidence_file": str(
                (evidence_folder / "security.jsonl")
                .relative_to(BASE_DIR)
            ),
            "collected_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "algorithm": "SHA-256",
            "original_hash": original_hash,
            "evidence_hash": evidence_hash,
            "file_size": len(snapshot),
            "integrity_verified": True
        }

        with (staging_folder / "metadata.json").open(
            "x", encoding="utf-8"
        ) as file:

            json.dump(metadata, file, indent=4)

        staging_folder.rename(evidence_folder)

        return metadata

    except Exception:

        shutil.rmtree(staging_folder, ignore_errors=True)

        raise


if __name__ == "__main__":

    metadata = collect_evidence()

    print("\n=== CYBER TRACE: Digital Forensics ===\n")

    for key, value in metadata.items():
        print(f"{key}: {value}")
        
