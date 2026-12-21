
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

DEFAULT_SOURCE = "web_application"


def calculate_hash(file_path):

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:

        for chunk in iter(lambda: file.read(65536), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def validate_filename(filename):

    if (
        not isinstance(filename, str)
        or not filename.strip()
        or filename in {".", ".."}
        or "/" in filename
        or "\\" in filename
        or ":" in filename
        or filename.lower() in {
            "metadata.json",
            "custody.jsonl",
            ".custody.lock"
        }
        or filename.lower().startswith("report_")
    ):
        raise ValueError("Invalid evidence filename.")

    return filename


def get_evidence_path(metadata):

    evidence_id = metadata["evidence_id"]

    if str(uuid.UUID(evidence_id)) != evidence_id:
        raise ValueError("Invalid evidence ID.")

    filename = validate_filename(
        metadata.get("filename", "security.jsonl")
    )

    folder = EVIDENCE_DIR / evidence_id
    path = folder / filename

    if (
        folder.is_symlink()
        or path.is_symlink()
        or path.resolve().parent != folder.resolve()
    ):
        raise ValueError("Unsafe evidence path.")

    return path


def verify_evidence_metadata(metadata):

    try:

        path = get_evidence_path(metadata)

        return (
            metadata["algorithm"] == "SHA-256"
            and metadata["integrity_verified"] is True
            and path.is_file()
            and path.stat().st_size == metadata["file_size"]
            and calculate_hash(path)
            == metadata["original_hash"]
            == metadata["evidence_hash"]
        )

    except (OSError, ValueError, KeyError, TypeError):
        return False


def find_existing_evidence(
    source_hash,
    source=DEFAULT_SOURCE,
    original_source=None,
    filename="security.jsonl"
):

    if not EVIDENCE_DIR.exists():
        return None

    if original_source is None:

        original_source = str(
            LOG_PATH.relative_to(BASE_DIR)
        )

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

            if (
                metadata["evidence_id"] == evidence_folder.name
                and metadata["original_hash"] == source_hash
                and metadata.get("source", DEFAULT_SOURCE) == source
                and metadata["original_source"] == original_source
                and metadata.get("filename", "security.jsonl") == filename
                and verify_evidence_metadata(metadata)
            ):

                return metadata

        except (OSError, ValueError, KeyError, TypeError):
            continue

    return None


def read_stable_file(path):

    path = Path(path)

    before = path.stat()
    snapshot = path.read_bytes()
    after = path.stat()

    if (
        before.st_mtime_ns != after.st_mtime_ns
        or before.st_size != after.st_size
        or before.st_ino != after.st_ino
        or len(snapshot) != after.st_size
    ):

        raise RuntimeError(
            "Source file changed during acquisition."
        )

    return snapshot


def collect_evidence(
    snapshot=None,
    *,
    source=DEFAULT_SOURCE,
    source_path=None,
    expected_hash=None
):

    if not isinstance(source, str) or not source.strip():
        raise ValueError("Evidence source is required.")

    source = source.strip().lower()

    if source != DEFAULT_SOURCE:

        if source_path is None:
            raise ValueError(
                "External evidence requires an original file path."
            )

        if expected_hash is None:
            raise ValueError(
                "External evidence requires an expected SHA-256 hash."
            )

        if snapshot is not None:
            raise ValueError(
                "External evidence must be acquired from its raw file."
            )

    path = (
        Path(source_path).resolve()
        if source_path is not None
        else LOG_PATH
    )

    filename = validate_filename(path.name)

    if source == DEFAULT_SOURCE and source_path is None:

        original_source = str(
            LOG_PATH.relative_to(BASE_DIR)
        )

    else:

        original_source = str(path)

    if snapshot is None:

        snapshot = read_stable_file(path)

    if not isinstance(snapshot, bytes):
        raise TypeError("Evidence snapshot must be bytes.")

    if not snapshot:
        raise ValueError("Cannot collect empty evidence.")

    if (
        source in {DEFAULT_SOURCE, "suricata", "wazuh", "ufw"}
        and not snapshot.strip()
    ):
        raise ValueError("Cannot collect blank text evidence.")

    original_hash = hashlib.sha256(snapshot).hexdigest()

    if expected_hash is not None:

        if (
            not isinstance(expected_hash, str)
            or len(expected_hash) != 64
            or any(
                c not in "0123456789abcdefABCDEF"
                for c in expected_hash
            )
        ):
            raise ValueError("Invalid expected SHA-256 hash.")

        if original_hash != expected_hash.lower():
            raise ValueError(
                "External evidence hash mismatch."
            )

    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

    existing = find_existing_evidence(
        original_hash,
        source=source,
        original_source=original_source,
        filename=filename
    )

    if existing is not None:
        return existing

    evidence_id = str(uuid.uuid4())

    evidence_folder = EVIDENCE_DIR / evidence_id

    staging_folder = (
        EVIDENCE_DIR / f".pending-{evidence_id}"
    )

    staging_folder.mkdir(exist_ok=False)

    evidence_path = staging_folder / filename

    try:

        with evidence_path.open("xb") as file:
            file.write(snapshot)

        evidence_hash = calculate_hash(evidence_path)

        if original_hash != evidence_hash:

            raise RuntimeError(
                "Evidence integrity verification failed."
            )

        final_path = evidence_folder / filename

        try:

            stored_path = str(
                final_path.relative_to(BASE_DIR)
            )

        except ValueError:

            stored_path = str(final_path)

        metadata = {
            "evidence_id": evidence_id,
            "source": source,
            "filename": filename,
            "original_source": original_source,
            "evidence_file": stored_path,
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

