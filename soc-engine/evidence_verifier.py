
import json
import shutil
import tempfile

from forensics_engine import EVIDENCE_DIR, calculate_hash


def verify_evidence(file_path, expected_hash):

    current_hash = calculate_hash(file_path)

    return current_hash == expected_hash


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
        key=lambda folder: folder.stat().st_mtime
    )

    with open(
        latest / "metadata.json",
        encoding="utf-8"
    ) as file:
        metadata = json.load(file)

    evidence = latest / "security.jsonl"

    expected_hash = metadata["evidence_hash"]

    print("\n=== CYBER TRACE: Integrity Testing ===")

    # Test 1: Unmodified Evidence
    valid = verify_evidence(
        evidence, expected_hash
    )

    print("\nTest 1: Unmodified Evidence")
    print("Integrity:", valid)

    # Test 2: Modified Test Copy
    with tempfile.TemporaryDirectory() as temp:

        from pathlib import Path

        test_copy = Path(temp) / "tampered.jsonl"

        shutil.copyfile(evidence, test_copy)

        with open(test_copy, "ab") as file:
            file.write(b"\nTAMPERING_TEST\n")

        valid = verify_evidence(
            test_copy, expected_hash
        )

        print("\nTest 2: Modified Evidence")
        print("Integrity:", valid)

        if not valid:
            print("TAMPERING DETECTED!")

    # Test 3: Original Evidence Reverification
    print("\nTest 3: Original Evidence")
    print("Integrity:", verify_evidence(
        evidence, expected_hash
    ))
