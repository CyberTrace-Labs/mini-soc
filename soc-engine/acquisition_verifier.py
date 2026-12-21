import re
from pathlib import Path

from external_evidence import EVIDENCE_DIR, RAW_DIR, file_hash


ACQUISITION_RECORDS = {
    "suricata": (
        "suricata_alerts.json",
        "suricata_alerts.sha256",
        "COC-002.txt"
    ),
    "ufw": (
        "ufw_block.log",
        "ufw_block.sha256",
        "COC-001.txt"
    ),
    "wazuh": (
        "opensearch_export_2026-12-19.csv",
        "wazuh_auth_failure.sha256",
        "COC-004.txt"
    ),
    "wireshark": (
        "icmp_capture.pcapng",
        "icmp_capture.sha256",
        "COC-003.txt"
    )
}


def verify_acquisition(source):

    if source not in ACQUISITION_RECORDS:
        raise ValueError(f"Unsupported source: {source}")

    filename, manifest, custody = ACQUISITION_RECORDS[source]

    path = RAW_DIR / filename

    content = (EVIDENCE_DIR / manifest).read_text().strip()

    expected_hash, original_path = content.split(maxsplit=1)

    expected_hash = expected_hash.lower()

    if not re.fullmatch(r"[a-f0-9]{64}", expected_hash):
        raise ValueError("Invalid acquisition hash")

    if Path(original_path).name != filename:
        raise ValueError("Manifest filename mismatch")

    custody_text = (
        EVIDENCE_DIR / "chain_of_custody" / custody
    ).read_text()

    custody_hashes = re.findall(
        r"\b[a-fA-F0-9]{64}\b",
        custody_text
    )

    if expected_hash not in [h.lower() for h in custody_hashes]:
        raise ValueError("Custody hash mismatch")

    if file_hash(path) != expected_hash:
        raise ValueError("Evidence integrity failure")

    return expected_hash


if __name__ == "__main__":

    for source in ACQUISITION_RECORDS:

        expected_hash = verify_acquisition(source)

        print(f"{source}: PASS")
        print(f"Verified Hash: {expected_hash}")

    print("Acquisition Verification: PASS")
