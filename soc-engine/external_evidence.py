import os
import csv
import json
import hashlib
import re

from pathlib import Path


DEFAULT_EVIDENCE_DIR = (
    Path.home()
    / "Downloads"
    / "cybertrace_integration"
    / "evidence"
)

EVIDENCE_DIR = Path(
    os.environ.get(
        "CYBERTRACE_EVIDENCE_DIR",
        str(DEFAULT_EVIDENCE_DIR)
    )
).expanduser().resolve()

RAW_DIR = EVIDENCE_DIR / "raw"


def create_event_id(source, file_hash, record_number):

    value = f"{source}:{file_hash}:{record_number}"

    return hashlib.sha256(
        value.encode()
    ).hexdigest()


def file_hash(path):

    return hashlib.sha256(
        path.read_bytes()
    ).hexdigest()


def load_suricata(file_path=None):

    path = (
        Path(file_path)
        if file_path is not None
        else RAW_DIR / "suricata_alerts.json"
    )
    digest = file_hash(path)

    events = []

    with path.open() as file:

        for number, line in enumerate(file, 1):

            data = json.loads(line)

            events.append({
                "event_id": create_event_id(
                    "suricata", digest, number
                ),
                "timestamp": data["timestamp"],
                "source": "suricata",
                "event_type": "NETWORK_IDS_ALERT",
                "username": None,
                "source_ip": data.get("src_ip"),
                "outcome": None,
                "evidence_file": path.name,
                "evidence_hash": digest,
                "record_number": number,
                "raw_event": data
            })

    return events


def load_ufw(file_path=None):

    path = (
        Path(file_path)
        if file_path is not None
        else RAW_DIR / "ufw_block.log"
    )
    digest = file_hash(path)

    events = []

    with path.open() as file:

        for number, line in enumerate(file, 1):

            if "[UFW BLOCK]" not in line:
                continue

            match = re.search(r"\bSRC=(\S+)", line)

            events.append({
                "event_id": create_event_id(
                    "ufw", digest, number
                ),
                "timestamp": line[:15].strip(),
                "source": "ufw",
                "event_type": "FIREWALL_BLOCK",
                "username": None,
                "source_ip": (
                    match.group(1) if match else None
                ),
                "outcome": "blocked",
                "evidence_file": path.name,
                "evidence_hash": digest,
                "record_number": number,
                "raw_event": line.strip()
            })

    return events


def load_wazuh(file_path=None):

    path = (
        Path(file_path)
        if file_path is not None
        else RAW_DIR / "opensearch_export_2026-12-19.csv"
    )
    digest = file_hash(path)

    events = []

    with path.open(newline="") as file:

        for number, row in enumerate(
            csv.DictReader(file), 1
        ):

            data = json.loads(row["_source"])

            events.append({
                "event_id": create_event_id(
                    "wazuh", digest, number
                ),
                "timestamp": row["@timestamp"],
                "source": "wazuh",
                "event_type": "AUTHENTICATION_FAILURE",
                "username": data.get("user.name"),
                "source_ip": data.get("source.ip"),
                "outcome": data.get("event.outcome"),
                "evidence_file": path.name,
                "evidence_hash": digest,
                "record_number": number,
                "raw_event": data
            })

    return events


def load_wireshark():

    path = RAW_DIR / "icmp_capture.pcapng"

    return {
        "source": "wireshark",
        "evidence_file": path.name,
        "evidence_hash": file_hash(path),
        "file_size": path.stat().st_size,
        "evidence_type": "PACKET_CAPTURE"
    }


if __name__ == "__main__":

    suricata = load_suricata()
    ufw = load_ufw()
    wazuh = load_wazuh()
    wireshark = load_wireshark()

    print("=== CYBER TRACE External Evidence ===")
    print("Suricata Events:", len(suricata))
    print("UFW Events:", len(ufw))
    print("Wazuh Events:", len(wazuh))

    print(
        "Total External Events:",
        len(suricata) + len(ufw) + len(wazuh)
    )

    print("Wireshark Evidence:", wireshark["evidence_file"])
    print("External Evidence Loading: SUCCESS")
