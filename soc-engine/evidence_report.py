
import json
import uuid
import hashlib
import os

from datetime import datetime, timezone

from risk_engine import score_incidents
from forensics_engine import (
    EVIDENCE_DIR,
    get_evidence_path,
    verify_evidence_metadata
)

from evidence_mapping import get_incident_evidence, incident_fingerprint, has_custody_link

from chain_of_custody import (
    SYSTEM_ACTOR,
    record_custody,
    load_custody,
    verify_custody_chain
)


from evidence_mapping import (
    verify_incident_evidence,
    get_external_event_mapping
)


def generate_report(
    evidence_id,
    incidents=None,
    actor=SYSTEM_ACTOR
):

    evidence_id = str(uuid.UUID(evidence_id))

    folder = EVIDENCE_DIR / evidence_id

    metadata = json.loads(
        (folder / "metadata.json").read_text(
            encoding="utf-8"
        )
    )

    if metadata["evidence_id"] != evidence_id:
        raise ValueError("Evidence ID mismatch.")

    evidence_path = get_evidence_path(metadata)

    if not verify_evidence_metadata(metadata):
        raise ValueError("Evidence integrity failed.")

    evidence_source = metadata.get(
        "source", "web_application"
    )

    evidence_filename = metadata.get(
        "filename", "security.jsonl"
    )

    evidence_bytes = evidence_path.read_bytes()

    current_hash = hashlib.sha256(
        evidence_bytes
    ).hexdigest()

    verified = (
        current_hash == metadata["evidence_hash"]
        and current_hash == metadata["original_hash"]
        and metadata["integrity_verified"] is True
    )

    if not verified:
        raise ValueError("Evidence integrity failed.")

    custody_verified = verify_custody_chain(folder)

    if not custody_verified:
        raise ValueError(
            "Chain of custody integrity failed."
        )

    if evidence_source not in {
        "web_application", "suricata", "ufw", "wazuh"
    }:
        raise ValueError(
            "Unsupported incident evidence source."
        )

    if incidents is None:
        incidents = score_incidents()

    custody = load_custody(folder)

    verified_incidents = []

    for incident in incidents:

        fingerprint = incident_fingerprint(incident)

        links = get_incident_evidence(
            incident["incident_id"]
        )

        matching_link = any(
            link["evidence_id"] == evidence_id
            and link["fingerprint"] == fingerprint
            for link in links
        )

        if not matching_link:
            continue

        if not verify_incident_evidence(
            incident,
            metadata
        ):
            continue

        custody_link = has_custody_link(
            folder,
            incident
        )

        if not custody_link:
            continue

        report_incident = dict(incident)

        report_incident["evidence_id"] = evidence_id

        report_incident["evidence_link_verified"] = True

        report_incident["fingerprint"] = fingerprint

        report_incident["evidence_source"] = evidence_source

        report_incident["evidence_filename"] = evidence_filename

        report_incident["evidence_sha256"] = current_hash

        if evidence_source != "web_application":

            attribution = []

            for event in incident["timeline"]:

                mapping = get_external_event_mapping(
                    event["event_id"]
                )

                if (
                    mapping is None
                    or mapping["evidence_id"] != evidence_id
                    or mapping["source"] != evidence_source
                    or mapping["evidence_file"] != evidence_filename
                    or mapping["evidence_hash"] != current_hash
                ):
                    raise ValueError(
                        "External evidence attribution mismatch."
                    )

                attribution.append({
                    "event_id": mapping["event_id"],
                    "evidence_id": mapping["evidence_id"],
                    "source": mapping["source"],
                    "evidence_file": mapping["evidence_file"],
                    "evidence_hash": mapping["evidence_hash"],
                    "record_number": mapping["record_number"]
                })

            report_incident["event_attribution"] = attribution

        verified_incidents.append(report_incident)

    if not verified_incidents:

        raise ValueError(
            "No verified incidents linked to this evidence."
        )

    if not verify_evidence_metadata(metadata):
        raise ValueError(
            "Evidence changed during report generation."
        )

    if not verify_custody_chain(folder):
        raise ValueError(
            "Custody changed during report generation."
        )

    report_id = str(uuid.uuid4())

    report = {
        "report_id": report_id,
        "project": "CYBER TRACE",
        "report_type": "FORENSIC_INVESTIGATION",
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "generated_by": actor,
        "report_status": "PENDING_REVIEW",
        "total_incidents": len(verified_incidents),
        "integrity_verified": verified,
        "custody_integrity_verified": custody_verified,
        "evidence": metadata,
        "evidence_source": evidence_source,
        "evidence_filename": evidence_filename,
        "evidence_sha256": current_hash,
        "hash_algorithm": "SHA-256",
        "evidence_size_bytes": len(evidence_bytes),
        "chain_of_custody": custody,
        "incidents": verified_incidents
    }

    report_bytes = json.dumps(
        report,
        indent=4,
        ensure_ascii=False
    ).encode("utf-8")

    report_hash = hashlib.sha256(
        report_bytes
    ).hexdigest()

    report_path = folder / (
        f"report_{report_id}.json"
    )

    temporary_path = folder / (
        f".pending-report_{report_id}.tmp"
    )

    try:

        with temporary_path.open("xb") as file:

            file.write(report_bytes)

            file.flush()

            os.fsync(file.fileno())

        temporary_path.rename(report_path)

    except Exception:

        temporary_path.unlink(missing_ok=True)

        raise

    try:

        record_custody(
            folder,
            actor,
            "REPORT_GENERATED",
            {
                "report_id": report_id,
                "report_hash": report_hash,
                "algorithm": "SHA-256",
                "total_incidents": len(verified_incidents),
                "report_status": "PENDING_REVIEW"
            }
        )

    except Exception as error:

        # Preserve the report for forensic recovery.
        # Without a valid custody record it is not
        # considered a verified, reviewable report.

        raise RuntimeError(
            "Report saved but custody registration failed. "
            "Report requires forensic recovery."
        ) from error


    print("\n=== CYBER TRACE: Evidence Report ===")

    print("Report ID:", report_id)
    print("Generated By:", actor)
    print("Report Status: PENDING_REVIEW")
    print("Total Incidents:", len(verified_incidents))
    print("Evidence Source:", evidence_source)
    print("Evidence Filename:", evidence_filename)
    print("Evidence SHA-256:", current_hash)
    print("Evidence Integrity:", verified)
    print("Custody Integrity:", custody_verified)
    print("Report SHA-256:", report_hash)

    print("\nReport generated successfully!")
    print("Saved to:", report_path)

    return report


if __name__ == "__main__":

    folders = [
        folder
        for folder in EVIDENCE_DIR.iterdir()
        if folder.is_dir()
        and not folder.name.startswith(".")
        and (folder / "metadata.json").is_file()
    ]

    if not folders:

        print("No evidence found.")

    else:

        latest = max(
            folders,
            key=lambda folder:
            (folder / "metadata.json").stat().st_mtime
        )

        generate_report(latest.name)

