import json
import uuid
import hashlib

from forensics_engine import (
    EVIDENCE_DIR,
    get_evidence_path,
    verify_evidence_metadata
)
from soc_auth import get_current_investigator

from chain_of_custody import (
    record_custody,
    verify_custody_chain
)


def manual_verify_evidence(evidence_id):

    investigator = get_current_investigator()

    if str(uuid.UUID(evidence_id)) != evidence_id:
        raise ValueError("Invalid Evidence ID.")

    folder = EVIDENCE_DIR / evidence_id

    if not folder.is_dir():
        raise FileNotFoundError("Evidence not found.")

    metadata = json.loads(
        (folder / "metadata.json").read_text(
            encoding="utf-8"
        )
    )

    if metadata["evidence_id"] != evidence_id:
        raise RuntimeError("Evidence ID mismatch.")

    evidence_path = get_evidence_path(metadata)

    verification_error = None

    try:

        snapshot = evidence_path.read_bytes()

        current_hash = hashlib.sha256(
            snapshot
        ).hexdigest()

        evidence_verified = (
            verify_evidence_metadata(metadata)
            and metadata["algorithm"] == "SHA-256"
            and metadata["integrity_verified"] is True
            and len(snapshot) == metadata["file_size"]
            and current_hash == metadata["original_hash"]
            and current_hash == metadata["evidence_hash"]
        )

        if not evidence_verified:
            verification_error = "Evidence integrity mismatch."

    except OSError as error:

        current_hash = None
        evidence_verified = False
        verification_error = type(error).__name__

    custody_verified = verify_custody_chain(folder)

    if not custody_verified:
        raise RuntimeError(
            "Custody chain is invalid. "
            "Cannot safely append an audit record."
        )

    record = record_custody(
        folder,
        investigator["username"],
        "MANUAL_INTEGRITY_VERIFICATION",
        {
            "investigator_id": str(
                investigator["user_id"]
            ),
            "investigator_role": investigator["role"],
            "source": metadata.get(
                "source", "web_application"
            ),
            "filename": metadata.get(
                "filename", "security.jsonl"
            ),
            "algorithm": "SHA-256",
            "original_hash": metadata["original_hash"],
            "current_hash": current_hash,
            "evidence_integrity_verified": evidence_verified,
            "verification_error": verification_error,
            "custody_integrity_verified": custody_verified
        }
    )

    return {
        "evidence_id": evidence_id,
        "investigator": investigator["username"],
        "source": metadata.get(
            "source", "web_application"
        ),
        "filename": metadata.get(
            "filename", "security.jsonl"
        ),
        "current_hash": current_hash,
        "evidence_verified": evidence_verified,
        "verification_error": verification_error,
        "custody_verified": verify_custody_chain(folder),
        "audit_record": record
    }
from chain_of_custody import (
    load_custody,
    custody_lock,
    _load_custody_unlocked,
    _verify_records,
    _record_custody_unlocked
)


def _review_from_records(records, report_id, report_hash):

    for record in reversed(records):

        details = record["details"]

        if (
            record["action"] in (
                "REPORT_APPROVED",
                "REPORT_REJECTED"
            )
            and details.get("report_id") == report_id
            and details.get("report_hash") == report_hash
        ):

            return {
                "status": (
                    "APPROVED"
                    if record["action"] == "REPORT_APPROVED"
                    else "REJECTED"
                ),
                "reviewed_by": record["actor"],
                "reviewed_at": record["timestamp"],
                "reason": details["reason"]
            }

    return {
        "status": "PENDING_REVIEW"
    }


def get_report_review(evidence_id, report_id, report_hash):

    get_current_investigator()

    if str(uuid.UUID(evidence_id)) != evidence_id:
        raise ValueError("Invalid Evidence ID.")

    folder = EVIDENCE_DIR / evidence_id

    with custody_lock(folder):

        records = _load_custody_unlocked(folder)

        if not _verify_records(folder, records):
            raise RuntimeError("Invalid custody chain.")

        return _review_from_records(
            records,
            report_id,
            report_hash
        )


def review_report(
    evidence_id,
    report_id,
    decision,
    reason
):

    investigator = get_current_investigator()

    if str(uuid.UUID(evidence_id)) != evidence_id:
        raise ValueError("Invalid Evidence ID.")

    if str(uuid.UUID(report_id)) != report_id:
        raise ValueError("Invalid Report ID.")

    decision = decision.strip().upper()

    reason = reason.strip()

    if decision not in ("APPROVED", "REJECTED"):
        raise ValueError("Invalid review decision.")

    if not reason or len(reason) > 2000:
        raise ValueError(
            "A reason between 1 and 2000 characters is required."
        )

    folder = EVIDENCE_DIR / evidence_id

    if not folder.is_dir():
        raise FileNotFoundError("Evidence not found.")

    report_path = folder / f"report_{report_id}.json"

    from evidence_mapping import (
        verify_multi_file_report_registration
    )

    initial_bytes = report_path.read_bytes()
    initial_report = json.loads(initial_bytes)

    initial_hash = hashlib.sha256(
        initial_bytes
    ).hexdigest()

    if not verify_multi_file_report_registration(
        initial_report,
        initial_hash
    ):
        raise RuntimeError(
            "Complete report evidence verification failed."
        )

    with custody_lock(folder):

        records = _load_custody_unlocked(folder)

        if not _verify_records(folder, records):
            raise RuntimeError("Invalid custody chain.")

        report_bytes = report_path.read_bytes()

        if report_bytes != initial_bytes:
            raise RuntimeError(
                "Report changed during review."
            )

        report = json.loads(report_bytes)

        report_hash = hashlib.sha256(
            report_bytes
        ).hexdigest()

        if (
            report["report_id"] != report_id
            or report["evidence"]["evidence_id"] != evidence_id
        ):
            raise RuntimeError("Report identity mismatch.")

        recorded = any(
            record["action"] == "REPORT_GENERATED"
            and record["details"].get("report_id") == report_id
            and record["details"].get("report_hash") == report_hash
            for record in records
        )

        if not recorded:
            raise RuntimeError("Report integrity failed.")

        metadata = json.loads(
            (folder / "metadata.json").read_text(
                encoding="utf-8"
            )
        )

        if metadata["evidence_id"] != evidence_id:
            raise RuntimeError("Evidence ID mismatch.")

        evidence_path = get_evidence_path(metadata)

        snapshot = evidence_path.read_bytes()

        current_hash = hashlib.sha256(
            snapshot
        ).hexdigest()

        if not (
            metadata["evidence_id"] == evidence_id
            and verify_evidence_metadata(metadata)
            and metadata["algorithm"] == "SHA-256"
            and metadata["integrity_verified"] is True
            and len(snapshot) == metadata["file_size"]
            and current_hash == metadata["original_hash"]
            and current_hash == metadata["evidence_hash"]
            and current_hash == report["evidence"]["evidence_hash"]
        ):
            raise RuntimeError("Evidence integrity failed.")

        report_evidence = report["evidence"]

        for field, default in (
            ("source", "web_application"),
            ("filename", "security.jsonl")
        ):

            if metadata.get(field, default) != (
                report_evidence.get(field, default)
            ):
                raise RuntimeError(
                    "Report evidence attribution mismatch."
                )

        if (
            report_evidence["original_hash"]
            != metadata["original_hash"]
            or report_evidence["file_size"]
            != metadata["file_size"]
        ):
            raise RuntimeError(
                "Report evidence metadata mismatch."
            )

        current_review = _review_from_records(
            records,
            report_id,
            report_hash
        )

        if current_review["status"] != "PENDING_REVIEW":
            raise RuntimeError(
                "This report has already been reviewed."
            )

        action = (
            "REPORT_APPROVED"
            if decision == "APPROVED"
            else "REPORT_REJECTED"
        )

        _record_custody_unlocked(
            folder,
            investigator["username"],
            action,
            {
                "report_id": report_id,
                "report_hash": report_hash,
                "decision": decision,
                "reason": reason,
                "evidence_source": metadata.get(
                    "source", "web_application"
                ),
                "evidence_filename": metadata.get(
                    "filename", "security.jsonl"
                ),
                "evidence_hash": current_hash,
                "investigator_id": str(
                    investigator["user_id"]
                ),
                "investigator_role": investigator["role"]
            }
        )

    return {
        "status": decision,
        "reviewed_by": investigator["username"],
        "reason": reason
    }