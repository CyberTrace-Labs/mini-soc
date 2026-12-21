
import hashlib
import json
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

import pandas as pd

import event_storage
import detection_engine
import correlation_engine
import forensics_engine
import chain_of_custody
import evidence_mapping
import evidence_report

from log_ingestion import load_logs
from log_processor import process_logs
from risk_engine import score_incidents
from evidence_verifier import verify_evidence


class TestForensicsCompatibility(unittest.TestCase):

    def setUp(self):

        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.base = Path(self.temp.name)
        self.db = self.base / "soc.db"
        self.evidence_dir = self.base / "evidence"
        self.mapping_db = self.base / "mapping.db"
        self.log_path = self.base / "security.jsonl"

        patches = [
            (event_storage, "DB_PATH", self.db),
            (detection_engine, "DB_PATH", self.db),
            (correlation_engine, "DB_PATH", self.db),
            (forensics_engine, "BASE_DIR", self.base),
            (forensics_engine, "LOG_PATH", self.log_path),
            (forensics_engine, "EVIDENCE_DIR", self.evidence_dir),
            (chain_of_custody, "EVIDENCE_DIR", self.evidence_dir),
            (evidence_mapping, "EVIDENCE_DIR", self.evidence_dir),
            (evidence_mapping, "MAPPING_DB", self.mapping_db),
            (evidence_report, "EVIDENCE_DIR", self.evidence_dir)
        ]

        for module, attribute, value in patches:

            patcher = patch.object(
                module,
                attribute,
                value
            )

            patcher.start()
            self.addCleanup(patcher.stop)

        self.event = {
            "event_id": "forensics-test-001",
            "timestamp": "2026-12-21T10:00:00Z",
            "source": "synthetic_test",
            "event_type": "ACCESS_DENIED",
            "username": None,
            "source_ip": None,
            "outcome": "unknown"
        }

        self.snapshot = (
            json.dumps(self.event) + "\n"
        ).encode("utf-8")

        self.log_path.write_bytes(self.snapshot)

        raw = load_logs(self.snapshot)
        clean = process_logs(raw)

        event_storage.store_events(clean)

        self.incidents = score_incidents()
        self.incident = self.incidents[0]

        self.metadata = (
            forensics_engine.collect_evidence(
                self.snapshot
            )
        )

        self.evidence_id = self.metadata["evidence_id"]

        self.folder = (
            self.evidence_dir / self.evidence_id
        )

        self.evidence_path = (
            self.folder / "security.jsonl"
        )

        chain_of_custody.initialize_custody(
            self.metadata
        )

    def link_evidence(self):

        link = evidence_mapping.link_incident_to_evidence(
            self.incident,
            self.metadata
        )

        chain_of_custody.record_custody(
            self.folder,
            chain_of_custody.SYSTEM_ACTOR,
            "INCIDENT_LINKED",
            {
                "incident_id": self.incident["incident_id"],
                "fingerprint": link["fingerprint"],
                "evidence_link_verified": True,
                "event_ids": self.incident["evidence_ids"]
            }
        )

        return link

    def test_missing_source_ip_preserved(self):

        self.assertIsNone(
            self.incident["timeline"][0]["source_ip"]
        )

    def test_missing_username_preserved(self):

        self.assertIsNone(
            self.incident["timeline"][0]["username"]
        )

    def test_unknown_outcome_preserved(self):

        self.assertEqual(
            self.incident["timeline"][0]["outcome"],
            "unknown"
        )

    def test_missing_value_normalization(self):

        event = dict(self.event)

        event["source_ip"] = pd.NA
        event["username"] = float("nan")

        normalized = evidence_mapping.normalize_event(
            event
        )

        self.assertIsNone(normalized["source_ip"])
        self.assertIsNone(normalized["username"])

    def test_fingerprint_consistency(self):

        original = evidence_mapping.incident_fingerprint(
            self.incident
        )

        alternative = dict(self.incident)

        alternative["timeline"] = [
            dict(event)
            for event in self.incident["timeline"]
        ]

        alternative["timeline"][0]["source_ip"] = pd.NA
        alternative["timeline"][0]["username"] = pd.NA

        updated = evidence_mapping.incident_fingerprint(
            alternative
        )

        self.assertEqual(original, updated)

    def test_fingerprint_detects_event_changes(self):

        original = evidence_mapping.incident_fingerprint(
            self.incident
        )

        modified = dict(self.incident)

        modified["timeline"] = [
            dict(event)
            for event in self.incident["timeline"]
        ]

        modified["timeline"][0]["outcome"] = "success"

        updated = evidence_mapping.incident_fingerprint(
            modified
        )

        self.assertNotEqual(original, updated)

    def test_original_evidence_bytes_preserved(self):

        self.assertEqual(
            self.evidence_path.read_bytes(),
            self.snapshot
        )

    def test_evidence_sha256(self):

        expected = hashlib.sha256(
            self.snapshot
        ).hexdigest()

        self.assertEqual(
            self.metadata["original_hash"],
            expected
        )

        self.assertEqual(
            self.metadata["evidence_hash"],
            expected
        )

        self.assertTrue(
            verify_evidence(
                self.evidence_path,
                expected
            )
        )

    def test_evidence_deduplication(self):

        repeated = forensics_engine.collect_evidence(
            self.snapshot
        )

        self.assertEqual(
            repeated["evidence_id"],
            self.evidence_id
        )

    def test_tampered_evidence_detected(self):

        test_copy = self.base / "tampered.jsonl"

        test_copy.write_bytes(
            self.snapshot + b"\nTAMPERING_TEST\n"
        )

        self.assertFalse(
            verify_evidence(
                test_copy,
                self.metadata["evidence_hash"]
            )
        )

        self.assertTrue(
            verify_evidence(
                self.evidence_path,
                self.metadata["evidence_hash"]
            )
        )

    def test_snapshot_verification(self):

        self.assertTrue(
            evidence_mapping.verify_incident_snapshot(
                self.incident,
                self.snapshot
            )
        )

    def test_modified_snapshot_rejected(self):

        modified = dict(self.event)
        modified["outcome"] = "success"

        snapshot = (
            json.dumps(modified) + "\n"
        ).encode("utf-8")

        self.assertFalse(
            evidence_mapping.verify_incident_snapshot(
                self.incident,
                snapshot
            )
        )

    def test_incorrect_evidence_ids_rejected(self):

        modified = dict(self.incident)

        modified["evidence_ids"] = [
            "incorrect-test-id"
        ]

        self.assertFalse(
            evidence_mapping.verify_incident_snapshot(
                modified,
                self.snapshot
            )
        )

    def test_custody_chain_integrity(self):

        self.assertTrue(
            chain_of_custody.verify_custody_chain(
                self.folder
            )
        )

    def test_custody_initialization_no_duplicates(self):

        before = chain_of_custody.load_custody(
            self.folder
        )

        chain_of_custody.initialize_custody(
            self.metadata
        )

        after = chain_of_custody.load_custody(
            self.folder
        )

        self.assertEqual(before, after)

    def test_custody_tampering_detected(self):

        custody_path = self.folder / "custody.jsonl"

        records = chain_of_custody.load_custody(
            self.folder
        )

        records[0]["actor"] = "TAMPERING_TEST"

        custody_path.write_text(
            "".join(
                json.dumps(record) + "\n"
                for record in records
            ),
            encoding="utf-8"
        )

        self.assertFalse(
            chain_of_custody.verify_custody_chain(
                self.folder
            )
        )

    def test_evidence_mapping_verified(self):

        link = self.link_evidence()

        self.assertTrue(
            link["evidence_link_verified"]
        )

        self.assertTrue(
            evidence_mapping.has_verified_mapping(
                self.incident
            )
        )

    def test_mapping_requires_custody_link(self):

        evidence_mapping.link_incident_to_evidence(
            self.incident,
            self.metadata
        )

        self.assertFalse(
            evidence_mapping.has_verified_mapping(
                self.incident
            )
        )

    def test_risk_score_without_identifiers(self):

        self.assertEqual(
            self.incident["risk_score"],
            40
        )

        self.assertEqual(
            self.incident["risk_level"],
            "MEDIUM"
        )

    def test_report_generation(self):

        self.link_evidence()

        report = evidence_report.generate_report(
            self.evidence_id,
            incidents=self.incidents
        )

        self.assertTrue(
            report["integrity_verified"]
        )

        self.assertTrue(
            report["custody_integrity_verified"]
        )

        self.assertEqual(
            report["total_incidents"],
            1
        )

        self.assertEqual(
            report["report_status"],
            "PENDING_REVIEW"
        )

        timeline = report["incidents"][0]["timeline"]

        self.assertIsNone(
            timeline[0]["source_ip"]
        )

        self.assertIsNone(
            timeline[0]["username"]
        )

        self.assertEqual(
            timeline[0]["outcome"],
            "unknown"
        )

        report_path = self.folder / (
            f"report_{report['report_id']}.json"
        )

        self.assertTrue(report_path.is_file())

        saved_report = json.loads(
            report_path.read_text(encoding="utf-8")
        )

        self.assertEqual(saved_report, report)

        report_hash = hashlib.sha256(
            report_path.read_bytes()
        ).hexdigest()

        records = chain_of_custody.load_custody(
            self.folder
        )

        self.assertTrue(
            any(
                record["action"] == "REPORT_GENERATED"
                and record["details"]["report_id"]
                == report["report_id"]
                and record["details"]["report_hash"]
                == report_hash
                for record in records
            )
        )

        self.assertTrue(
            chain_of_custody.verify_custody_chain(
                self.folder
            )
        )

    def test_unlinked_report_rejected(self):

        with self.assertRaises(ValueError):

            evidence_report.generate_report(
                self.evidence_id,
                incidents=self.incidents
            )


if __name__ == "__main__":

    unittest.main(verbosity=2)
