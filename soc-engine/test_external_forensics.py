import hashlib
import json
import tempfile
import unittest

from pathlib import Path
from contextlib import ExitStack
from unittest.mock import patch

import forensics_engine as fe
import chain_of_custody as coc
import evidence_mapping as em
import investigation_actions as ia


class ExternalForensicsTests(unittest.TestCase):

    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)

        self.root = Path(
            self.stack.enter_context(
                tempfile.TemporaryDirectory()
            )
        )

        self.evidence_dir = self.root / "evidence"
        self.evidence_dir.mkdir()

        self.raw = self.root / "raw"
        self.raw.mkdir()

        for module in (fe, coc, em, ia):
            self.stack.enter_context(
                patch.object(
                    module,
                    "EVIDENCE_DIR",
                    self.evidence_dir
                )
            )

        self.stack.enter_context(
            patch.object(fe, "BASE_DIR", self.root)
        )

        self.stack.enter_context(
            patch.object(
                fe, "LOG_PATH",
                self.raw / "security.jsonl"
            )
        )

        self.stack.enter_context(
            patch.object(
                em, "MAPPING_DB",
                self.root / "mapping.db"
            )
        )

        self.auth = self.stack.enter_context(
            patch.object(
                ia,
                "get_current_investigator",
                return_value={
                    "username": "test_investigator",
                    "user_id": 1,
                    "role": "admin"
                }
            )
        )

    def acquire(
        self,
        source="suricata",
        filename="suricata_alerts.json",
        content=b'{"event_type":"alert"}\n'
    ):
        path = self.raw / filename
        path.write_bytes(content)

        digest = hashlib.sha256(content).hexdigest()

        metadata = fe.collect_evidence(
            source=source,
            source_path=path,
            expected_hash=digest
        )

        return metadata, path, digest

    def test_01_external_attribution(self):
        metadata, path, digest = self.acquire()

        self.assertEqual(metadata["source"], "suricata")
        self.assertEqual(metadata["filename"], path.name)
        self.assertEqual(metadata["original_hash"], digest)
        self.assertEqual(metadata["evidence_hash"], digest)

    def test_02_original_bytes_preserved(self):
        metadata, path, _ = self.acquire()

        self.assertEqual(
            fe.get_evidence_path(metadata).read_bytes(),
            path.read_bytes()
        )

    def test_03_supported_file_types(self):
        samples = [
            ("suricata", "alerts.json", b'{"alert":1}\n'),
            ("wazuh", "export.csv", b"user,outcome\nadmin,failure\n"),
            ("ufw", "ufw.log", b"[UFW BLOCK] SRC=192.0.2.1\n"),
            ("wireshark", "capture.pcapng", bytes.fromhex("0a0d0d0a1c0000004d3c2b1a01000000ffffffffffffffff1c000000"))
        ]

        for source, filename, content in samples:
            with self.subTest(source=source):
                metadata, _, _ = self.acquire(
                    source, filename, content
                )

                self.assertTrue(
                    fe.verify_evidence_metadata(metadata)
                )

    def test_04_wrong_expected_hash_rejected(self):
        path = self.raw / "alerts.json"
        path.write_bytes(b"original")

        with self.assertRaises((ValueError, RuntimeError)):
            fe.collect_evidence(
                source="suricata",
                source_path=path,
                expected_hash="0" * 64
            )

    def test_05_missing_expected_hash_rejected(self):
        path = self.raw / "alerts.json"
        path.write_bytes(b"original")

        with self.assertRaises((ValueError, RuntimeError)):
            fe.collect_evidence(
                source="suricata",
                source_path=path
            )

    def test_06_tampering_detected(self):
        metadata, _, _ = self.acquire()

        fe.get_evidence_path(metadata).write_bytes(
            b"modified evidence"
        )

        self.assertFalse(
            fe.verify_evidence_metadata(metadata)
        )

    def test_07_duplicate_acquisition(self):
        first, _, _ = self.acquire()
        second, _, _ = self.acquire()

        self.assertEqual(
            first["evidence_id"],
            second["evidence_id"]
        )

    def test_08_path_traversal_rejected(self):
        metadata, _, _ = self.acquire()
        metadata["filename"] = "../outside.json"

        with self.assertRaises(ValueError):
            fe.get_evidence_path(metadata)

    def test_09_external_custody(self):
        metadata, _, _ = self.acquire()

        coc.initialize_custody(metadata)

        folder = self.evidence_dir / metadata["evidence_id"]

        self.assertTrue(coc.verify_custody_chain(folder))

        records = coc.load_custody(folder)

        acquisition = next(
            record for record in records
            if record["action"] == "EVIDENCE_COLLECTED"
        )

        self.assertEqual(
            acquisition["details"]["source"],
            "suricata"
        )

        self.assertEqual(
            acquisition["details"]["filename"],
            "suricata_alerts.json"
        )

    def test_10_manual_external_verification(self):
        metadata, _, _ = self.acquire()

        coc.initialize_custody(metadata)

        result = ia.manual_verify_evidence(
            metadata["evidence_id"]
        )

        self.assertTrue(result["evidence_verified"])
        self.assertTrue(result["custody_verified"])
        self.assertEqual(result["source"], "suricata")

        self.assertEqual(
            result["audit_record"]["action"],
            "MANUAL_INTEGRITY_VERIFICATION"
        )

    def test_11_manual_tampering_verification(self):
        metadata, _, _ = self.acquire()

        coc.initialize_custody(metadata)

        fe.get_evidence_path(metadata).write_bytes(
            b"tampered"
        )

        result = ia.manual_verify_evidence(
            metadata["evidence_id"]
        )

        self.assertFalse(result["evidence_verified"])
        self.assertTrue(result["custody_verified"])

        self.assertFalse(
            result["audit_record"]["details"]
            ["evidence_integrity_verified"]
        )

    def test_12_permission_denied(self):
        metadata, _, _ = self.acquire()

        coc.initialize_custody(metadata)

        folder = self.evidence_dir / metadata["evidence_id"]

        before = coc.load_custody(folder)

        self.auth.side_effect = PermissionError(
            "Unauthorized investigator"
        )

        with self.assertRaises(PermissionError):
            ia.manual_verify_evidence(
                metadata["evidence_id"]
            )

        self.assertEqual(
            before,
            coc.load_custody(folder)
        )

    def test_13_legacy_web_compatibility(self):
        content = b'{"event_id":"legacy-test"}\n'

        fe.LOG_PATH.write_bytes(content)

        metadata = fe.collect_evidence(content)

        folder = self.evidence_dir / metadata["evidence_id"]

        metadata.pop("source", None)
        metadata.pop("filename", None)

        (folder / "metadata.json").write_text(
            json.dumps(metadata),
            encoding="utf-8"
        )

        coc.initialize_custody(metadata)

        result = ia.manual_verify_evidence(
            metadata["evidence_id"]
        )

        self.assertTrue(result["evidence_verified"])
        self.assertTrue(result["custody_verified"])

        self.assertEqual(
            result["filename"],
            "security.jsonl"
        )



    def test_14_binary_whitespace_bytes_preserved(self):
        content = b"\x0a\x0d\x0d\x0a"

        metadata, _, _ = self.acquire(
            "wireshark",
            "binary_sample.pcapng",
            content
        )

        self.assertEqual(
            fe.get_evidence_path(metadata).read_bytes(),
            content
        )

        self.assertTrue(
            fe.verify_evidence_metadata(metadata)
        )

    def test_15_empty_binary_rejected(self):
        with self.assertRaises(ValueError):
            self.acquire(
                "wireshark",
                "empty.pcapng",
                b""
            )

    def test_16_blank_text_rejected(self):
        with self.assertRaises(ValueError):
            self.acquire(
                "suricata",
                "blank.json",
                b" \n\t\r"
            )



    def create_test_report(self, metadata):
        import uuid

        folder = self.evidence_dir / metadata["evidence_id"]
        report_id = str(uuid.uuid4())

        report = {
            "report_id": report_id,
            "report_status": "PENDING_REVIEW",
            "evidence": metadata
        }

        report_bytes = json.dumps(report).encode("utf-8")

        report_path = folder / f"report_{report_id}.json"
        report_path.write_bytes(report_bytes)

        report_hash = hashlib.sha256(
            report_bytes
        ).hexdigest()

        coc.record_custody(
            folder,
            "SYSTEM_TEST",
            "REPORT_GENERATED",
            {
                "report_id": report_id,
                "report_hash": report_hash,
                "algorithm": "SHA-256"
            }
        )

        return report_id, report_hash, report_path

    def test_17_external_report_approval(self):
        metadata, _, _ = self.acquire()
        coc.initialize_custody(metadata)

        report_id, digest, _ = self.create_test_report(metadata)

        result = ia.review_report(
            metadata["evidence_id"],
            report_id,
            "APPROVED",
            "Evidence reviewed successfully."
        )

        self.assertEqual(result["status"], "APPROVED")

        review = ia.get_report_review(
            metadata["evidence_id"],
            report_id,
            digest
        )

        self.assertEqual(review["status"], "APPROVED")

    def test_18_external_report_rejection(self):
        metadata, _, _ = self.acquire()
        coc.initialize_custody(metadata)

        report_id, digest, _ = self.create_test_report(metadata)

        result = ia.review_report(
            metadata["evidence_id"],
            report_id,
            "REJECTED",
            "Additional investigation required."
        )

        self.assertEqual(result["status"], "REJECTED")

        review = ia.get_report_review(
            metadata["evidence_id"],
            report_id,
            digest
        )

        self.assertEqual(review["status"], "REJECTED")

    def test_19_duplicate_review_rejected(self):
        metadata, _, _ = self.acquire()
        coc.initialize_custody(metadata)

        report_id, _, _ = self.create_test_report(metadata)

        ia.review_report(
            metadata["evidence_id"],
            report_id,
            "APPROVED",
            "First review."
        )

        with self.assertRaises(RuntimeError):
            ia.review_report(
                metadata["evidence_id"],
                report_id,
                "REJECTED",
                "Second review."
            )

    def test_20_tampered_report_rejected(self):
        metadata, _, _ = self.acquire()
        coc.initialize_custody(metadata)

        report_id, _, path = self.create_test_report(metadata)

        path.write_bytes(path.read_bytes() + b" ")

        with self.assertRaises(RuntimeError):
            ia.review_report(
                metadata["evidence_id"],
                report_id,
                "APPROVED",
                "Attempted approval."
            )

    def test_21_tampered_evidence_review_rejected(self):
        metadata, _, _ = self.acquire()
        coc.initialize_custody(metadata)

        report_id, _, _ = self.create_test_report(metadata)

        fe.get_evidence_path(metadata).write_bytes(
            b"tampered evidence"
        )

        with self.assertRaises(RuntimeError):
            ia.review_report(
                metadata["evidence_id"],
                report_id,
                "APPROVED",
                "Attempted approval."
            )

    def test_22_unauthorized_report_review(self):
        metadata, _, _ = self.acquire()
        coc.initialize_custody(metadata)

        report_id, _, _ = self.create_test_report(metadata)

        folder = self.evidence_dir / metadata["evidence_id"]
        before = coc.load_custody(folder)

        self.auth.side_effect = PermissionError(
            "Unauthorized investigator"
        )

        with self.assertRaises(PermissionError):
            ia.review_report(
                metadata["evidence_id"],
                report_id,
                "APPROVED",
                "Unauthorized approval."
            )

        self.assertEqual(before, coc.load_custody(folder))

    def test_23_legacy_report_review(self):
        content = b'{"event_id":"legacy-test"}'

        fe.LOG_PATH.write_bytes(content)

        metadata = fe.collect_evidence(content)

        folder = self.evidence_dir / metadata["evidence_id"]

        metadata.pop("source", None)
        metadata.pop("filename", None)

        (folder / "metadata.json").write_text(
            json.dumps(metadata),
            encoding="utf-8"
        )

        coc.initialize_custody(metadata)

        report_id, _, _ = self.create_test_report(metadata)

        result = ia.review_report(
            metadata["evidence_id"],
            report_id,
            "APPROVED",
            "Legacy evidence verified."
        )

        self.assertEqual(result["status"], "APPROVED")


    def test_missing_evidence_audit_record(self):

        metadata, _, _ = self.acquire()

        coc.initialize_custody(metadata)

        saved = fe.get_evidence_path(metadata)
        saved.unlink()

        result = ia.manual_verify_evidence(
            metadata["evidence_id"]
        )

        self.assertFalse(result["evidence_verified"])
        self.assertIsNone(result["current_hash"])

        self.assertEqual(
            result["verification_error"],
            "FileNotFoundError"
        )

        record = result["audit_record"]

        self.assertEqual(
            record["action"],
            "MANUAL_INTEGRITY_VERIFICATION"
        )

        self.assertFalse(
            record["details"]["evidence_integrity_verified"]
        )

        self.assertTrue(
            result["custody_verified"]
        )


    def prepare_external_incident(self):

        import pandas as pd
        import evidence_report as er

        try:
            from external_normalizer import normalize_evidence_file
        except ModuleNotFoundError as error:
            if error.name != "external_normalizer":
                raise
            self.skipTest(
                "External normalizer requires integration branch."
            )

        from log_processor import process_logs

        self.stack.enter_context(
            patch.object(
                er, "EVIDENCE_DIR", self.evidence_dir
            )
        )

        content = (
            json.dumps({
                "timestamp": "2026-12-19T10:00:00.000000+0000",
                "event_type": "alert",
                "src_ip": "192.0.2.10"
            }) + "\n"
        ).encode("utf-8")

        metadata, raw, digest = self.acquire(
            content=content
        )

        coc.initialize_custody(metadata)

        event = normalize_evidence_file(
            raw, "suricata"
        )[0]

        processed = process_logs(
            pd.DataFrame([{
                field: event[field]
                for field in em.EVENT_FIELDS
            }])
        )

        timeline = [
            em.normalize_event(row)
            for _, row in processed.iterrows()
        ]

        incident = {
            "incident_id": "external-integration-test",
            "source": "suricata",
            "severity": "HIGH",
            "risk_score": 65,
            "risk_level": "HIGH",
            "timeline": timeline,
            "evidence_ids": [
                item["event_id"] for item in timeline
            ]
        }

        return metadata, event, incident


    def link_external_incident(self, metadata, event, incident):

        em.register_external_event(event, metadata)

        link = em.link_incident_to_evidence(
            incident, metadata
        )

        folder = self.evidence_dir / metadata["evidence_id"]

        coc.record_custody(
            folder,
            "SYSTEM_TEST",
            "INCIDENT_LINKED",
            {
                "incident_id": incident["incident_id"],
                "fingerprint": link["fingerprint"],
                "evidence_link_verified": True,
                "event_ids": incident["evidence_ids"]
            }
        )

        return folder


    def test_external_raw_record_verification(self):

        metadata, event, _ = self.prepare_external_incident()

        self.assertTrue(
            em.verify_external_record(event, metadata)
        )

        mutations = {
            "source_ip": "192.0.2.99",
            "record_number": 999,
            "event_id": "invalid",
            "evidence_hash": "0" * 64,
            "evidence_file": "wrong.json",
            "username": "fake",
            "outcome": "success",
            "event_type": "FAKE_EVENT",
            "timestamp": "2026-12-19T12:00:00+00:00",
            "source": "wazuh"
        }

        for field, value in mutations.items():

            with self.subTest(field=field):

                modified = dict(event)
                modified[field] = value

                self.assertFalse(
                    em.verify_external_record(
                        modified, metadata
                    )
                )


    def test_external_mapping_idempotence(self):

        metadata, event, _ = self.prepare_external_incident()

        self.assertTrue(
            em.register_external_event(event, metadata)
        )

        self.assertFalse(
            em.register_external_event(event, metadata)
        )

        mapping = em.get_external_event_mapping(
            event["event_id"]
        )

        self.assertEqual(
            mapping["evidence_id"],
            metadata["evidence_id"]
        )

        self.assertEqual(
            mapping["record_number"], 1
        )

        self.assertEqual(
            mapping["evidence_hash"],
            metadata["evidence_hash"]
        )


    def test_external_incident_verification(self):

        metadata, event, incident = (
            self.prepare_external_incident()
        )

        em.register_external_event(event, metadata)

        self.assertTrue(
            em.verify_external_incident(
                incident, metadata
            )
        )

        modified = dict(incident)
        modified["evidence_ids"] = []

        self.assertFalse(
            em.verify_external_incident(
                modified, metadata
            )
        )

        modified = dict(incident)
        modified["timeline"] = []

        self.assertFalse(
            em.verify_external_incident(
                modified, metadata
            )
        )


    def test_external_report_requires_verified_link(self):

        import evidence_report as er

        metadata, _, incident = (
            self.prepare_external_incident()
        )

        with self.assertRaisesRegex(
            ValueError, "No verified incidents"
        ):

            er.generate_report(
                metadata["evidence_id"],
                incidents=[incident]
            )


    def test_external_report_end_to_end(self):

        import evidence_report as er

        metadata, event, incident = (
            self.prepare_external_incident()
        )

        folder = self.link_external_incident(
            metadata, event, incident
        )

        self.assertTrue(
            em.has_verified_mapping(incident)
        )

        report = er.generate_report(
            metadata["evidence_id"],
            incidents=[incident]
        )

        self.assertEqual(
            report["total_incidents"], 1
        )

        self.assertEqual(
            report["evidence_source"], "suricata"
        )

        self.assertEqual(
            report["evidence_sha256"],
            metadata["evidence_hash"]
        )

        self.assertTrue(
            report["integrity_verified"]
        )

        self.assertTrue(
            report["custody_integrity_verified"]
        )

        attribution = report["incidents"][0][
            "event_attribution"
        ][0]

        self.assertEqual(
            attribution["event_id"], event["event_id"]
        )

        self.assertEqual(
            attribution["record_number"], 1
        )

        self.assertEqual(
            attribution["evidence_id"],
            metadata["evidence_id"]
        )

        report_id = report["report_id"]

        saved = folder / f"report_{report_id}.json"

        self.assertEqual(
            json.loads(saved.read_text(encoding="utf-8")),
            report
        )

        digest = hashlib.sha256(
            saved.read_bytes()
        ).hexdigest()

        self.assertTrue(any(
            record["action"] == "REPORT_GENERATED"
            and record["details"]["report_hash"] == digest
            and record["details"]["report_id"] == report_id
            for record in coc.load_custody(folder)
        ))

        result = ia.review_report(
            metadata["evidence_id"],
            report_id,
            "APPROVED",
            "Verified external evidence."
        )

        self.assertEqual(
            result["status"], "APPROVED"
        )

        self.assertTrue(
            coc.verify_custody_chain(folder)
        )


    def test_external_report_rejects_tampering(self):

        import evidence_report as er

        metadata, event, incident = (
            self.prepare_external_incident()
        )

        self.link_external_incident(
            metadata, event, incident
        )

        saved = fe.get_evidence_path(metadata)

        saved.write_bytes(
            saved.read_bytes() + b"tampered"
        )

        self.assertFalse(
            em.has_verified_mapping(incident)
        )

        with self.assertRaises(ValueError):

            er.generate_report(
                metadata["evidence_id"],
                incidents=[incident]
            )


    def test_report_custody_registration_failure(self):

        import evidence_report as er

        metadata, event, incident = (
            self.prepare_external_incident()
        )

        folder = self.link_external_incident(
            metadata, event, incident
        )

        with patch.object(
            er,
            "record_custody",
            side_effect=OSError("Simulated custody failure")
        ):

            with self.assertRaisesRegex(
                RuntimeError, "custody registration failed"
            ):

                er.generate_report(
                    metadata["evidence_id"],
                    incidents=[incident]
                )

        reports = list(folder.glob("report_*.json"))

        self.assertEqual(len(reports), 1)

        report = json.loads(
            reports[0].read_text(encoding="utf-8")
        )

        self.assertFalse(any(
            record["action"] == "REPORT_GENERATED"
            for record in coc.load_custody(folder)
        ))

        with self.assertRaises((ValueError, RuntimeError)):

            ia.review_report(
                metadata["evidence_id"],
                report["report_id"],
                "APPROVED",
                "Attempted approval."
            )

        self.assertTrue(
            coc.verify_custody_chain(folder)
        )




if __name__ == "__main__":
    unittest.main(verbosity=2)
