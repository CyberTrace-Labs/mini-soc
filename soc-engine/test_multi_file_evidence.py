import hashlib
import json
import tempfile
import unittest

from contextlib import ExitStack, redirect_stdout
from io import StringIO
from datetime import timezone
from pathlib import Path
from unittest.mock import patch

import pandas as pd

import forensics_engine as fe
import evidence_mapping as em
import chain_of_custody as coc

from log_processor import process_logs


class MultiFileEvidenceTests(unittest.TestCase):

    def setUp(self):

        from external_normalizer import normalize_evidence_file

        self.normalize = normalize_evidence_file

        self.stack = ExitStack()
        self.addCleanup(self.stack.close)

        self.stack.enter_context(
            redirect_stdout(StringIO())
        )

        self.root = Path(
            self.stack.enter_context(
                tempfile.TemporaryDirectory()
            )
        )

        self.evidence_dir = self.root / "evidence"
        self.raw_dir = self.root / "raw"

        self.evidence_dir.mkdir()
        self.raw_dir.mkdir()

        self.stack.enter_context(
            patch.object(fe, "BASE_DIR", self.root)
        )

        for module in (fe, em, coc):
            self.stack.enter_context(
                patch.object(
                    module,
                    "EVIDENCE_DIR",
                    self.evidence_dir
                )
            )

        self.stack.enter_context(
            patch.object(
                em,
                "MAPPING_DB",
                self.root / "mapping.db"
            )
        )

        self.metadata = []
        events = []

        for index in range(2):

            content = (
                json.dumps({
                    "timestamp":
                        f"2026-12-19T10:0{index}:00.000000+0000",
                    "event_type": "alert",
                    "src_ip": "192.0.2.10"
                }) + "\n"
            ).encode()

            metadata, records = self.acquire(
                "suricata",
                f"suricata_{index}.json",
                content
            )

            self.metadata.append(metadata)
            events.extend(records)

        metadata, records = self.acquire(
            "ufw",
            "ufw_test.log",
            b"Dec 19 10:02:00 [UFW BLOCK] SRC=192.0.2.10\n"
        )

        self.metadata.append(metadata)
        events.extend(records)

        processed = process_logs(
            pd.DataFrame([
                {
                    field: event[field]
                    for field in em.EVENT_FIELDS
                }
                for event in events
            ])
        )

        timeline = [
            em.normalize_event(row)
            for _, row in processed.iterrows()
        ]

        self.incident = {
            "incident_id": "multi-file-test",
            "source": "suricata",
            "severity": "HIGH",
            "timeline": timeline,
            "evidence_ids": [
                event["event_id"]
                for event in timeline
            ]
        }

    def acquire(self, source, filename, content):

        path = self.raw_dir / filename
        path.write_bytes(content)

        digest = hashlib.sha256(content).hexdigest()

        metadata = fe.collect_evidence(
            source=source,
            source_path=path,
            expected_hash=digest
        )

        coc.initialize_custody(metadata)

        if source == "ufw":
            from external_normalizer import VERIFIED_UFW_CONTEXT

            # Synthetic fixture context, scoped to this test only.
            self.stack.enter_context(
                patch.dict(
                    VERIFIED_UFW_CONTEXT,
                    {
                        digest: {
                            "year": 2026,
                            "timezone": timezone.utc
                        }
                    }
                )
            )

        events = self.normalize(path, source)

        for event in events:
            em.register_external_event(event, metadata)

        return metadata, events

    def link(self):
        return em.link_incident_to_evidence_set(
            self.incident
        )

    def verified(self):
        return em.has_verified_evidence_set(
            self.incident
        )

    def custody_links(self, metadata):

        folder = (
            self.evidence_dir / metadata["evidence_id"]
        )

        return [
            record
            for record in coc.load_custody(folder)
            if record["action"]
            == "INCIDENT_EVIDENCE_SET_LINKED"
        ]

    def test_unverified_ufw_context_rejected(self):

        from external_normalizer import VERIFIED_UFW_CONTEXT

        content = (
            b"Dec 19 10:03:00 [UFW BLOCK] SRC=192.0.2.20\n"
        )

        path = self.raw_dir / "unverified_ufw.log"
        path.write_bytes(content)

        digest = hashlib.sha256(content).hexdigest()

        self.assertNotIn(digest, VERIFIED_UFW_CONTEXT)

        metadata = fe.collect_evidence(
            source="ufw",
            source_path=path,
            expected_hash=digest
        )

        coc.initialize_custody(metadata)

        events = self.normalize(path, "ufw")

        self.assertEqual(len(events), 1)

        self.assertEqual(
            events[0]["timestamp_status"],
            "year_timezone_unconfirmed"
        )

        with self.assertRaisesRegex(
            RuntimeError,
            "External raw record verification failed"
        ):
            em.register_external_event(events[0], metadata)

        self.assertIsNone(
            em.get_external_event_mapping(
                events[0]["event_id"]
            )
        )

    def test_01_automatic_resolution(self):

        resolved = em.resolve_external_evidence_set(
            self.incident
        )

        self.assertEqual(len(resolved), 3)

        self.assertEqual(
            {item["evidence_id"] for item in resolved},
            {item["evidence_id"] for item in self.metadata}
        )

    def test_02_manifest_determinism(self):

        first = em.build_evidence_set_details(
            self.incident,
            self.metadata
        )

        second = em.build_evidence_set_details(
            self.incident,
            list(reversed(self.metadata))
        )

        self.assertEqual(first, second)
        self.assertEqual(len(first[1]), 64)

    def test_03_unlinked_incident_rejected(self):

        self.assertFalse(self.verified())

    def test_04_complete_linking(self):

        result = self.link()

        self.assertTrue(
            result["evidence_link_verified"]
        )

        self.assertEqual(result["evidence_count"], 3)
        self.assertTrue(self.verified())

    def test_05_database_links(self):

        self.link()

        links = em.get_incident_evidence(
            self.incident["incident_id"]
        )

        self.assertEqual(len(links), 3)

    def test_06_custody_for_every_file(self):

        result = self.link()

        for metadata in self.metadata:

            records = self.custody_links(metadata)

            self.assertEqual(len(records), 1)

            self.assertEqual(
                records[0]["details"]["evidence_set_hash"],
                result["evidence_set_hash"]
            )

            self.assertTrue(
                coc.verify_custody_chain(
                    self.evidence_dir
                    / metadata["evidence_id"]
                )
            )

    def test_07_exact_event_attribution(self):

        result = self.link()

        attributed_ids = []

        for item in result["attribution"]:

            for event in item["events"]:

                mapping = em.get_external_event_mapping(
                    event["event_id"]
                )

                self.assertEqual(
                    mapping["evidence_id"],
                    item["evidence_id"]
                )

                self.assertEqual(
                    mapping["record_number"],
                    event["record_number"]
                )

                attributed_ids.append(event["event_id"])

        self.assertCountEqual(
            attributed_ids,
            self.incident["evidence_ids"]
        )

    def test_08_idempotent_linking(self):

        first = self.link()
        second = self.link()

        self.assertEqual(first, second)

        for metadata in self.metadata:
            self.assertEqual(
                len(self.custody_links(metadata)), 1
            )

        self.assertEqual(
            len(em.get_incident_evidence(
                self.incident["incident_id"]
            )),
            3
        )

    def test_09_missing_event_mapping(self):

        with patch.object(
            em,
            "get_external_event_mapping",
            return_value=None
        ):

            with self.assertRaises(RuntimeError):
                self.link()

            self.assertFalse(self.verified())

    def test_10_tampered_evidence(self):

        self.link()

        path = fe.get_evidence_path(self.metadata[1])

        path.write_bytes(
            path.read_bytes() + b"TAMPERED"
        )

        self.assertFalse(self.verified())

        with self.assertRaises(RuntimeError):
            self.link()

    def test_11_missing_evidence(self):

        self.link()

        fe.get_evidence_path(
            self.metadata[0]
        ).unlink()

        self.assertFalse(self.verified())

    def test_12_modified_incident(self):

        self.link()

        self.incident["timeline"][0]["source_ip"] = (
            "192.0.2.99"
        )

        self.assertFalse(self.verified())

    def test_13_invalid_custody(self):

        self.link()

        path = (
            self.evidence_dir
            / self.metadata[2]["evidence_id"]
            / "custody.jsonl"
        )

        path.write_bytes(
            path.read_bytes() + b"{}\n"
        )

        self.assertFalse(self.verified())

    def test_14_partial_custody_failure_and_retry(self):

        original = coc._record_custody_unlocked

        calls = 0

        def simulated_failure(*args, **kwargs):

            nonlocal calls
            calls += 1

            if calls == 2:
                raise OSError("Simulated custody failure")

            return original(*args, **kwargs)

        with patch.object(
            coc,
            "_record_custody_unlocked",
            side_effect=simulated_failure
        ):

            with self.assertRaises(OSError):
                self.link()

        self.assertFalse(self.verified())

        result = self.link()

        self.assertTrue(
            result["evidence_link_verified"]
        )

        self.assertTrue(self.verified())

        for metadata in self.metadata:
            self.assertEqual(
                len(self.custody_links(metadata)), 1
            )

    def test_15_missing_database_link(self):

        self.link()

        with em.closing(
            em.sqlite3.connect(em.MAPPING_DB)
        ) as conn, conn:

            conn.execute(
                """
                DELETE FROM evidence_links
                WHERE incident_id = ?
                AND evidence_id = ?
                """,
                (
                    self.incident["incident_id"],
                    self.metadata[0]["evidence_id"]
                )
            )

        self.assertFalse(self.verified())

    def test_16_conflicting_database_link(self):

        self.link()

        with em.closing(
            em.sqlite3.connect(em.MAPPING_DB)
        ) as conn, conn:

            conn.execute(
                """
                INSERT INTO evidence_links (
                    incident_id,
                    evidence_id,
                    fingerprint,
                    linked_at
                )
                VALUES (?, ?, ?, ?)
                """,
                (
                    self.incident["incident_id"],
                    "00000000-0000-0000-0000-000000000001",
                    em.incident_fingerprint(self.incident),
                    "2026-12-19T10:00:00+00:00"
                )
            )

        self.assertFalse(self.verified())

        with self.assertRaises(RuntimeError):
            self.link()




class MultiFileReportTests(unittest.TestCase):

    def setUp(self):

        import evidence_report as er
        import investigation_actions as ia

        self.fixture = MultiFileEvidenceTests(
            "test_04_complete_linking"
        )

        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()

        self.er = er
        self.ia = ia
        self.incident = self.fixture.incident
        self.metadata = self.fixture.metadata

        self.fixture.stack.enter_context(
            patch.object(
                er,
                "EVIDENCE_DIR",
                self.fixture.evidence_dir
            )
        )

        self.fixture.stack.enter_context(
            patch.object(
                ia,
                "EVIDENCE_DIR",
                self.fixture.evidence_dir
            )
        )

        self.fixture.stack.enter_context(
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

    def generate(self):

        self.fixture.link()

        report = self.er.generate_multi_file_report(
            self.incident
        )

        primary_id = report["evidence"]["evidence_id"]

        path = (
            self.fixture.evidence_dir
            / primary_id
            / f"report_{report['report_id']}.json"
        )

        digest = hashlib.sha256(
            path.read_bytes()
        ).hexdigest()

        return report, path, digest

    def review(self, report, decision="APPROVED"):

        return self.ia.review_report(
            report["evidence"]["evidence_id"],
            report["report_id"],
            decision,
            "Automated forensic validation"
        )

    def test_17_report_generation(self):

        report, path, digest = self.generate()

        self.assertTrue(path.is_file())

        self.assertEqual(
            report["evidence_scope"],
            "MULTI_FILE"
        )

        self.assertEqual(len(report["evidence_set"]), 3)

        self.assertEqual(
            report["report_status"],
            "PENDING_REVIEW"
        )

        self.assertTrue(
            em.verify_multi_file_report_registration(
                report, digest
            )
        )

    def test_18_unlinked_report_rejected(self):

        with self.assertRaises(RuntimeError):

            self.er.generate_multi_file_report(
                self.incident
            )

    def test_19_complete_attribution(self):

        report, _, _ = self.generate()

        attribution = (
            report["incidents"][0]["event_attribution"]
        )

        event_ids = [
            event["event_id"]
            for item in attribution
            for event in item["events"]
        ]

        self.assertCountEqual(
            event_ids,
            self.incident["evidence_ids"]
        )

    def test_20_approval(self):

        report, _, digest = self.generate()

        result = self.review(report)

        self.assertEqual(
            result["status"], "APPROVED"
        )

        review = self.ia.get_report_review(
            report["evidence"]["evidence_id"],
            report["report_id"],
            digest
        )

        self.assertEqual(
            review["status"], "APPROVED"
        )

    def test_21_rejection(self):

        report, _, _ = self.generate()

        result = self.review(report, "REJECTED")

        self.assertEqual(
            result["status"], "REJECTED"
        )

    def test_22_duplicate_review_rejected(self):

        report, _, _ = self.generate()

        self.review(report)

        with self.assertRaises(RuntimeError):
            self.review(report)

    def test_23_secondary_evidence_tampering(self):

        report, _, digest = self.generate()

        secondary = report["evidence_set"][1]

        path = fe.get_evidence_path(secondary)

        path.write_bytes(
            path.read_bytes() + b"TAMPERED"
        )

        self.assertFalse(
            em.verify_multi_file_report_registration(
                report, digest
            )
        )

        with self.assertRaises(RuntimeError):
            self.review(report)

    def test_24_secondary_evidence_missing(self):

        report, _, digest = self.generate()

        secondary = report["evidence_set"][1]

        fe.get_evidence_path(secondary).unlink()

        self.assertFalse(
            em.verify_multi_file_report_registration(
                report, digest
            )
        )

        with self.assertRaises(RuntimeError):
            self.review(report)

    def test_25_report_tampering(self):

        report, path, _ = self.generate()

        modified = json.loads(
            path.read_text(encoding="utf-8")
        )

        modified["generated_by"] = "modified_actor"

        path.write_text(
            json.dumps(modified),
            encoding="utf-8"
        )

        with self.assertRaises(RuntimeError):
            self.review(report)

    def test_26_missing_report_custody_reference(self):

        original = self.er.record_custody

        def omit_reference(
            folder, actor, action, details
        ):

            if action == "REPORT_EVIDENCE_REFERENCED":
                return None

            return original(
                folder, actor, action, details
            )

        with patch.object(
            self.er,
            "record_custody",
            side_effect=omit_reference
        ):

            report, _, digest = self.generate()

        self.assertFalse(
            em.verify_multi_file_report_registration(
                report, digest
            )
        )

        with self.assertRaises(RuntimeError):
            self.review(report)



if __name__ == "__main__":
    unittest.main(verbosity=2)
