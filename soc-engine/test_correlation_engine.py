
import unittest
import tempfile
import pandas as pd
import uuid

from pathlib import Path
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import event_storage
import detection_engine
import correlation_engine

from log_processor import process_logs


def make_event(number, **changes):

    timestamp = datetime(
        2026, 12, 21, 10, 0, 0,
        tzinfo=timezone.utc
    ) + timedelta(seconds=number * 10)

    event = {
        "event_id": f"test-{number:03d}",
        "timestamp": timestamp.isoformat(),
        "source": "web_app",
        "event_type": "ACCESS_DENIED",
        "username": "test_user",
        "source_ip": "192.0.2.10",
        "outcome": "blocked"
    }

    event.update(changes)

    return event


class TestCorrelationEngine(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()

        self.db_path = (
            Path(self.temp_dir.name)
            / "test_soc.db"
        )

        self.addCleanup(self.temp_dir.cleanup)

        for module in [
            event_storage,
            detection_engine,
            correlation_engine
        ]:

            db_patch = patch.object(
                module,
                "DB_PATH",
                self.db_path
            )

            db_patch.start()

            self.addCleanup(db_patch.stop)

    def correlate(self, events):

        df = process_logs(
            pd.DataFrame(events)
        )

        event_storage.store_events(df)

        return correlation_engine.correlate_alerts()

    def test_matching_identifiers(self):

        incidents = self.correlate([
            make_event(1),
            make_event(
                2,
                event_type="CSRF_REJECTED"
            )
        ])

        self.assertEqual(len(incidents), 1)

        self.assertEqual(
            incidents[0]["alert_count"],
            2
        )

        self.assertEqual(
            incidents[0]["evidence_count"],
            2
        )

    def test_missing_source_ip(self):

        incidents = self.correlate([
            make_event(
                1,
                source_ip=None
            ),
            make_event(
                2,
                source_ip=None,
                event_type="CSRF_REJECTED"
            )
        ])

        self.assertEqual(len(incidents), 2)

        for incident in incidents:

            self.assertIsNone(
                incident["source_ip"]
            )

            self.assertEqual(
                incident["alert_count"],
                1
            )

    def test_missing_username(self):

        incidents = self.correlate([
            make_event(1, username=None),
            make_event(2, username=None)
        ])

        self.assertEqual(len(incidents), 2)

    def test_both_identifiers_missing(self):

        incidents = self.correlate([
            make_event(
                i,
                source="wazuh",
                source_ip=None,
                username=None
            )
            for i in range(1, 4)
        ])

        self.assertEqual(len(incidents), 3)

    def test_blank_source_ip(self):

        incidents = self.correlate([
            make_event(1, source_ip="   "),
            make_event(2, source_ip="   ")
        ])

        self.assertEqual(len(incidents), 2)

    def test_known_and_missing_ip(self):

        incidents = self.correlate([
            make_event(1),
            make_event(2, source_ip=None)
        ])

        self.assertEqual(len(incidents), 2)

    def test_different_source_ips(self):

        incidents = self.correlate([
            make_event(1),
            make_event(
                2,
                source_ip="192.0.2.20"
            )
        ])

        self.assertEqual(len(incidents), 2)

    def test_different_usernames(self):

        incidents = self.correlate([
            make_event(1),
            make_event(
                2,
                username="another_user"
            )
        ])

        self.assertEqual(len(incidents), 2)

    def test_different_sources(self):

        incidents = self.correlate([
            make_event(1),
            make_event(
                2,
                source="wazuh"
            )
        ])

        self.assertEqual(len(incidents), 2)

    def test_outside_correlation_window(self):

        incidents = self.correlate([
            make_event(1),
            make_event(
                2,
                timestamp="2026-12-21T10:20:00Z"
            )
        ])

        self.assertEqual(len(incidents), 2)

    def test_correlation_window_boundary(self):

        incidents = self.correlate([
            make_event(1),
            make_event(
                2,
                timestamp="2026-12-21T10:10:10Z"
            )
        ])

        self.assertEqual(len(incidents), 1)

    def test_brute_force_and_success(self):

        events = [
            make_event(
                i,
                event_type="LOGIN_FAILED",
                outcome="failure"
            )
            for i in range(1, 6)
        ]

        events.append(
            make_event(
                6,
                event_type="LOGIN_SUCCESS",
                outcome="success"
            )
        )

        incidents = self.correlate(events)

        self.assertEqual(len(incidents), 1)

        incident = incidents[0]

        self.assertEqual(
            incident["alert_count"],
            2
        )

        self.assertEqual(
            incident["evidence_count"],
            6
        )

        self.assertEqual(
            incident["severity"],
            "HIGH"
        )

        self.assertEqual(
            [
                alert["rule_id"]
                for alert in incident["alerts"]
            ],
            ["DET-001", "DET-004"]
        )

    def test_evidence_deduplication(self):

        events = [
            make_event(
                i,
                event_type="LOGIN_FAILED",
                outcome="failure"
            )
            for i in range(1, 6)
        ]

        events.append(
            make_event(
                6,
                event_type="LOGIN_SUCCESS",
                outcome="success"
            )
        )

        incident = self.correlate(events)[0]

        evidence_ids = incident["evidence_ids"]

        self.assertEqual(
            len(evidence_ids),
            len(set(evidence_ids))
        )

        self.assertEqual(
            evidence_ids,
            [
                f"test-{i:03d}"
                for i in range(1, 7)
            ]
        )

    def test_timeline_order(self):

        incidents = self.correlate([
            make_event(3),
            make_event(1),
            make_event(2)
        ])

        incident = incidents[0]

        timeline = incident["timeline"]

        self.assertEqual(
            [
                event["event_id"]
                for event in timeline
            ],
            [
                "test-001",
                "test-002",
                "test-003"
            ]
        )

        self.assertEqual(
            incident["first_seen"],
            timeline[0]["timestamp"]
        )

        self.assertEqual(
            incident["last_seen"],
            timeline[-1]["timestamp"]
        )

    def test_highest_severity_preserved(self):

        events = [make_event(1)]

        events.extend([
            make_event(
                i,
                event_type="LOGIN_FAILED",
                outcome="failure"
            )
            for i in range(2, 7)
        ])

        incidents = self.correlate(events)

        self.assertEqual(len(incidents), 1)

        self.assertEqual(
            incidents[0]["severity"],
            "HIGH"
        )

    def test_incident_id_generation(self):

        incidents = self.correlate([
            make_event(1)
        ])

        expected_id = str(uuid.uuid5(
            uuid.NAMESPACE_URL,
            "DET-002:test-001"
        ))

        self.assertEqual(
            incidents[0]["incident_id"],
            expected_id
        )

    def test_incident_id_stability(self):

        first_run = self.correlate([
            make_event(1),
            make_event(2)
        ])

        second_run = (
            correlation_engine.correlate_alerts()
        )

        self.assertEqual(
            first_run,
            second_run
        )

    def test_independent_incident_ids(self):

        incidents = self.correlate([
            make_event(1, source_ip=None),
            make_event(2, source_ip=None)
        ])

        incident_ids = [
            incident["incident_id"]
            for incident in incidents
        ]

        self.assertEqual(
            len(set(incident_ids)),
            2
        )

    def test_missing_ip_evidence_preserved(self):

        incidents = self.correlate([
            make_event(
                1,
                source_ip=None,
                username=None
            )
        ])

        incident = incidents[0]

        self.assertEqual(
            incident["evidence_ids"],
            ["test-001"]
        )

        self.assertEqual(
            incident["evidence_count"],
            1
        )

        self.assertIsNone(
            incident["timeline"][0]["source_ip"]
        )

        self.assertIsNone(
            incident["timeline"][0]["username"]
        )

    def test_no_alerts(self):

        incidents = self.correlate([
            make_event(
                1,
                event_type="LOGIN_SUCCESS",
                outcome="success"
            )
        ])

        self.assertEqual(incidents, [])


if __name__ == "__main__":

    unittest.main(verbosity=2)
