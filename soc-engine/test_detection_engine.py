
import unittest
import tempfile
import pandas as pd

from pathlib import Path
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import event_storage
import detection_engine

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
        "event_type": "LOGIN_FAILED",
        "username": "test_user",
        "source_ip": "192.0.2.10",
        "outcome": "failure"
    }

    event.update(changes)

    return event


class TestDetectionEngine(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()

        self.db_path = (
            Path(self.temp_dir.name)
            / "test_soc.db"
        )

        self.storage_patch = patch.object(
            event_storage,
            "DB_PATH",
            self.db_path
        )

        self.detection_patch = patch.object(
            detection_engine,
            "DB_PATH",
            self.db_path
        )

        self.storage_patch.start()
        self.detection_patch.start()

        self.addCleanup(self.temp_dir.cleanup)
        self.addCleanup(self.storage_patch.stop)
        self.addCleanup(self.detection_patch.stop)

    def detect(self, events):

        df = process_logs(
            pd.DataFrame(events)
        )

        event_storage.store_events(df)

        return detection_engine.detect_threats()

    def test_normal_brute_force(self):

        events = [
            make_event(i)
            for i in range(1, 6)
        ]

        alerts = self.detect(events)

        self.assertEqual(len(alerts), 1)

        self.assertEqual(
            alerts[0]["rule_id"],
            "DET-001"
        )

        self.assertEqual(
            alerts[0]["event_count"],
            5
        )

        self.assertEqual(
            alerts[0]["evidence_ids"],
            [
                f"test-{i:03d}"
                for i in range(1, 6)
            ]
        )

    def test_below_threshold(self):

        alerts = self.detect([
            make_event(i)
            for i in range(1, 5)
        ])

        self.assertEqual(alerts, [])

    def test_missing_source_ip(self):

        alerts = self.detect([
            make_event(
                i,
                source="wazuh",
                source_ip=None
            )
            for i in range(1, 6)
        ])

        self.assertEqual(alerts, [])

    def test_missing_username(self):

        alerts = self.detect([
            make_event(
                i,
                username=None
            )
            for i in range(1, 6)
        ])

        self.assertEqual(alerts, [])

    def test_both_identifiers_missing(self):

        alerts = self.detect([
            make_event(
                i,
                source="wazuh",
                username=None,
                source_ip=None
            )
            for i in range(1, 6)
        ])

        self.assertEqual(alerts, [])

    def test_blank_source_ip(self):

        alerts = self.detect([
            make_event(
                i,
                source_ip="   "
            )
            for i in range(1, 6)
        ])

        self.assertEqual(alerts, [])

    def test_unknown_failure_outcome(self):

        alerts = self.detect([
            make_event(
                i,
                outcome="unknown"
            )
            for i in range(1, 6)
        ])

        self.assertEqual(alerts, [])

    def test_different_source_ips(self):

        alerts = self.detect([
            make_event(
                i,
                source_ip=f"192.0.2.{i}"
            )
            for i in range(1, 6)
        ])

        self.assertEqual(alerts, [])

    def test_different_usernames(self):

        alerts = self.detect([
            make_event(
                i,
                username=f"user-{i}"
            )
            for i in range(1, 6)
        ])

        self.assertEqual(alerts, [])

    def test_different_sources(self):

        events = [
            make_event(
                i,
                source="web_app"
                if i <= 3 else "wazuh"
            )
            for i in range(1, 6)
        ]

        alerts = self.detect(events)

        self.assertEqual(alerts, [])

    def test_outside_time_window(self):

        events = [
            make_event(i)
            for i in range(1, 5)
        ]

        events.append(
            make_event(
                5,
                timestamp="2026-12-21T10:10:00Z"
            )
        )

        alerts = self.detect(events)

        self.assertEqual(alerts, [])

    def test_success_after_brute_force(self):

        events = [
            make_event(i)
            for i in range(1, 6)
        ]

        events.append(
            make_event(
                6,
                event_type="LOGIN_SUCCESS",
                outcome="success"
            )
        )

        alerts = self.detect(events)

        self.assertEqual(
            [alert["rule_id"] for alert in alerts],
            ["DET-001", "DET-004"]
        )

        self.assertEqual(
            alerts[1]["event_count"],
            6
        )

        self.assertEqual(
            alerts[1]["evidence_ids"],
            [
                f"test-{i:03d}"
                for i in range(1, 7)
            ]
        )

    def test_success_with_missing_ip(self):

        events = [
            make_event(i)
            for i in range(1, 6)
        ]

        events.append(
            make_event(
                6,
                event_type="LOGIN_SUCCESS",
                outcome="success",
                source_ip=None
            )
        )

        alerts = self.detect(events)

        self.assertEqual(
            [alert["rule_id"] for alert in alerts],
            ["DET-001"]
        )

    def test_unknown_success_outcome(self):

        events = [
            make_event(i)
            for i in range(1, 6)
        ]

        events.append(
            make_event(
                6,
                event_type="LOGIN_SUCCESS",
                outcome="unknown"
            )
        )

        alerts = self.detect(events)

        self.assertEqual(
            [alert["rule_id"] for alert in alerts],
            ["DET-001"]
        )

    def test_unauthorized_access_missing_ip(self):

        alerts = self.detect([
            make_event(
                1,
                event_type="ACCESS_DENIED",
                source_ip=None,
                username=None,
                outcome="blocked"
            )
        ])

        self.assertEqual(len(alerts), 1)

        self.assertEqual(
            alerts[0]["rule_id"],
            "DET-002"
        )

        self.assertIsNone(
            alerts[0]["source_ip"]
        )

    def test_csrf_missing_identifiers(self):

        alerts = self.detect([
            make_event(
                1,
                event_type="CSRF_REJECTED",
                source_ip=None,
                username=None,
                outcome="blocked"
            )
        ])

        self.assertEqual(len(alerts), 1)

        self.assertEqual(
            alerts[0]["rule_id"],
            "DET-003"
        )

        self.assertIsNone(
            alerts[0]["username"]
        )


if __name__ == "__main__":

    unittest.main(verbosity=2)
