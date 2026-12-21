
import sqlite3
import unittest
import tempfile
import pandas as pd

from pathlib import Path
from unittest.mock import patch

import event_storage

from log_processor import process_logs


def make_event(**changes):

    event = {
        "event_id": "test-001",
        "timestamp": "2026-12-21T10:00:00Z",
        "source": "web_app",
        "event_type": "LOGIN_FAILED",
        "username": "test_user",
        "source_ip": "192.0.2.10",
        "outcome": "failure"
    }

    event.update(changes)

    return event


class TestEventStorage(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()

        self.db_path = (
            Path(self.temp_dir.name)
            / "test_soc.db"
        )

        self.db_patch = patch.object(
            event_storage,
            "DB_PATH",
            self.db_path
        )

        self.db_patch.start()

        self.addCleanup(self.temp_dir.cleanup)
        self.addCleanup(self.db_patch.stop)

    def store(self, events):

        df = process_logs(
            pd.DataFrame(events)
        )

        event_storage.store_events(df)

    def query(self, sql, parameters=()):

        conn = sqlite3.connect(self.db_path)

        try:

            return conn.execute(
                sql,
                parameters
            ).fetchall()

        finally:

            conn.close()

    def test_existing_web_event(self):

        self.store([make_event()])

        result = self.query("""
            SELECT username, source_ip, outcome
            FROM events
        """)

        self.assertEqual(result, [
            ("test_user", "192.0.2.10", "failure")
        ])

    def test_missing_source_ip(self):

        self.store([
            make_event(
                source="wazuh",
                source_ip=None
            )
        ])

        result = self.query("""
            SELECT source_ip
            FROM events
            WHERE source_ip IS NULL
        """)

        self.assertEqual(result, [(None,)])

    def test_missing_username(self):

        self.store([
            make_event(
                source="suricata",
                username=None
            )
        ])

        result = self.query("""
            SELECT username
            FROM events
            WHERE username IS NULL
        """)

        self.assertEqual(result, [(None,)])

    def test_both_values_missing(self):

        self.store([
            make_event(
                source="wazuh",
                username=None,
                source_ip=None
            )
        ])

        result = self.query("""
            SELECT username, source_ip
            FROM events
        """)

        self.assertEqual(
            result,
            [(None, None)]
        )

    def test_unknown_outcome(self):

        self.store([
            make_event(
                source="ufw",
                outcome="unknown"
            )
        ])

        result = self.query("""
            SELECT outcome FROM events
        """)

        self.assertEqual(
            result,
            [("unknown",)]
        )

    def test_pandas_missing_conversion(self):

        missing_values = [
            None,
            pd.NA,
            float("nan"),
            pd.NaT
        ]

        for value in missing_values:

            with self.subTest(value=value):

                self.assertIsNone(
                    event_storage.to_sql_value(value)
                )

        self.assertEqual(
            event_storage.to_sql_value("unknown"),
            "unknown"
        )

    def test_duplicate_prevention(self):

        event = make_event(
            source_ip=None
        )

        self.store([event])
        self.store([event])

        result = self.query("""
            SELECT COUNT(*) FROM events
        """)

        self.assertEqual(result, [(1,)])

    def test_existing_event_preserved(self):

        original = make_event()

        self.store([original])

        changed = make_event(
            username=None,
            source_ip=None,
            outcome="unknown"
        )

        self.store([changed])

        result = self.query("""
            SELECT username, source_ip, outcome
            FROM events
        """)

        self.assertEqual(result, [
            ("test_user", "192.0.2.10", "failure")
        ])

    def test_multiple_sources(self):

        events = [
            make_event(
                event_id="test-001"
            ),
            make_event(
                event_id="test-002",
                source="wazuh",
                source_ip=None
            ),
            make_event(
                event_id="test-003",
                source="suricata",
                username=None,
                outcome="unknown"
            ),
            make_event(
                event_id="test-004",
                source="ufw",
                username=None,
                outcome="blocked"
            )
        ]

        self.store(events)

        result = self.query("""
            SELECT COUNT(*),
                   COUNT(DISTINCT event_id),
                   COUNT(DISTINCT source)
            FROM events
        """)

        self.assertEqual(
            result,
            [(4, 4, 4)]
        )

    def test_new_database_schema(self):

        self.store([make_event()])

        columns = self.query(
            "PRAGMA table_info(events)"
        )

        source_ip = next(
            column for column in columns
            if column[1] == "source_ip"
        )

        self.assertEqual(source_ip[3], 0)

    def test_old_schema_requires_migration(self):

        conn = sqlite3.connect(self.db_path)

        try:

            conn.execute("""
                CREATE TABLE events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    source TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    username TEXT,
                    source_ip TEXT NOT NULL,
                    outcome TEXT NOT NULL
                )
            """)

            conn.commit()

        finally:

            conn.close()

        with self.assertRaisesRegex(
            RuntimeError,
            "Database migration required"
        ):

            self.store([make_event()])

        result = self.query("""
            SELECT COUNT(*) FROM events
        """)

        self.assertEqual(result, [(0,)])

    def test_transaction_rollback(self):

        self.store([make_event()])

        df = process_logs(pd.DataFrame([
            make_event(event_id="test-002"),
            make_event(event_id="test-003")
        ]))

        df.loc[
            df["event_id"] == "test-003",
            "source"
        ] = pd.NA

        with self.assertRaises(
            sqlite3.IntegrityError
        ):

            event_storage.store_events(df)

        result = self.query("""
            SELECT event_id FROM events
            ORDER BY event_id
        """)

        self.assertEqual(
            result,
            [("test-001",)]
        )

    def test_database_integrity(self):

        self.store([make_event()])

        result = self.query(
            "PRAGMA integrity_check"
        )

        self.assertEqual(
            result,
            [("ok",)]
        )


if __name__ == "__main__":

    unittest.main(verbosity=2)
