
import unittest
import pandas as pd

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


class TestLogProcessor(unittest.TestCase):

    def test_existing_web_event(self):

        result = process_logs(
            pd.DataFrame([make_event()])
        )

        self.assertEqual(len(result), 1)
        self.assertEqual(
            result.iloc[0]["source_ip"],
            "192.0.2.10"
        )
        self.assertEqual(
            result.iloc[0]["outcome"],
            "failure"
        )

    def test_missing_source_ip(self):

        result = process_logs(pd.DataFrame([
            make_event(
                source="wazuh",
                source_ip=None
            )
        ]))

        self.assertEqual(len(result), 1)
        self.assertTrue(
            pd.isna(result.iloc[0]["source_ip"])
        )

    def test_missing_username(self):

        result = process_logs(pd.DataFrame([
            make_event(
                source="suricata",
                username=None
            )
        ]))

        self.assertEqual(len(result), 1)
        self.assertTrue(
            pd.isna(result.iloc[0]["username"])
        )

    def test_unknown_outcome(self):

        result = process_logs(pd.DataFrame([
            make_event(
                source="ufw",
                outcome="unknown"
            )
        ]))

        self.assertEqual(len(result), 1)
        self.assertEqual(
            result.iloc[0]["outcome"],
            "unknown"
        )

    def test_missing_outcome(self):

        result = process_logs(pd.DataFrame([
            make_event(outcome=None)
        ]))

        self.assertEqual(len(result), 1)
        self.assertEqual(
            result.iloc[0]["outcome"],
            "unknown"
        )

    def test_blank_values(self):

        result = process_logs(pd.DataFrame([
            make_event(
                source_ip="   ",
                username="",
                outcome=""
            )
        ]))

        self.assertEqual(len(result), 1)
        self.assertTrue(
            pd.isna(result.iloc[0]["source_ip"])
        )
        self.assertTrue(
            pd.isna(result.iloc[0]["username"])
        )
        self.assertEqual(
            result.iloc[0]["outcome"],
            "unknown"
        )

    def test_missing_required_column(self):

        df = pd.DataFrame([make_event()])
        df = df.drop(columns=["source_ip"])

        with self.assertRaisesRegex(
            ValueError,
            "Missing column: source_ip"
        ):
            process_logs(df)

    def test_invalid_outcome(self):

        result = process_logs(pd.DataFrame([
            make_event(outcome="invalid")
        ]))

        self.assertEqual(len(result), 0)

    def test_exact_duplicates(self):

        event = make_event(
            source_ip=None,
            outcome="unknown"
        )

        result = process_logs(
            pd.DataFrame([event, event.copy()])
        )

        self.assertEqual(len(result), 1)

    def test_conflicting_event_ids(self):

        first = make_event(outcome="failure")
        second = make_event(outcome="success")

        with self.assertRaisesRegex(
            ValueError,
            "Conflicting event IDs detected"
        ):
            process_logs(
                pd.DataFrame([first, second])
            )

    def test_original_data_unchanged(self):

        original = pd.DataFrame([
            make_event(
                source_ip=None,
                username=None,
                outcome=None
            )
        ])

        before = original.copy(deep=True)

        process_logs(original)

        pd.testing.assert_frame_equal(
            original,
            before
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
