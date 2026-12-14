
import sqlite3
import pandas as pd

from pathlib import Path
from log_ingestion import load_logs
from log_processor import process_logs


DB_PATH = (
    Path(__file__).resolve().parent
    / "instance"
    / "soc.db"
)


def store_events(df):

    DB_PATH.parent.mkdir(
        parents=True, exist_ok=True
    )

    conn = sqlite3.connect(DB_PATH)

    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS events (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                event_type TEXT NOT NULL,
                username TEXT,
                source_ip TEXT NOT NULL,
                outcome TEXT NOT NULL
            )
        """)

        before = conn.total_changes

        for _, event in df.iterrows():

            conn.execute("""
                INSERT INTO events (
                    event_id,
                    timestamp,
                    source,
                    event_type,
                    username,
                    source_ip,
                    outcome
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(event_id) DO NOTHING
            """, (
                event["event_id"],
                event["timestamp"].isoformat(),
                event["source"],
                event["event_type"],
                None if pd.isna(event["username"])
                else event["username"],
                event["source_ip"],
                event["outcome"]
            ))

        inserted = conn.total_changes - before

        conn.commit()

        total = conn.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

        print("\n=== CYBER TRACE: Event Storage ===")
        print("New Events Stored:", inserted)
        print("Total Stored Events:", total)

    finally:
        conn.close()


if __name__ == "__main__":

    raw_logs = load_logs()

    clean_logs = process_logs(raw_logs)

    store_events(clean_logs)
