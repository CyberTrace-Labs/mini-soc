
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


def to_sql_value(value):

    if pd.isna(value):
        return None

    return value


def store_events(df):

    DB_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    conn = sqlite3.connect(
        DB_PATH,
        timeout=10
    )

    try:

        # Create a compatible database schema
        conn.execute("""
            CREATE TABLE IF NOT EXISTS events (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                event_type TEXT NOT NULL,
                username TEXT,
                source_ip TEXT,
                outcome TEXT NOT NULL
            )
        """)

        # Verify database compatibility
        columns = conn.execute(
            "PRAGMA table_info(events)"
        ).fetchall()

        source_ip_column = next(
            (
                column for column in columns
                if column[1] == "source_ip"
            ),
            None
        )

        if source_ip_column is None:

            raise RuntimeError(
                "Database source_ip column is missing"
            )

        if source_ip_column[3] == 1:

            raise RuntimeError(
                "Database migration required. "
                "Run backup_database.py and "
                "migrate_database.py first."
            )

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
                to_sql_value(event["event_id"]),
                event["timestamp"].isoformat(),
                to_sql_value(event["source"]),
                to_sql_value(event["event_type"]),
                to_sql_value(event["username"]),
                to_sql_value(event["source_ip"]),
                to_sql_value(event["outcome"])
            ))

        inserted = conn.total_changes - before

        conn.commit()

        total = conn.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

        print("\n=== CYBER TRACE: Event Storage ===")
        print("New Events Stored:", inserted)
        print("Total Stored Events:", total)

    except Exception:

        conn.rollback()

        raise

    finally:

        conn.close()


if __name__ == "__main__":

    raw_logs = load_logs()

    clean_logs = process_logs(raw_logs)

    store_events(clean_logs)
