
import sqlite3

from pathlib import Path


DB_PATH = (
    Path(__file__).resolve().parent
    / "instance"
    / "soc.db"
)


def inspect_database():

    if not DB_PATH.is_file():
        raise FileNotFoundError(DB_PATH)

    conn = sqlite3.connect(
        DB_PATH.as_uri() + "?mode=ro",
        uri=True
    )

    try:

        print("\n=== CYBER TRACE: Database Inspection ===")

        print("\n--- SQLite Version ---")
        print(sqlite3.sqlite_version)

        print("\n--- Database Schema ---")

        objects = conn.execute("""
            SELECT type, name, tbl_name, sql
            FROM sqlite_master
            ORDER BY type, name
        """).fetchall()

        for obj in objects:
            print(obj)

        print("\n--- Events Table Columns ---")

        columns = conn.execute(
            "PRAGMA table_info(events)"
        ).fetchall()

        for column in columns:
            print(column)

        print("\n--- Events Table Indexes ---")

        indexes = conn.execute(
            "PRAGMA index_list(events)"
        ).fetchall()

        for index in indexes:
            print(index)

        print("\n--- Foreign Keys ---")

        tables = conn.execute("""
            SELECT name
            FROM sqlite_master
            WHERE type = 'table'
        """).fetchall()

        for (table,) in tables:

            foreign_keys = conn.execute(
                "SELECT * FROM pragma_foreign_key_list(?)",
                (table,)
            ).fetchall()

            print(table, foreign_keys)

        print("\n--- Database Statistics ---")

        total = conn.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

        unique = conn.execute("""
            SELECT COUNT(DISTINCT event_id)
            FROM events
        """).fetchone()[0]

        missing_ips = conn.execute("""
            SELECT COUNT(*)
            FROM events
            WHERE source_ip IS NULL
        """).fetchone()[0]

        print("Total Events:", total)
        print("Unique Event IDs:", unique)
        print("Missing Source IPs:", missing_ips)

        print("\n--- Integrity Check ---")

        print(
            conn.execute(
                "PRAGMA integrity_check"
            ).fetchall()
        )

        print("\nInspection Completed")

    finally:
        conn.close()


if __name__ == "__main__":

    inspect_database()
