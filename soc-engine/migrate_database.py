
import sqlite3
import hashlib

from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent

DB_PATH = BASE_DIR / "instance" / "soc.db"

BACKUP_DIR = BASE_DIR / "instance" / "backups"

EXPECTED_COLUMNS = [
    "event_id",
    "timestamp",
    "source",
    "event_type",
    "username",
    "source_ip",
    "outcome"
]


def calculate_hash(file_path):

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:

        for chunk in iter(
            lambda: file.read(65536), b""
        ):
            sha256.update(chunk)

    return sha256.hexdigest()


def verify_backup(original_rows):

    backups = sorted(
        BACKUP_DIR.glob("soc_before_migration_*.db"),
        reverse=True
    )

    if not backups:
        raise RuntimeError("No database backup found")

    backup_path = backups[0]

    manifest_path = backup_path.with_suffix(
        ".db.sha256"
    )

    if not manifest_path.is_file():
        raise RuntimeError("Backup manifest missing")

    expected_hash = (
        manifest_path.read_text(
            encoding="utf-8"
        ).split()[0]
    )

    if calculate_hash(backup_path) != expected_hash:
        raise RuntimeError("Backup SHA-256 mismatch")

    conn = sqlite3.connect(
        backup_path.as_uri() + "?mode=ro",
        uri=True
    )

    try:

        if conn.execute(
            "PRAGMA integrity_check"
        ).fetchall() != [("ok",)]:

            raise RuntimeError(
                "Backup integrity check failed"
            )

        backup_rows = conn.execute(
            "SELECT * FROM events ORDER BY event_id"
        ).fetchall()

        if original_rows != backup_rows:
            raise RuntimeError(
                "Backup does not match current events"
            )

    finally:
        conn.close()

    print("Backup SHA-256: VERIFIED")
    print("Backup Event Content: VERIFIED")

    return backup_path


def migrate_database():

    if not DB_PATH.is_file():
        raise FileNotFoundError(DB_PATH)

    conn = sqlite3.connect(
        DB_PATH,
        timeout=10
    )

    try:

        conn.execute("BEGIN IMMEDIATE")

        print("\n=== CYBER TRACE: Database Migration ===\n")

        if conn.execute(
            "PRAGMA integrity_check"
        ).fetchall() != [("ok",)]:

            raise RuntimeError(
                "Original database integrity check failed"
            )

        columns = conn.execute(
            "PRAGMA table_info(events)"
        ).fetchall()

        column_names = [
            column[1] for column in columns
        ]

        if column_names != EXPECTED_COLUMNS:
            raise RuntimeError(
                "Unexpected database columns"
            )

        source_ip_column = next(
            column for column in columns
            if column[1] == "source_ip"
        )

        if source_ip_column[3] == 0:

            conn.rollback()

            print("Migration already completed")
            print("Source IP already supports NULL")

            return

        objects = conn.execute("""
            SELECT type, name, tbl_name
            FROM sqlite_master
            ORDER BY type, name
        """).fetchall()

        expected_objects = [
            (
                "index",
                "sqlite_autoindex_events_1",
                "events"
            ),
            ("table", "events", "events")
        ]

        if objects != expected_objects:
            raise RuntimeError(
                "Unexpected database objects detected"
            )

        if conn.execute(
            "PRAGMA foreign_key_list(events)"
        ).fetchall():

            raise RuntimeError(
                "Unexpected foreign keys detected"
            )

        original_rows = conn.execute(
            "SELECT * FROM events ORDER BY event_id"
        ).fetchall()

        original_count = len(original_rows)

        print("Original Events:", original_count)

        backup_path = verify_backup(original_rows)

        print("Verified Backup:", backup_path.name)

        # Create the updated table
        conn.execute("""
            CREATE TABLE events_new (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                event_type TEXT NOT NULL,
                username TEXT,
                source_ip TEXT,
                outcome TEXT NOT NULL
            )
        """)

        # Preserve all existing event values
        conn.execute("""
            INSERT INTO events_new (
                event_id,
                timestamp,
                source,
                event_type,
                username,
                source_ip,
                outcome
            )
            SELECT
                event_id,
                timestamp,
                source,
                event_type,
                username,
                source_ip,
                outcome
            FROM events
        """)

        migrated_rows = conn.execute(
            "SELECT * FROM events_new ORDER BY event_id"
        ).fetchall()

        if migrated_rows != original_rows:
            raise RuntimeError(
                "Migrated event content mismatch"
            )

        print("Migrated Events:", len(migrated_rows))
        print("Event Content Verification: PASSED")

        # Replace the old table inside the transaction
        conn.execute("DROP TABLE events")

        conn.execute("""
            ALTER TABLE events_new
            RENAME TO events
        """)

        # Validate the updated schema
        updated_columns = conn.execute(
            "PRAGMA table_info(events)"
        ).fetchall()

        expected_columns = [
            tuple(
                0 if index == 3
                and column[1] == "source_ip"
                else value
                for index, value in enumerate(column)
            )
            for column in columns
        ]

        if updated_columns != expected_columns:
            raise RuntimeError(
                "Updated schema verification failed"
            )

        # Verify final event content
        final_rows = conn.execute(
            "SELECT * FROM events ORDER BY event_id"
        ).fetchall()

        if final_rows != original_rows:
            raise RuntimeError(
                "Final event content mismatch"
            )

        unique_count = conn.execute("""
            SELECT COUNT(DISTINCT event_id)
            FROM events
        """).fetchone()[0]

        if unique_count != original_count:
            raise RuntimeError(
                "Event ID verification failed"
            )

        if conn.execute(
            "PRAGMA integrity_check"
        ).fetchall() != [("ok",)]:

            raise RuntimeError(
                "Final database integrity check failed"
            )

        print("Final Events:", len(final_rows))
        print("Unique Event IDs:", unique_count)
        print("Source IP Nullable: YES")
        print("Schema Verification: PASSED")
        print("Database Integrity: PASSED")

        conn.commit()

        print("Transaction: COMMITTED")
        print("Migration Status: SUCCESS")

    except Exception as error:

        conn.rollback()

        print("Transaction: ROLLED BACK")
        print("Migration Status: FAILED")
        print("Error:", error)

        raise

    finally:
        conn.close()


if __name__ == "__main__":

    migrate_database()
