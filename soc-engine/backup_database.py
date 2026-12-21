
import sqlite3
import hashlib

from pathlib import Path
from datetime import datetime, timezone


BASE_DIR = Path(__file__).resolve().parent

DB_PATH = BASE_DIR / "instance" / "soc.db"

BACKUP_DIR = BASE_DIR / "instance" / "backups"


def calculate_hash(file_path):

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:

        for chunk in iter(
            lambda: file.read(65536), b""
        ):
            sha256.update(chunk)

    return sha256.hexdigest()


def backup_database():

    if not DB_PATH.is_file():
        raise FileNotFoundError(
            f"Database not found: {DB_PATH}"
        )

    BACKUP_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    timestamp = datetime.now(
        timezone.utc
    ).strftime("%Y%m%d_%H%M%S_%f")

    backup_path = (
        BACKUP_DIR
        / f"soc_before_migration_{timestamp}.db"
    )

    source = sqlite3.connect(
        DB_PATH.as_uri() + "?mode=ro",
        uri=True
    )

    try:

        source_integrity = source.execute(
            "PRAGMA integrity_check"
        ).fetchall()

        if source_integrity != [("ok",)]:
            raise RuntimeError(
                "Original database integrity check failed"
            )

        original_count = source.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

        destination = sqlite3.connect(backup_path)

        try:

            source.backup(destination)

            backup_integrity = destination.execute(
                "PRAGMA integrity_check"
            ).fetchall()

            backup_count = destination.execute(
                "SELECT COUNT(*) FROM events"
            ).fetchone()[0]

            if backup_integrity != [("ok",)]:
                raise RuntimeError(
                    "Backup integrity check failed"
                )

            if original_count != backup_count:
                raise RuntimeError(
                    "Backup event count mismatch"
                )

            original_rows = source.execute(
                "SELECT * FROM events ORDER BY event_id"
            ).fetchall()

            backup_rows = destination.execute(
                "SELECT * FROM events ORDER BY event_id"
            ).fetchall()

            if original_rows != backup_rows:
                raise RuntimeError(
                    "Backup event content mismatch"
                )

        finally:
            destination.close()

    finally:
        source.close()

    backup_hash = calculate_hash(backup_path)

    hash_path = backup_path.with_suffix(".db.sha256")

    hash_path.write_text(
        f"{backup_hash}  {backup_path.name}\n",
        encoding="utf-8"
    )

    print("\n=== CYBER TRACE: Database Backup ===\n")

    print("Original Database:", DB_PATH)
    print("Backup Database:", backup_path)
    print("Original Events:", original_count)
    print("Backup Events:", backup_count)
    print("Database Integrity: PASSED")
    print("Event Content Verification: PASSED")
    print("SHA-256:", backup_hash)
    print("Hash Manifest:", hash_path)
    print("Backup Status: SUCCESS")

    return backup_path


if __name__ == "__main__":

    backup_database()
