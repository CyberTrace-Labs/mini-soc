 
import sqlite3
import uuid
 
from pathlib import Path
from datetime import datetime, timezone
 
from risk_engine import score_incidents
 
 
BASE_DIR = Path(__file__).resolve().parent
 
DB_PATH = BASE_DIR / "instance" / "investigation.db"
 
 
def initialize_investigation_db():
 
    DB_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )
 
    with sqlite3.connect(DB_PATH) as connection:
 
        connection.execute("""
            CREATE TABLE IF NOT EXISTS investigation_notes (
                note_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                investigator_id TEXT NOT NULL,
                investigator_username TEXT NOT NULL,
                note TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
 
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_notes_incident
            ON investigation_notes (incident_id)
        """)
 
        connection.execute("""
            CREATE TRIGGER IF NOT EXISTS prevent_note_update
            BEFORE UPDATE ON investigation_notes
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Investigation notes cannot be modified'
                );
            END
        """)
 
        connection.execute("""
            CREATE TRIGGER IF NOT EXISTS prevent_note_delete
            BEFORE DELETE ON investigation_notes
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Investigation notes cannot be deleted'
                );
            END
        """)
 
 
def add_investigation_note(incident_id, note):
 
    from soc_auth import get_current_investigator
 
    investigator = get_current_investigator()
 
    note = note.strip()
 
    if not note:
 
        raise ValueError(
            "Investigation note cannot be empty."
        )
 
    if len(note) > 5000:
 
        raise ValueError(
            "Investigation note is too long."
        )
 
    incidents = score_incidents()
 
    incident_exists = any(
        incident["incident_id"] == incident_id
        for incident in incidents
    )
 
    if not incident_exists:
 
        raise ValueError("Incident not found.")
 
    initialize_investigation_db()
 
    record = {
        "note_id": str(uuid.uuid4()),
        "incident_id": incident_id,
        "investigator_id": str(
            investigator["user_id"]
        ),
        "investigator_username": investigator["username"],
        "note": note,
        "created_at": datetime.now(
            timezone.utc
        ).isoformat()
    }
 
    with sqlite3.connect(DB_PATH) as connection:
 
        connection.execute("""
            INSERT INTO investigation_notes (
                note_id,
                incident_id,
                investigator_id,
                investigator_username,
                note,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            record["note_id"],
            record["incident_id"],
            record["investigator_id"],
            record["investigator_username"],
            record["note"],
            record["created_at"]
        ))
 
    return record
 
 
def get_investigation_notes(incident_id):
 
    from soc_auth import get_current_investigator
 
    get_current_investigator()
 
    initialize_investigation_db()
 
    with sqlite3.connect(DB_PATH) as connection:
 
        connection.row_factory = sqlite3.Row
 
        rows = connection.execute("""
            SELECT *
            FROM investigation_notes
            WHERE incident_id = ?
            ORDER BY created_at DESC
        """, (incident_id,)).fetchall()
 
    return [dict(row) for row in rows]
 
 
if __name__ == "__main__":
 
    initialize_investigation_db()
 
    print("\n=== CYBER TRACE: Investigation Notes ===")
 
    print("Investigation database initialized successfully.")
 
    print("Database:", DB_PATH)
 
    print("Investigator authentication required.")
 
    print("Note modification protection: Enabled.")
 
    print("Note deletion protection: Enabled.")
 
    print("Ready for SOC Dashboard integration.")
 