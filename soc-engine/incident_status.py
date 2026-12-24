 
import sqlite3
import uuid
 
from pathlib import Path
from datetime import datetime, timezone
 
from risk_engine import score_incidents
 
 
BASE_DIR = Path(__file__).resolve().parent
 
DB_PATH = BASE_DIR / "instance" / "investigation.db"
 
 
VALID_TRANSITIONS = {
    "OPEN": {
        "INVESTIGATING",
        "FALSE_POSITIVE"
    },
    "INVESTIGATING": {
        "RESOLVED",
        "FALSE_POSITIVE"
    },
    "RESOLVED": {
        "CLOSED",
        "INVESTIGATING"
    },
    "CLOSED": {
        "INVESTIGATING"
    },
    "FALSE_POSITIVE": {
        "INVESTIGATING"
    }
}
 
 
def initialize_status_db():
 
    DB_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )
 
    with sqlite3.connect(DB_PATH) as connection:
 
        connection.execute("""
            CREATE TABLE IF NOT EXISTS incident_status_history (
                change_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                previous_status TEXT NOT NULL,
                new_status TEXT NOT NULL,
                investigator_id TEXT NOT NULL,
                investigator_username TEXT NOT NULL,
                reason TEXT NOT NULL,
                changed_at TEXT NOT NULL
            )
        """)
 
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_status_incident
            ON incident_status_history (incident_id)
        """)
 
        connection.execute("""
            CREATE TRIGGER IF NOT EXISTS prevent_status_update
            BEFORE UPDATE ON incident_status_history
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Status history cannot be modified'
                );
            END
        """)
 
        connection.execute("""
            CREATE TRIGGER IF NOT EXISTS prevent_status_delete
            BEFORE DELETE ON incident_status_history
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Status history cannot be deleted'
                );
            END
        """)
 
 
def read_current_status(connection, incident_id):
 
    row = connection.execute("""
        SELECT new_status
        FROM incident_status_history
        WHERE incident_id = ?
        ORDER BY rowid DESC
        LIMIT 1
    """, (incident_id,)).fetchone()
 
    if row is None:
 
        return "OPEN"
 
    return row[0]
 
 
def get_incident_status(incident_id):
 
    from soc_auth import get_current_investigator
 
    get_current_investigator()
 
    initialize_status_db()
 
    with sqlite3.connect(DB_PATH) as connection:
 
        return read_current_status(
            connection,
            incident_id
        )
 
 
def get_available_transitions(incident_id):
 
    current_status = get_incident_status(
        incident_id
    )
 
    return sorted(
        VALID_TRANSITIONS.get(
            current_status,
            set()
        )
    )
 
 
def update_incident_status(
    incident_id,
    new_status,
    reason
):
 
    from soc_auth import get_current_investigator
 
    investigator = get_current_investigator()
 
    new_status = new_status.strip().upper()
 
    reason = reason.strip()
 
    if not reason:
 
        raise ValueError(
            "A status change reason is required."
        )
 
    if len(reason) > 2000:
 
        raise ValueError(
            "Status change reason is too long."
        )
 
    incidents = score_incidents()
 
    incident_exists = any(
        incident["incident_id"] == incident_id
        for incident in incidents
    )
 
    if not incident_exists:
 
        raise ValueError("Incident not found.")
 
    initialize_status_db()
 
    with sqlite3.connect(
        DB_PATH,
        timeout=10
    ) as connection:
 
        connection.execute("BEGIN IMMEDIATE")
 
        previous_status = read_current_status(
            connection,
            incident_id
        )
 
        allowed = VALID_TRANSITIONS.get(
            previous_status,
            set()
        )
 
        if new_status not in allowed:
 
            raise ValueError(
                f"Invalid transition: "
                f"{previous_status} -> {new_status}"
            )
 
        record = {
            "change_id": str(uuid.uuid4()),
            "incident_id": incident_id,
            "previous_status": previous_status,
            "new_status": new_status,
            "investigator_id": str(
                investigator["user_id"]
            ),
            "investigator_username": investigator["username"],
            "reason": reason,
            "changed_at": datetime.now(
                timezone.utc
            ).isoformat()
        }
 
        connection.execute("""
            INSERT INTO incident_status_history (
                change_id,
                incident_id,
                previous_status,
                new_status,
                investigator_id,
                investigator_username,
                reason,
                changed_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            record["change_id"],
            record["incident_id"],
            record["previous_status"],
            record["new_status"],
            record["investigator_id"],
            record["investigator_username"],
            record["reason"],
            record["changed_at"]
        ))
 
    return record
 
 
def get_status_history(incident_id):
 
    from soc_auth import get_current_investigator
 
    get_current_investigator()
 
    initialize_status_db()
 
    with sqlite3.connect(DB_PATH) as connection:
 
        connection.row_factory = sqlite3.Row
 
        rows = connection.execute("""
            SELECT *
            FROM incident_status_history
            WHERE incident_id = ?
            ORDER BY rowid DESC
        """, (incident_id,)).fetchall()
 
    return [dict(row) for row in rows]
 
 
if __name__ == "__main__":
 
    initialize_status_db()
 
    print("\n=== CYBER TRACE: Incident Status Management ===")
 
    print("Status database initialized successfully.")
 
    print("Database:", DB_PATH)
 
    print("Default incident status: OPEN")
 
    print("Status transition validation: Enabled.")
 
    print("Status change history: Enabled.")
 
    print("Investigator authentication required.")
 
    print("Status history modification protection: Enabled.")
 
    print("Status history deletion protection: Enabled.")
 
    print("Ready for SOC Dashboard integration.")
 