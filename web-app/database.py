import sqlite3
from pathlib import Path
 
DB_PATH = Path(__file__).resolve().parent / "instance" / "cybertrace.db"
 
 
def get_db_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
 
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
 
    return conn
 
 
def init_db():
    conn = get_db_connection()
 
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK (
                role IN ('admin', 'employee')
            ),
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)
 
    conn.commit()
    conn.close()
 
    print("Database initialized successfully!")
 
 
if __name__ == "__main__":
    init_db()

