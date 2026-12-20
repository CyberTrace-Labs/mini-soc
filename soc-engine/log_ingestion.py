 
import pandas as pd
 
from pathlib import Path
from io import BytesIO
 
 
BASE_DIR = Path(__file__).resolve().parent.parent
 
LOG_PATH = (
    BASE_DIR
    / "web-app"
    / "instance"
    / "security.jsonl"
)
 
 
def load_snapshot():
 
    if not LOG_PATH.exists():
        raise FileNotFoundError(
            "Security log file not found."
        )
 
    before = LOG_PATH.stat()
 
    snapshot = LOG_PATH.read_bytes()
 
    after = LOG_PATH.stat()
 
    if (
        before.st_mtime_ns != after.st_mtime_ns
        or before.st_size != after.st_size
        or len(snapshot) != after.st_size
    ):
 
        raise RuntimeError(
            "Security log changed during reading."
        )
 
    return snapshot
 
 
def load_logs(snapshot=None):
 
    if snapshot is None:
        snapshot = load_snapshot()
 
    df = pd.read_json(
        BytesIO(snapshot),
        lines=True
    )
 
    return df
 
 
if __name__ == "__main__":
 
    df = load_logs()
 
    print("\n=== CYBER TRACE: Log Ingestion ===\n")
 
    print("Total Events:", len(df))
 
    print("\nColumns:")
    print(df.columns.tolist())
 
    print("\nSecurity Events:")
    print(df.to_string(index=False))
 