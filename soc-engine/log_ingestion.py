import pandas as pd
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent

LOG_PATH = (
    BASE_DIR
    / "web-app"
    / "instance"
    / "security.jsonl"
)


def load_logs():

    if not LOG_PATH.exists():
        raise FileNotFoundError(
            "Security log file not found."
        )

    df = pd.read_json(LOG_PATH, lines=True)

    return df


if __name__ == "__main__":

    df = load_logs()

    print("\n=== CYBER TRACE: Log Ingestion ===\n")

    print("Total Events:", len(df))

    print("\nColumns:")
    print(df.columns.tolist())

    print("\nSecurity Events:")
    print(df.to_string(index=False))