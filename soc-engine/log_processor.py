import pandas as pd

from log_ingestion import load_logs


def process_logs(df):

    df = df.copy()

    original_count = len(df)

    # Required Event Schema
    required_columns = [
        "event_id",
        "timestamp",
        "source",
        "event_type",
        "username",
        "source_ip",
        "outcome"
    ]

    for column in required_columns:
        if column not in df.columns:
            raise ValueError(f"Missing column: {column}")

    # Timestamp Normalization
    df["timestamp"] = pd.to_datetime(
        df["timestamp"],
        format="mixed",
        utc=True,
        errors="coerce"
    )

    # Event Type Normalization
    df["event_type"] = (
        df["event_type"]
        .astype("string")
        .str.strip()
        .str.upper()
    )

    # Outcome Normalization
    df["outcome"] = (
        df["outcome"]
        .astype("string")
        .str.strip()
        .str.lower()
        .replace("", pd.NA)
        .fillna("unknown")
    )

    # Username Normalization
    df["username"] = (
        df["username"]
        .astype("string")
        .str.strip()
        .replace("", pd.NA)
    )

    # Source IP Normalization
    df["source_ip"] = (
        df["source_ip"]
        .astype("string")
        .str.strip()
        .replace("", pd.NA)
    )

    # Validate Essential Fields
    essential_columns = [
        "event_id",
        "timestamp",
        "source",
        "event_type",
        "outcome"
    ]

    df = df.dropna(subset=essential_columns)

    # Validate Supported Outcomes
    df = df[df["outcome"].isin([
        "success", "failure", "blocked", "unknown"
    ])]

    invalid_count = original_count - len(df)

    # Remove Exact Duplicates
    before_dedup = len(df)

    df = df.loc[~df.astype(str).duplicated()].copy()

    duplicate_count = before_dedup - len(df)

    # Detect Conflicting Event IDs
    if df["event_id"].duplicated().any():
        raise ValueError("Conflicting event IDs detected")

    # Chronological Sorting
    df = df.sort_values("timestamp")
    df = df.reset_index(drop=True)

    # Processing Statistics
    print("Original Events:", original_count)
    print("Invalid Events:", invalid_count)
    print("Duplicate Events:", duplicate_count)
    print("Processed Events:", len(df))

    return df


if __name__ == "__main__":

    raw_logs = load_logs()

    clean_logs = process_logs(raw_logs)

    print("\n=== CYBER TRACE: Log Processing ===\n")

    print(clean_logs.to_string(index=False))

    print("\n=== Event Statistics ===\n")

    print(clean_logs["event_type"].value_counts())
