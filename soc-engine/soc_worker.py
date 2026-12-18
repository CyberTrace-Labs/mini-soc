import time
from datetime import datetime, timezone

from log_ingestion import LOG_PATH, load_logs
from log_processor import process_logs
from event_storage import store_events
from risk_engine import score_incidents


CHECK_INTERVAL = 5


def file_signature():

    info = LOG_PATH.stat()

    return info.st_mtime_ns, info.st_size


def run_pipeline():

    before = file_signature()

    raw_logs = load_logs()

    after = file_signature()

    if before != after:
        print("Logs changed during reading. Retrying...")
        return None

    clean_logs = process_logs(raw_logs)

    store_events(clean_logs)

    incidents = score_incidents()

    total_alerts = sum(
        incident["alert_count"]
        for incident in incidents
    )

    print("\n=== AUTOMATIC SOC ANALYSIS ===")
    print("Updated At:", datetime.now(timezone.utc))
    print("Security Alerts:", total_alerts)
    print("Incidents:", len(incidents))
    print("Pipeline completed successfully!")

    return after


def start_worker():

    last_signature = None

    print("CYBER TRACE SOC Worker started.")
    print("Monitoring security logs every 5 seconds...")
    print("Press Ctrl+C to stop.\n")

    try:

        while True:

            try:

                current_signature = file_signature()

                if current_signature != last_signature:

                    result = run_pipeline()

                    if result is not None:
                        last_signature = result

            except Exception as error:

                print("Pipeline error:", error)
                print("Will retry automatically.")

            time.sleep(CHECK_INTERVAL)

    except KeyboardInterrupt:

        print("\nSOC Worker stopped.")


if __name__ == "__main__":
    start_worker()