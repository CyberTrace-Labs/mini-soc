import json
import sqlite3
from soc_auth import require_admin, is_current_admin
import pandas as pd
import streamlit as st
import plotly.express as px

from event_storage import DB_PATH
from risk_engine import score_incidents
from forensics_engine import EVIDENCE_DIR, calculate_hash


# DASHBOARD CONFIGURATION

st.set_page_config(
    page_title="CYBER TRACE | Intelligent Mini SOC",
    page_icon="🛡️",
    layout="wide"
)
require_admin()

st.title("🛡️ CYBER TRACE")

st.caption(
    "Intelligent Mini SOC | "
    "Evidence-Driven Attack Detection & Reconstruction"
)


# LOAD SECURITY DATA

def load_events():

    conn = sqlite3.connect(
        DB_PATH.as_uri() + "?mode=ro",
        uri=True
    )

    try:
        return pd.read_sql_query(
            "SELECT * FROM events ORDER BY timestamp",
            conn
        )
    finally:
        conn.close()


try:
    events = load_events()
    incidents = score_incidents()

except Exception as error:
    st.error(f"Unable to load SOC data: {error}")
    st.stop()


# SIDEBAR

st.sidebar.title("CYBER TRACE")
st.sidebar.caption("Security Operations Center")

st.sidebar.button("Refresh Dashboard")

st.sidebar.info(
    "Data Source: Local SOC Database"
)


# AUTOMATIC REFRESH

@st.fragment(run_every=5)
def monitor_database(previous_count):

    if not is_current_admin():
        st.rerun()

   
    try:

        conn = sqlite3.connect(
            DB_PATH.as_uri() + "?mode=ro",
            uri=True
        )

        try:
            current_count = conn.execute(
                "SELECT COUNT(*) FROM events"
            ).fetchone()[0]
        finally:
            conn.close()

        st.success("Auto Refresh: ENABLED")

        st.caption(
            "Checking for new events every 5 seconds"
        )

        if current_count != previous_count:
            st.rerun()

    except sqlite3.Error:
        st.warning("Waiting for database...")


with st.sidebar:
    monitor_database(len(events))


# SECURITY METRICS

total_alerts = sum(
    i["alert_count"] for i in incidents
)

high_risk = sum(
    i["risk_level"] in ["HIGH", "CRITICAL"]
    for i in incidents
)

col1, col2, col3, col4 = st.columns(4)

col1.metric("Security Events", len(events))
col2.metric("Security Alerts", total_alerts)
col3.metric("Security Incidents", len(incidents))
col4.metric("High / Critical Risk", high_risk)

st.divider()


# DASHBOARD NAVIGATION

overview, event_tab, incident_tab, forensic_tab = st.tabs([
    "SOC Overview",
    "Security Events",
    "Incident Investigation",
    "Digital Forensics"
])


# SOC OVERVIEW

with overview:

    st.subheader("Security Overview")

    left, right = st.columns(2)

    with left:

        if not events.empty:

            event_counts = (
                events["event_type"]
                .value_counts()
                .rename_axis("Event")
                .reset_index(name="Count")
            )

            fig = px.bar(
                event_counts,
                x="Event",
                y="Count",
                color="Event",
                title="Security Event Distribution"
            )

            fig.update_layout(showlegend=False)

            st.plotly_chart(fig)

    with right:

        if incidents:

            risk_data = pd.DataFrame([
                {
                    "Incident": (
                        str(i["username"] or "Unknown")
                        + " | "
                        + i["incident_id"][:8]
                    ),
                    "Risk Score": i["risk_score"],
                    "Risk Level": i["risk_level"]
                }
                for i in incidents
            ])

            fig = px.bar(
                risk_data,
                x="Incident",
                y="Risk Score",
                color="Risk Level",
                title="Incident Risk Analysis",
                color_discrete_map={
                    "LOW": "#22c55e",
                    "MEDIUM": "#eab308",
                    "HIGH": "#f97316",
                    "CRITICAL": "#ef4444"
                },
                range_y=[0, 100]
            )

            st.plotly_chart(fig)

    st.subheader("Incident Summary")

    if incidents:

        summary = pd.DataFrame([
            {
                "Incident ID": i["incident_id"],
                "Username": i["username"] or "Unknown",
                "Source IP": i["source_ip"],
                "Severity": i["severity"],
                "Alerts": i["alert_count"],
                "Evidence": i["evidence_count"],
                "Risk Score": i["risk_score"],
                "Risk Level": i["risk_level"]
            }
            for i in incidents
        ])

        st.dataframe(summary, hide_index=True)

    else:
        st.info("No security incidents detected.")


# SECURITY EVENTS

with event_tab:

    st.subheader("Security Event Monitor")

    event_types = ["All"] + sorted(
        events["event_type"]
        .dropna()
        .unique()
        .tolist()
    )

    selected_type = st.selectbox(
        "Filter by Event Type",
        event_types
    )

    filtered_events = events

    if selected_type != "All":
        filtered_events = events[
            events["event_type"] == selected_type
        ]

    st.write(
        "Matching Events:",
        len(filtered_events)
    )

    st.dataframe(
        filtered_events,
        hide_index=True
    )


# INCIDENT INVESTIGATION

with incident_tab:

    st.subheader("Incident Investigation")

    if not incidents:

        st.info("No incidents available.")

    else:

        incident_map = {
            i["incident_id"]: i
            for i in incidents
        }

        selected_id = st.selectbox(
            "Select Incident",
            list(incident_map.keys()),
            format_func=lambda x: (
                str(
                    incident_map[x]["username"]
                    or "Unknown"
                )
                + " | " + x[:8]
                + " | Risk: "
                + str(incident_map[x]["risk_score"])
            )
        )

        incident = incident_map[selected_id]

        a, b, c, d = st.columns(4)

        a.metric(
            "Risk Score",
            f"{incident['risk_score']}/100"
        )

        b.metric(
            "Risk Level",
            incident["risk_level"]
        )

        c.metric(
            "Related Alerts",
            incident["alert_count"]
        )

        d.metric(
            "Evidence Events",
            incident["evidence_count"]
        )

        st.progress(
            incident["risk_score"] / 100
        )

        st.write(
            "Incident ID:",
            incident["incident_id"]
        )

        st.write(
            "Affected Username:",
            incident["username"] or "Unknown"
        )

        st.write(
            "Source IP:",
            incident["source_ip"]
        )

        st.write(
            "First Seen:",
            incident["first_seen"]
        )

        st.write(
            "Last Seen:",
            incident["last_seen"]
        )

        st.subheader("Detection Reasons")

        for alert in incident["alerts"]:

            st.warning(
                f"{alert['rule_id']} — "
                f"{alert['alert_type']} | "
                f"{alert['severity']}"
            )

        st.subheader(
            "Reconstructed Incident Timeline"
        )

        timeline = pd.DataFrame(
            incident["timeline"]
        )

        if not timeline.empty:

            timeline["timestamp"] = pd.to_datetime(
                timeline["timestamp"],
                utc=True,
                format="ISO8601"
            )

            timeline = timeline.sort_values(
                "timestamp"
            )

            fig = px.scatter(
                timeline,
                x="timestamp",
                y="event_type",
                color="event_type",
                hover_data=["event_id", "outcome"],
                title="Incident Evidence Timeline"
            )

            fig.update_traces(
                marker={"size": 12}
            )

            st.plotly_chart(fig)

            st.dataframe(
                timeline,
                hide_index=True
            )

        st.subheader(
            "Recommended Response Actions"
        )

        recommendations = {

            "POSSIBLE_BRUTE_FORCE": [
                "Review suspicious authentication activity.",
                "Apply login rate limiting and consider MFA.",
                "Investigate the source IP and related events."
            ],

            "UNAUTHORIZED_ACCESS": [
                "Review user roles and access permissions.",
                "Investigate unauthorized resource access.",
                "Verify that RBAC policies remain effective."
            ],

            "CSRF_VIOLATION": [
                "Review the rejected request.",
                "Verify CSRF protection on sensitive forms.",
                "Monitor for repeated suspicious requests."
            ]
        }

        actions = {
            action
            for alert in incident["alerts"]
            for action in recommendations.get(
                alert["alert_type"], []
            )
        }

        for action in sorted(actions):
            st.write("• " + action)

        st.caption(
            "Recommendations require analyst review. "
            "No automated response has been executed."
        )


# DIGITAL FORENSICS

with forensic_tab:

    st.subheader("Digital Evidence & Integrity")

    folders = []

    if EVIDENCE_DIR.exists():

        folders = [
            folder
            for folder in EVIDENCE_DIR.iterdir()
            if folder.is_dir()
            and (folder / "metadata.json").is_file()
        ]

    if not folders:

        st.info("No collected evidence available.")

    else:

        latest = max(
            folders,
            key=lambda folder: (
                folder / "metadata.json"
            ).stat().st_mtime
        )

        try:

            metadata = json.loads(
                (latest / "metadata.json").read_text(
                    encoding="utf-8"
                )
            )

            evidence_path = (
                latest / "security.jsonl"
            )

            current_hash = calculate_hash(
                evidence_path
            )

            verified = (
                current_hash == metadata["original_hash"]
                and current_hash == metadata["evidence_hash"]
                and metadata["integrity_verified"]
            )

            if verified:

                st.success(
                    "EVIDENCE INTEGRITY VERIFIED"
                )

            else:

                st.error(
                    "EVIDENCE INTEGRITY FAILED"
                )

            st.write(
                "Evidence ID:",
                metadata["evidence_id"]
            )

            st.write(
                "Algorithm:",
                metadata["algorithm"]
            )

            st.write(
                "Collected At:",
                metadata["collected_at"]
            )

            st.write(
                "File Size:",
                metadata["file_size"],
                "bytes"
            )

            st.caption("Original SHA-256 Hash")

            st.code(
                metadata["original_hash"]
            )

            st.caption("Current SHA-256 Hash")

            st.code(current_hash)

            st.divider()

            st.subheader("Chain of Custody")

            custody_path = (
                latest / "custody.jsonl"
            )

            if custody_path.exists():

                custody = [
                    json.loads(line)
                    for line in custody_path.read_text(
                        encoding="utf-8"
                    ).splitlines()
                    if line.strip()
                ]

                st.dataframe(
                    pd.DataFrame([
                        {
                            "Timestamp": r["timestamp"],
                            "Analyst": r["actor"],
                            "Action": r["action"]
                        }
                        for r in custody
                    ]),
                    hide_index=True
                )

            else:

                st.info(
                    "No custody records found."
                )

            st.divider()

            st.subheader("Saved Evidence Report")

            reports = list(
                latest.glob("report_*.json")
            )

            if reports:

                report_path = max(
                    reports,
                    key=lambda p: p.stat().st_mtime
                )

                report = json.loads(
                    report_path.read_text(
                        encoding="utf-8"
                    )
                )

                st.write(
                    "Report ID:",
                    report["report_id"]
                )

                st.write(
                    "Generated At:",
                    report["generated_at"]
                )

                st.dataframe(
                    pd.DataFrame([
                        {
                            "Incident ID": i["incident_id"],
                            "Evidence Link Verified":
                                i["evidence_link_verified"]
                        }
                        for i in report["incidents"]
                    ]),
                    hide_index=True
                )

                st.caption(
                    "Link verification results belong to "
                    "the saved evidence report."
                )

            else:

                st.info(
                    "No saved evidence report found."
                )

        except Exception as error:

            st.error(
                f"Evidence verification unavailable: {error}"
            )