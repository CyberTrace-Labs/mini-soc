import json
import sqlite3
import hashlib
from investigation_actions import (
    manual_verify_evidence,
    get_report_review,
    review_report
)

import pandas as pd
import streamlit as st
import plotly.express as px

from soc_auth import (
    require_admin,
    is_current_admin,
    get_current_investigator
)

from event_storage import DB_PATH
from risk_engine import score_incidents

from forensics_engine import (
    EVIDENCE_DIR,
    get_evidence_path,
    verify_evidence_metadata
)

from chain_of_custody import (
    load_custody,
    verify_custody_chain
)

from evidence_mapping import (
    get_incident_evidence,
    incident_fingerprint,
    verify_incident_evidence,
    has_custody_link
)

from investigation_notes import (
    add_investigation_note,
    get_investigation_notes
)

from incident_status import (
    get_incident_status,
    get_available_transitions,
    update_incident_status,
    get_status_history
)


# DASHBOARD CONFIGURATION

st.set_page_config(
    page_title="CYBER TRACE | Intelligent Mini SOC",
    page_icon="🛡️",
    layout="wide"
)

require_admin()

investigator = get_current_investigator()

st.title("🛡️ CYBER TRACE")

st.caption(
    "Intelligent Mini SOC | "
    "Evidence-Driven Attack Detection & Reconstruction"
)


# DATA FUNCTIONS

def display_value(value):

    if pd.isna(value):
        return "Not Available"

    if isinstance(value, str) and not value.strip():
        return "Not Available"

    return str(value)


def display_events(frame):

    result = frame.copy()

    for column in ["username", "source_ip"]:

        if column in result.columns:
            result[column] = result[column].map(display_value)

    return result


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


def evidence_folders():

    if not EVIDENCE_DIR.exists():

        return []

    return sorted(
        [
            folder
            for folder in EVIDENCE_DIR.iterdir()
            if folder.is_dir()
            and not folder.name.startswith(".")
            and (folder / "metadata.json").is_file()
        ],
        key=lambda folder:
        (folder / "metadata.json").stat().st_mtime,
        reverse=True
    )


def verify_evidence_folder(folder):

    metadata = json.loads(
        (folder / "metadata.json").read_text(
            encoding="utf-8"
        )
    )

    if metadata["evidence_id"] != folder.name:
        raise ValueError("Evidence ID mismatch.")

    evidence_path = get_evidence_path(metadata)

    evidence_bytes = evidence_path.read_bytes()

    current_hash = hashlib.sha256(
        evidence_bytes
    ).hexdigest()

    verified = (
        metadata["evidence_id"] == folder.name
        and verify_evidence_metadata(metadata)
        and len(evidence_bytes) == metadata["file_size"]
        and current_hash == metadata["original_hash"]
        and current_hash == metadata["evidence_hash"]
        and metadata["integrity_verified"] is True
    )

    return metadata, current_hash, verified, evidence_bytes


def verify_saved_report(folder, report_path):

    report_bytes = report_path.read_bytes()

    report = json.loads(report_bytes)

    report_hash = hashlib.sha256(
        report_bytes
    ).hexdigest()

    custody_valid = verify_custody_chain(folder)

    records = load_custody(folder)

    recorded = any(
        record["action"] == "REPORT_GENERATED"
        and record["details"].get("report_id")
        == report["report_id"]
        and record["details"].get("report_hash")
        == report_hash
        for record in records
    )

    verified = (
        custody_valid
        and recorded
        and report["evidence"]["evidence_id"]
        == folder.name
        and report_path.name
        == f"report_{report['report_id']}.json"
    )

    from evidence_mapping import (
        verify_multi_file_report_registration
    )

    verified = (
        verified
        and verify_multi_file_report_registration(
            report,
            report_hash
        )
    )

    return report, report_bytes, report_hash, verified


def data_signature():

    conn = sqlite3.connect(
        DB_PATH.as_uri() + "?mode=ro",
        uri=True
    )

    try:

        count = conn.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

    finally:

        conn.close()

    files = []

    for folder in evidence_folders():

        paths = [
            folder / "metadata.json",
            folder / "custody.jsonl"
        ]

        try:

            metadata = json.loads(
                (folder / "metadata.json").read_text(
                    encoding="utf-8"
                )
            )

            if metadata["evidence_id"] == folder.name:
                paths.append(get_evidence_path(metadata))

        except (OSError, ValueError, KeyError, TypeError):
            pass

        paths.extend(
            folder.glob("report_*.json")
        )

        for path in paths:

            if path.is_file():

                info = path.stat()

                files.append((
                    str(path),
                    info.st_mtime_ns,
                    info.st_size
                ))

    return count, tuple(sorted(files))


# LOAD SOC DATA

try:

    initial_signature = data_signature()

    events = load_events()

    incidents = score_incidents()

    folders = evidence_folders()

    statuses = {
        incident["incident_id"]:
        get_incident_status(incident["incident_id"])
        for incident in incidents
    }

except Exception as error:

    st.error(f"Unable to load SOC data: {error}")

    st.stop()


# SIDEBAR

st.sidebar.title("CYBER TRACE")

st.sidebar.caption("Security Operations Center")

st.sidebar.success(
    f"Investigator: {investigator['username']}"
)

st.sidebar.caption(
    f"Role: {investigator['role']}"
)

st.sidebar.button("Refresh Dashboard")

auto_refresh = st.sidebar.checkbox(
    "Automatic Refresh",
    value=True
)

st.sidebar.info(
    "Data Source: Local SOC Database"
)


@st.fragment(run_every=5)
def monitor_database(previous_signature):

    if not is_current_admin():

        st.rerun()

    if not auto_refresh:

        st.caption("Auto Refresh: PAUSED")

        return

    try:

        current_signature = data_signature()

        st.success("Auto Refresh: ENABLED")

        st.caption(
            "Monitoring events, evidence and reports."
        )

        if current_signature != previous_signature:

            st.rerun()

    except (sqlite3.Error, OSError):

        st.warning("Waiting for SOC data...")


with st.sidebar:

    monitor_database(initial_signature)


# SECURITY METRICS

total_alerts = sum(
    i["alert_count"] for i in incidents
)

high_risk = sum(
    i["risk_level"] in ["HIGH", "CRITICAL"]
    for i in incidents
)

active_incidents = sum(
    statuses[i["incident_id"]]
    in ["OPEN", "INVESTIGATING"]
    for i in incidents
)

a, b, c, d, e = st.columns(5)

a.metric("Security Events", len(events))

b.metric("Security Alerts", total_alerts)

c.metric("Security Incidents", len(incidents))

d.metric("High / Critical Risk", high_risk)

e.metric("Active Incidents", active_incidents)

st.divider()


# NAVIGATION

overview, event_tab, incident_tab, forensic_tab, report_tab = st.tabs([
    "SOC Overview",
    "Security Events",
    "Incident Investigation",
    "Digital Forensics",
    "Forensic Reports"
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

    st.subheader("Event Source Distribution")

    if not events.empty:

        source_counts = (
            events["source"]
            .map(display_value)
            .value_counts()
            .rename_axis("Source")
            .reset_index(name="Count")
        )

        fig = px.bar(
            source_counts,
            x="Source",
            y="Count",
            color="Source",
            title="Security Events by Source"
        )

        fig.update_layout(showlegend=False)

        st.plotly_chart(fig)

    st.subheader("Incident Summary")

    if incidents:

        summary = pd.DataFrame([
            {
                "Incident ID": i["incident_id"],
                "Source": display_value(i.get("source")),
                "Username": display_value(i.get("username")),
                "Source IP": display_value(i.get("source_ip")),
                "Severity": i["severity"],
                "Alerts": i["alert_count"],
                "Evidence": i["evidence_count"],
                "Risk Score": i["risk_score"],
                "Risk Level": i["risk_level"],
                "Status": statuses[i["incident_id"]]
            }
            for i in incidents
        ])

        st.dataframe(
            summary,
            hide_index=True
        )

        status_counts = (
            summary["Status"]
            .value_counts()
            .rename_axis("Status")
            .reset_index(name="Count")
        )

        fig = px.pie(
            status_counts,
            names="Status",
            values="Count",
            hole=0.45,
            title="Incident Status Distribution"
        )

        st.plotly_chart(fig)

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

    sources = sorted(
        events["source"]
        .dropna()
        .unique()
        .tolist()
    )

    selected_sources = st.multiselect(
        "Filter by Source",
        options=sources,
        default=sources
    )

    filtered_events = events[
        events["source"].isin(selected_sources)
    ]

    if selected_type != "All":

        filtered_events = filtered_events[
            filtered_events["event_type"] == selected_type
        ]

    st.write(
        "Matching Events:",
        len(filtered_events)
    )

    st.dataframe(
        display_events(filtered_events),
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

        current_status = statuses[selected_id]

        a, b, c, d, e = st.columns(5)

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

        e.metric(
            "Status",
            current_status
        )

        st.progress(
            incident["risk_score"] / 100
        )

        st.write(
            "Incident ID:",
            selected_id
        )

        st.write(
            "Event Source:",
            display_value(incident.get("source"))
        )

        st.write(
            "Affected Username:",
            display_value(incident.get("username"))
        )

        st.write(
            "Source IP:",
            display_value(incident.get("source_ip"))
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
                hover_data=["event_id", "source", "outcome"],
                title="Incident Evidence Timeline"
            )

            fig.update_traces(
                marker={"size": 12}
            )

            st.plotly_chart(fig)

            st.dataframe(
                display_events(timeline),
                hide_index=True
            )

        st.divider()

        st.subheader("Linked Digital Evidence")

        links = get_incident_evidence(
            selected_id
        )

        if links:

            link_results = []

            fingerprint = incident_fingerprint(
                incident
            )

            from evidence_mapping import (
                resolve_external_evidence_set,
                has_verified_evidence_set,
                build_evidence_set_details
            )

            evidence_set = []
            verified_evidence_set = False

            external_incident = any(
                event.get("source") in {
                    "suricata", "ufw", "wazuh"
                }
                for event in incident["timeline"]
            )

            if external_incident:

                try:

                    evidence_set = (
                        resolve_external_evidence_set(
                            incident
                        )
                    )

                    verified_evidence_set = (
                        has_verified_evidence_set(
                            incident
                        )
                    )

                except Exception:

                    verified_evidence_set = False

            requires_complete_set = (
                external_incident
                and (
                    len(evidence_set) != 1
                    or len({
                        link["evidence_id"]
                        for link in links
                        if link["fingerprint"] == fingerprint
                    }) > 1
                )
            )

            for link in links:

                verified = False

                current_version = (
                    link["fingerprint"] == fingerprint
                )

                try:

                    folder = (
                        EVIDENCE_DIR
                        / link["evidence_id"]
                    )

                    metadata, _, integrity, snapshot = (
                        verify_evidence_folder(folder)
                    )

                    custody_valid = (
                        verify_custody_chain(folder)
                    )

                    verified = (
                        current_version
                        and integrity
                        and custody_valid
                        and (
                            (
                                not requires_complete_set
                                and has_custody_link(
                                    folder,
                                    incident
                                )
                                and verify_incident_evidence(
                                    incident,
                                    metadata
                                )
                            )
                            or verified_evidence_set
                        )
                    )

                except Exception:

                    verified = False

                link_results.append({
                    "Evidence ID": link["evidence_id"],
                    "Linked At": link["linked_at"],
                    "Current Version": current_version,
                    "Verification": (
                        "VERIFIED"
                        if verified
                        else (
                            "HISTORICAL"
                            if not current_version
                            else "NOT VERIFIED"
                        )
                    )
                })

            st.dataframe(
                pd.DataFrame(link_results),
                hide_index=True
            )

            if external_incident:

                st.metric(
                    "Resolved Evidence Files",
                    len(evidence_set)
                )

                if verified_evidence_set:

                    st.success(
                        "COMPLETE EVIDENCE SET VERIFIED"
                    )

                    manifest, set_hash = (
                        build_evidence_set_details(
                            incident,
                            evidence_set
                        )
                    )

                    st.caption("Evidence Set SHA-256")
                    st.code(set_hash)

                    with st.expander(
                        "Evidence Files and Event Attribution"
                    ):

                        st.dataframe(
                            pd.DataFrame([
                                {
                                    "Evidence ID":
                                        item["evidence_id"],
                                    "Source":
                                        item["source"],
                                    "Filename":
                                        item["filename"],
                                    "SHA-256":
                                        item["original_hash"],
                                    "Size (Bytes)":
                                        item["file_size"]
                                }
                                for item in evidence_set
                            ]),
                            hide_index=True
                        )

                        st.dataframe(
                            pd.DataFrame([
                                {
                                    "Event ID":
                                        event["event_id"],
                                    "Source":
                                        item["source"],
                                    "Evidence File":
                                        item["evidence_file"],
                                    "Record Number":
                                        event["record_number"],
                                    "Evidence ID":
                                        item["evidence_id"]
                                }
                                for item in manifest
                                for event in item["events"]
                            ]),
                            hide_index=True
                        )

                elif requires_complete_set:

                    st.error(
                        "COMPLETE EVIDENCE SET NOT VERIFIED"
                    )

                else:

                    st.info(
                        "Single-file evidence uses "
                        "the legacy verification path."
                    )

        else:

            st.info(
                "No evidence links available yet."
            )

        st.divider()

        st.subheader("Recommended Response Actions")

        recommendations = {
            "POSSIBLE_BRUTE_FORCE": [
                "Review suspicious authentication activity.",
                "Apply login rate limiting and consider MFA.",
                "Investigate the source IP and related events."
            ],
            "UNAUTHORIZED_ACCESS": [
                "Review user roles and access permissions.",
                "Investigate unauthorized resource access.",
                "Verify RBAC policies."
            ],
            "CSRF_VIOLATION": [
                "Review the rejected request.",
                "Verify CSRF protection.",
                "Monitor repeated suspicious requests."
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

        st.divider()


        # INCIDENT STATUS MANAGEMENT

        st.subheader("Incident Status Management")

        st.write(
            "Current Status:",
            current_status
        )

        available = get_available_transitions(
            selected_id
        )

        if available:

            with st.form(
                key=f"status_form_{selected_id}"
            ):

                new_status = st.selectbox(
                    "New Status",
                    available
                )

                reason = st.text_area(
                    "Reason for Status Change",
                    max_chars=2000
                )

                change_status = st.form_submit_button(
                    "Update Incident Status"
                )

            if change_status:

                try:

                    update_incident_status(
                        selected_id,
                        new_status,
                        reason
                    )

                    st.session_state["soc_notice"] = (
                        "Incident status updated successfully."
                    )

                    st.rerun()

                except Exception as error:

                    st.error(str(error))

        history = get_status_history(
            selected_id
        )

        with st.expander("Status Change History"):

            if history:

                st.dataframe(
                    pd.DataFrame(history),
                    hide_index=True
                )

            else:

                st.info(
                    "No status changes recorded."
                )

        st.divider()

        # INVESTIGATION NOTES

        st.subheader("Investigation Notes")

        st.caption(
            f"Authenticated Investigator: "
            f"{investigator['username']}"
        )

        with st.form(
            key=f"note_form_{selected_id}",
            clear_on_submit=True
        ):

            note = st.text_area(
                "Investigation Findings",
                max_chars=5000,
                placeholder=(
                    "Enter observations, findings "
                    "or recommended actions..."
                )
            )

            save_note = st.form_submit_button(
                "Save Investigation Note"
            )

        if save_note:

            try:

                add_investigation_note(
                    selected_id,
                    note
                )

                st.success(
                    "Investigation note saved successfully."
                )

            except Exception as error:

                st.error(str(error))

        notes = get_investigation_notes(
            selected_id
        )



        st.subheader("Previous Investigation Notes")

        if notes:

            for item in notes:

                with st.container(border=True):

                    st.write(
                        item["investigator_username"]
                    )

                    st.caption(
                        item["created_at"]
                    )

                    st.text(item["note"])

                    st.caption(
                        f"Note ID: {item['note_id']}"
                    )

        else:

            st.info(
                "No investigation notes recorded."
            )


# DIGITAL FORENSICS

with forensic_tab:

    st.subheader("Digital Evidence & Integrity")

    if not folders:

        st.info(
            "No collected evidence available."
        )

    else:

        folder_map = {
            folder.name: folder
            for folder in folders
        }

        selected_evidence = st.selectbox(
            "Select Evidence",
            list(folder_map.keys())
        )

        folder = folder_map[selected_evidence]

        try:

            metadata, current_hash, verified, evidence_bytes = (
                verify_evidence_folder(folder)
            )

            custody_verified = verify_custody_chain(
                folder
            )

            if verified:

                st.success(
                    "EVIDENCE INTEGRITY VERIFIED"
                )

            else:

                st.error(
                    "EVIDENCE INTEGRITY FAILED"
                )

            if custody_verified:

                st.success(
                    "CHAIN OF CUSTODY VERIFIED"
                )

            else:

                st.error(
                    "CHAIN OF CUSTODY INTEGRITY FAILED"
                )

            a, b, c = st.columns(3)

            a.metric(
                "Algorithm",
                metadata["algorithm"]
            )

            b.metric(
                "File Size",
                f"{metadata['file_size']} B"
            )

            c.metric(
                "Integrity",
                "VERIFIED" if verified else "FAILED"
            )

            st.write(
                "Evidence ID:",
                metadata["evidence_id"]
            )

            st.write(
                "Collected At:",
                metadata["collected_at"]
            )

            st.write(
                "Evidence Source:",
                metadata.get(
                    "source", "web_application"
                )
            )

            st.write(
                "Evidence Filename:",
                metadata.get(
                    "filename", "security.jsonl"
                )
            )

            st.write(
                "Original Source:",
                metadata["original_source"]
            )

            st.write(
                "Hash Algorithm:",
                metadata["algorithm"]
            )

            st.write(
                "Evidence Size:",
                f'{metadata["file_size"]:,} bytes'
            )

            st.caption("Original SHA-256")

            st.code(
                metadata["original_hash"]
            )

            st.caption("Current SHA-256")

            st.code(current_hash)

            external_evidence = (
                metadata.get(
                    "source", "web_application"
                ) != "web_application"
            )

            if external_evidence:

                st.info(
                    "External evidence integrity verification is available. "
                    "Incident attribution requires verified raw record "
                    "mappings and a valid chain of custody."
                )

            if st.button(
                "Verify Evidence Integrity",
                key=f"verify_{selected_evidence}"
            ):
                try:
                    result = manual_verify_evidence(metadata["evidence_id"])
                    if result["evidence_verified"] and result["custody_verified"]:
                        st.session_state["soc_notice"] = (
                            "Evidence verified successfully by " + result["investigator"]
                        )
                        st.rerun()
                    else:
                        st.error(
                            "Integrity verification failed. "
                            "Result recorded in Chain of Custody."
                        )
                except Exception as error:
                    st.error(f"Verification failed: {error}")

            st.divider()

            st.subheader("Chain of Custody")

            custody = load_custody(folder)

            if custody:

                st.dataframe(
                    pd.DataFrame([
                        {
                            "Timestamp": r["timestamp"],
                            "Actor": r["actor"],
                            "Action": r["action"],
                            "Record Hash": r["record_hash"]
                        }
                        for r in custody
                    ]),
                    hide_index=True
                )

                with st.expander(
                    "Full Chain of Custody Records"
                ):

                    st.json(custody)

            else:

                st.info(
                    "No custody records found."
                )

        except Exception as error:

            st.error(
                f"Evidence verification unavailable: {error}"
            )


# FORENSIC REPORTS

with report_tab:

    st.subheader("Forensic Investigation Reports")

    report_map = {}

    for folder in folders:

        for path in sorted(
            folder.glob("report_*.json"),
            reverse=True
        ):

            report_map[
                f"{folder.name}/{path.name}"
            ] = (folder, path)

    if not report_map:

        st.info(
            "No forensic reports available."
        )

    else:

        selected_report = st.selectbox(
            "Select Forensic Report",
            list(report_map.keys()),
            format_func=lambda x: (
                x.split("/")[-1]
            )
        )

        folder, report_path = report_map[
            selected_report
        ]

        try:

            report, report_bytes, report_hash, report_verified = (
                verify_saved_report(
                    folder,
                    report_path
                )
            )

            _, _, evidence_verified, _ = (
                verify_evidence_folder(folder)
            )

            if report_verified and evidence_verified:

                st.success(
                    "REPORT AND EVIDENCE INTEGRITY VERIFIED"
                )

                st.write(
                    "Report ID:",
                    report["report_id"]
                )

                st.write(
                    "Generated At:",
                    report["generated_at"]
                )

                st.write(
                    "Generated By:",
                    report["generated_by"]
                )

                review = get_report_review(
                    folder.name, report["report_id"], report_hash
                )
                st.write("Report Status:", review["status"])

                if review["status"] == "PENDING_REVIEW":
                    st.warning("Awaiting investigator review.")
                    with st.form(key=f"review_{report['report_id']}"):
                        decision = st.radio(
                            "Review Decision", ["APPROVED", "REJECTED"], horizontal=True
                        )
                        reason = st.text_area("Review Reason", max_chars=2000)
                        submitted = st.form_submit_button("Submit Review")

                    if submitted:
                        try:
                            result = review_report(
                                folder.name, report["report_id"], decision, reason
                            )
                            st.session_state["soc_notice"] = (
                                "Report " + result["status"] + " by " + result["reviewed_by"]
                            )
                            st.rerun()
                        except Exception as error:
                            st.error(str(error))
                else:
                    if review["status"] == "APPROVED":
                        st.success("Report approved by investigator.")
                    else:
                        st.error("Report rejected by investigator.")
                    st.write("Reviewed By:", review["reviewed_by"])
                    st.write("Reviewed At:", review["reviewed_at"])
                    st.write("Review Reason:")
                    st.text(review["reason"])

                st.divider()

                st.metric(
                    "Verified Incidents",
                    report["total_incidents"]
                )

                st.caption("Report SHA-256")

                st.code(report_hash)

                if report.get("evidence_scope") == "MULTI_FILE":

                    st.subheader("Verified Evidence Set")

                    st.metric(
                        "Evidence Files",
                        len(report["evidence_set"])
                    )

                    st.caption("Evidence Set SHA-256")
                    st.code(report["evidence_set_hash"])

                    st.dataframe(
                        pd.DataFrame([
                            {
                                "Evidence ID":
                                    item["evidence_id"],
                                "Source":
                                    item["source"],
                                "Filename":
                                    item["filename"],
                                "SHA-256":
                                    item["original_hash"],
                                "Size (Bytes)":
                                    item["file_size"]
                            }
                            for item in report["evidence_set"]
                        ]),
                        hide_index=True
                    )

                    with st.expander(
                        "Verified Event Attribution"
                    ):

                        st.dataframe(
                            pd.DataFrame([
                                {
                                    "Event ID":
                                        event["event_id"],
                                    "Source":
                                        item["source"],
                                    "Evidence File":
                                        item["evidence_file"],
                                    "Record Number":
                                        event["record_number"],
                                    "SHA-256":
                                        item["evidence_hash"]
                                }
                                for incident in report["incidents"]
                                for item in incident["event_attribution"]
                                for event in item["events"]
                            ]),
                            hide_index=True
                        )

                    with st.expander(
                        "Chain of Custody by Evidence File"
                    ):

                        st.json(
                            report["custody_by_evidence"]
                        )

                st.dataframe(
                    pd.DataFrame([
                        {
                            "Incident ID": i["incident_id"],
                            "Source": display_value(i.get("source")),
                            "Username": display_value(i.get("username")),
                            "Risk Score": i["risk_score"],
                            "Risk Level": i["risk_level"],
                            "Evidence Link Verified":
                            i["evidence_link_verified"]
                        }
                        for i in report["incidents"]
                    ]),
                    hide_index=True
                )

                with st.expander(
                    "Full Forensic Report"
                ):

                    st.json(report)

                st.download_button(
                    label="Download Verified Report",
                    data=report_bytes,
                    file_name=report_path.name,
                    mime="application/json"
                )

                st.caption(
                    "This report represents the incident "
                    "and evidence state at generation time."
                )

            else:

                st.error(
                    "REPORT OR EVIDENCE INTEGRITY FAILED"
                )

                st.warning(
                    "Report download has been disabled."
                )

        except Exception as error:

            st.error(
                f"Unable to verify report: {error}"
            )


if "soc_notice" in st.session_state:

    st.toast(
        st.session_state.pop("soc_notice")
    )

    