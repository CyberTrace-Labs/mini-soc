
from correlation_engine import correlate_alerts


BASE_SCORES = {
    "LOW": 20,
    "MEDIUM": 40,
    "HIGH": 65,
    "CRITICAL": 85
}


def calculate_risk(incident):

    base_score = BASE_SCORES[incident["severity"]]

    alert_types = {
        alert["alert_type"]
        for alert in incident["alerts"]
    }

    alert_score = min(
        max(0, len(alert_types) - 1) * 5, 10
    )

    evidence_score = min(
        max(0, incident["evidence_count"] - 1) * 2, 10
    )

    risk_score = min(
        base_score + alert_score + evidence_score,
        100
    )

    if risk_score >= 85:
        risk_level = "CRITICAL"

    elif risk_score >= 60:
        risk_level = "HIGH"

    elif risk_score >= 30:
        risk_level = "MEDIUM"

    else:
        risk_level = "LOW"

    return risk_score, risk_level


def score_incidents():

    incidents = correlate_alerts()

    for incident in incidents:

        score, level = calculate_risk(incident)

        incident["risk_score"] = score
        incident["risk_level"] = level

    return sorted(
        incidents,
        key=lambda incident: incident["risk_score"],
        reverse=True
    )


if __name__ == "__main__":

    incidents = score_incidents()

    print("\n=== CYBER TRACE: Risk Scoring Engine ===")

    for incident in incidents:

        print("\n----------------------------")

        print("Incident ID:", incident["incident_id"])
        print("Username:", incident["username"])
        print("Severity:", incident["severity"])
        print("Alerts:", incident["alert_count"])
        print("Evidence:", incident["evidence_count"])
        print("Risk Score:", incident["risk_score"], "/ 100")
        print("Risk Level:", incident["risk_level"])
