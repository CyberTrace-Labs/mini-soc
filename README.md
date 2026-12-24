# CYBER TRACE
### Intelligent Mini SOC — Evidence-Driven Attack Detection & Reconstruction

![Status](https://img.shields.io/badge/Status-MVP-8B5E3C)
![Python](https://img.shields.io/badge/Python-SOC_Engine-3776AB)
![Purple Team](https://img.shields.io/badge/Approach-Purple_Team-795C83)
![Forensics](https://img.shields.io/badge/Evidence-SHA--256-58734B)

**From Attack to Evidence. From Evidence to Defense.**

CYBER TRACE is an evidence-driven Mini Security Operations Center (SOC) that connects security monitoring with attack detection, incident investigation, and digital forensics.

Built for controlled enterprise-lab scenarios, CYBER TRACE transforms security events into explainable, evidence-backed investigations.

> A security alert tells you that something happened. CYBER TRACE helps you understand what happened, how the incident developed, and which evidence supports the findings.

---

## 🎬 MVP Demonstration

Explore CYBER TRACE in action — from security monitoring and threat detection to incident investigation and digital evidence verification.

[▶️ Download the Full Demo Video](https://github.com/CyberTrace-Labs/mini-soc/releases/download/v1.0.0-mvp/DEMO_cybertrace.mp4)
---

## Why CYBER TRACE?

Security events are often scattered across multiple tools, requiring analysts to manually correlate logs, reconstruct incidents, and verify digital evidence.

CYBER TRACE addresses this challenge through a custom, multilayer SOC architecture that connects security monitoring, detection, correlation, risk assessment, and forensic investigation within one platform.

The platform follows a **Purple Team approach**, combining controlled offensive security testing with defensive monitoring and investigation.

---

## Core Features

| Feature | Description |
|---|---|
| Security Monitoring | Processes application activity and supported external security records. |
| Detection Engine | Identifies suspicious behavior using explainable security rules. |
| Incident Correlation | Groups related security events into meaningful incidents. |
| Attack Reconstruction | Reconstructs ordered incident timelines. |
| Risk Scoring | Prioritizes incidents using a 0–100 risk score. |
| Digital Forensics | Verifies evidence integrity using SHA-256 hashing. |
| Chain of Custody | Maintains traceable evidence handling records. |
| SOC Dashboard | Provides centralized security visibility and investigation capabilities. |
| Evidence Mapping | Connects incidents to supporting digital evidence. |
| Forensic Reporting | Generates investigation and evidence reports. |
| External Integration | Imports verified records from Wazuh, Suricata, and UFW. |
| Software Security | Implements authentication, role-based access, and CSRF protection. |

---

## System Architecture

```mermaid
flowchart LR
    A[Authorized Security Testing] --> B[Company Web Application]
    A --> C[Network and Endpoint Monitoring]

    B --> D[Application Logs]
    C --> E[External Evidence]

    D --> F[Data Validation and Normalization]
    E --> G[Acquisition Verification]
    G --> F

    F --> H[(SQLite Event Storage)]
    H --> I[Detection Engine]
    I --> J[Correlation Engine]

    J --> K[Risk Scoring]
    J --> L[Digital Forensics]
    E --> L

    L --> M[SHA-256 and Chain of Custody]
    K --> N[SOC Dashboard]
    M --> N
    N --> O[Investigation and Reporting]

    classDef source fill:#efe6d9,stroke:#956a4c,color:#30251c
    classDef engine fill:#e2d3bd,stroke:#956a4c,color:#30251c
    classDef output fill:#e2eadf,stroke:#58734b,color:#273b22

    class A,B,C,D,E source
    class F,G,H,I,J,K,L,M engine
    class N,O output
```

Wireshark packet captures support independent packet-level investigation. Supported external records enter the SOC through verified batch ingestion, while original evidence remains separate from normalized records.

---

## MVP Validation Results

**Integrated MVP checkpoint — December 21, 2026**

| Security Events | Alerts | Incidents | High / Critical Incidents |
|:---:|:---:|:---:|:---:|
| **104** | **38** | **20** | **4** |

### Verified Integration Results

- 86 existing application events preserved.
- 18 external security events successfully imported.
- 18/18 external integration checks passed.
- Zero duplicate records added during historical re-import testing.
- Five linked external incidents.
- Five automatically generated external forensic reports.
- 139/139 regression tests passed at the automatic external-report checkpoint.
- SHA-256 evidence integrity verification and tampering detection.

These results represent recorded controlled-laboratory validation checkpoints.

---

## Technology Stack

| Category | Technologies |
|---|---|
| Programming | Python |
| Web Application | Flask, HTML, CSS |
| SOC Dashboard | Streamlit, Plotly |
| Database | SQLite |
| Data Processing | pandas, JSONL, JSON, CSV |
| Security Monitoring | Wazuh, Suricata |
| Network Analysis | Wireshark |
| Server Hardening | UFW, Ubuntu Server |
| Digital Forensics | SHA-256, Chain of Custody |
| Virtual Laboratory | VirtualBox, Kali Linux, Ubuntu Server, Windows |
| Version Control | Git, GitHub |

---

## Repository Structure

```text
mini-soc/
├── web-app/
│   └── Company application and security logging
├── soc-engine/
│   └── Detection, correlation, risk scoring and forensics
├── docs/
│   └── Technical documentation and presentation
└── README.md
```

---

## Quick Start

### Prerequisites

- Python and a virtual environment.
- Flask, Streamlit, pandas, and Plotly dependencies.
- A prepared virtual laboratory for external security testing.
- Authorized access to the repository and evidence package.

### Clone the Repository

```bash
git clone https://github.com/CyberTrace-Labs/mini-soc.git
cd mini-soc
git checkout integration/final-integration
```

### Operational Workflow

1. Configure the local application environment and authorized accounts.
2. Start the company web application.
3. Generate controlled security events.
4. Process and normalize security logs.
5. Execute the detection and correlation components.
6. Launch the SOC dashboard.
7. Investigate incidents and verify associated evidence.

For external evidence integration, configure `CYBERTRACE_EVIDENCE_DIR` and use the supported verification and import components.

Consult the technical documentation for the operational checklist and troubleshooting. Confirm exact dependency installation and startup commands against the checked-out source code.

---

## Documentation

- [Technical Documentation](docs/Last_cybertrace_doc.docx)
- [MVP Presentation](docs/Last_cybertrace.pptx)

<!-- Add the published MVP demo video link here when available. -->

---

## Development Team

### Enshirah Ahmad Khader
**Network Security, Red Team & Digital Forensics**

- Virtual Enterprise Lab Design & Network Segmentation
- Vulnerability Assessment & Authorized Red Team Security Testing
- Wazuh SIEM Deployment & Windows/Linux Endpoint Integration
- Centralized Security Monitoring & Authentication Log Analysis
- Suricata IDS Implementation & Custom Detection Rule Development
- Wireshark Packet Capture & Network Traffic Analysis
- Linux Server Hardening, SSH Access Control & UFW Firewall Security
- Secure Agent Connectivity, TLS Certificate Verification & Network Troubleshooting
- NTP/Chrony Time Synchronization
- Threat Detection Testing, Firewall Validation & Security Retesting
- Multi-Source Security Telemetry Acquisition & Export
- Digital Evidence Acquisition, Preservation & Secure Transfer
- SHA-256 Evidence Integrity Verification & Forensic Backup Validation


### Salma Zakaria Abed
**Security Developer & Blue Team**

- Secure Company Web Application
- Software Security & Access Control
- Automated Log Processing & Event Storage
- Rule-Based Threat Detection Engine
- Incident Correlation Engine
- Attack Timeline Reconstruction
- Risk Scoring & Incident Prioritization
- Digital Forensics Engine
- Multi-File Evidence Mapping & Integrity Verification
- Automated Forensic Report Generation
- Report Integrity Verification & Review Functionality
- Incident Status Management
- Investigation Notes Functionality
- Interactive SOC Dashboard
- Database Migration & Data Preservation
- Automated SOC Processing Worker


### Shared Responsibilities

- Data normalization
- Chain of custody
- Incident investigation
- Final system integration
- Testing and validation
- Documentation and presentation
- External evidence integration
---

## MVP Status & Future Development

CYBER TRACE is currently an integrated Minimum Viable Product (MVP), designed for controlled laboratory security monitoring and evidence-driven investigation.

Future development includes:

- Continuous automated external event ingestion.
- Expanded detection and correlation capabilities.
- End-to-end automated SSH brute-force classification.
- Additional security telemetry sources.
- Improved scalability and deployment capabilities.

The current analytics engine uses explainable, rule-based detection rather than machine learning.

---

## Responsible Use

CYBER TRACE is intended for authorized security monitoring, controlled security testing, and digital forensic investigation.

All security testing must be conducted exclusively within environments where explicit authorization has been granted.

---

### CYBER TRACE

**Detect. Correlate. Investigate. Verify.**

*From Attack to Evidence. From Evidence to Defense.*
---

## Connect With Us

| Team Member | GitHub | LinkedIn |
| --- | :---: | :---: |
| **Enshirah Ahmad Khader** | [![GitHub](https://img.shields.io/badge/GitHub-181717?style=flat-square&logo=github)](https://github.com/enshirah-khader) | [![LinkedIn](https://img.shields.io/badge/LinkedIn-0A66C2?style=flat-square&logo=linkedin)](https://www.linkedin.com/in/enshirah-khader?utm_source=share_via&utm_content=profile&utm_medium=member_ios) |
| **Salma Zakaria Abed** | [![GitHub](https://img.shields.io/badge/GitHub-181717?style=flat-square&logo=github)](https://github.com/sal-x-x) | [![LinkedIn](https://img.shields.io/badge/LinkedIn-0A66C2?style=flat-square&logo=linkedin)](https://www.linkedin.com/in/salma-zakaria-005x?utm_source=share_via&utm_content=profile&utm_medium=member_ios) |
