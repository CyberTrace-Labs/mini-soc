<div align="center">

# CYBER TRACE

### From Attack to Evidence. From Evidence to Defense.

**Purple Teaming · Mini SOC · Digital Forensics**

![Status](https://img.shields.io/badge/Status-In_Development-475569?style=flat-square)
![Python](https://img.shields.io/badge/Language-Python-3776AB?style=flat-square)
![Approach](https://img.shields.io/badge/Approach-Purple_Team-7C3AED?style=flat-square)

</div>

---

## Project Overview

CYBER TRACE is a proposed integrated cybersecurity platform that brings offensive security, defensive monitoring, and digital investigation together within an isolated virtual enterprise laboratory.

The project follows the complete security incident lifecycle: assessing vulnerabilities, simulating authorized attacks, detecting suspicious activity, reconstructing incidents from digital evidence, implementing security controls, and validating their effectiveness through repeatable tests.

Its central contribution is a custom event correlation and incident reconstruction engine that transforms fragmented security events into explainable investigations.

## Core Capabilities

| Module | Planned capability |
| --- | --- |
| Asset Discovery | Identify network assets, services, and exposed ports. |
| Threat Detection | Monitor network and endpoint security events. |
| Event Correlation | Associate related events using timestamps, assets, and identifiers. |
| Attack Replay | Reconstruct observed incidents through an interactive timeline. |
| Digital Evidence | Preserve evidence metadata and verify file integrity using SHA-256. |
| Defense Validation | Compare security test outcomes before and after remediation. |
| SOC Dashboard | Visualize incidents, evidence, risk, and validation results. |

## System Architecture

```mermaid
flowchart TD
    A[Authorized Security Testing] --> B[Virtual Enterprise Lab]
    B --> C[Security Logs and Network Evidence]
    C --> D[CYBER TRACE Engine]
    D --> E[Event Correlation and Reconstruction]
    E --> F[SOC Dashboard and Investigation]
    F --> G[Remediation and Defense Validation]
    G -->|Retest| B
```

## Security Methodology

| Phase | Objective |
| --- | --- |
| Build | Establish the isolated lab and document its security baseline. |
| Attack | Perform controlled and authorized security assessments. |
| Detect | Collect security alerts and supporting observations. |
| Investigate | Correlate events and reconstruct incidents. |
| Defend | Remediate vulnerabilities and strengthen security controls. |
| Retest | Repeat equivalent tests under documented conditions. |
| Validate | Measure effectiveness and report remaining weaknesses. |

## Technology Stack

| Domain | Proposed technologies |
| --- | --- |
| Infrastructure | VirtualBox or VMware, Kali Linux, Ubuntu, Cisco Packet Tracer |
| Security Assessment | Nmap, Burp Suite, OWASP Juice Shop, GoPhish |
| Monitoring | Wireshark, Wazuh, Suricata |
| Digital Investigation | PCAP, static and dynamic analysis of safe samples, VirusTotal, SHA-256 |
| Software Development | Python, SQLite, Streamlit, Plotly |
| Security Frameworks | MITRE ATT&CK, OWASP, CIA Triad |
| Collaboration | Git, GitHub |

The final technology stack will depend on laboratory resources and implementation feasibility.

## Security Scenarios and Defense Validation

| Test scenario | Proposed security control | Validation |
| --- | --- | --- |
| Exposed network services | Firewall and service hardening | Repeat network assessment |
| SQL injection | Parameterized queries | Repeat authorized web tests |
| Broken access control | Server-side authorization | Verify access restrictions |
| Unauthorized file access | Least privilege and Linux permissions | Verify file access |
| Suspicious file changes | File integrity monitoring | Verify detection |
| Simulated phishing | Awareness and email security controls | Repeat controlled assessment |

Selected scenarios will be evaluated using detection rate, false positive rate, correlation accuracy, detection time, and remediation effectiveness. Results will be published after testing; no security improvements are claimed before validation.

## Development Roadmap

- [x] Define project concept and name.
- [x] Create GitHub repository.
- [ ] Establish repository structure and laboratory environment.
- [ ] Implement security baseline and controlled test scenarios.
- [ ] Configure monitoring and evidence collection.
- [ ] Develop the correlation and reconstruction engine.
- [ ] Build the interactive SOC dashboard.
- [ ] Apply defenses and validate their effectiveness.
- [ ] Complete technical documentation and final demonstration.

## Development Team

| Team member | GitHub |
| --- | --- |
| Enshirah Ahmad Khader | [ensherahkhader4](https://github.com/ensherahkhader4) |
| Salma Zakaria Abed | [sal-x-x](https://github.com/sal-x-x) |

**Project:** Cybersecurity Diploma Graduation Project  
**Institution:** HU

## Ethical and Legal Notice

All security assessments are restricted to explicitly authorized, isolated laboratory systems using synthetic data and test accounts. Credentials, sensitive logs, private keys, and unsafe malware samples must not be committed to this repository.

---

<div align="center">

**CYBER TRACE**

*Every attack leaves evidence. Every defense must be validated.*

</div>
