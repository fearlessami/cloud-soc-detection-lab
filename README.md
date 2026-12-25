# Cloud SOC Detection Lab

A Security Operations Center (SOC) detection lab that simulates cloud audit logs, injects realistic attack scenarios, and detects them with a combination of **detection rules** and **machine learning** — then visualises the results in a dashboard and a **Splunk** app.

Built as a group project for the SecOps course in my Cyber Security degree.

## What it does

- Generates synthetic cloud audit activity for a multi-role organisation (developers, ops, finance, HR, service accounts) across sign-in, storage, IAM and logging services
- Injects three attack scenarios:
  - **A1 — Suspicious login:** brute-force failures followed by a successful login from a foreign IP at night
  - **A2 — Privilege escalation:** policy attachment, access-key creation, backdoor user creation and logging shutdown
  - **A3 — Data exfiltration:** abnormal bulk downloads from sensitive storage buckets
- Detects the attacks with hand-written detection rules and an **Isolation Forest** anomaly-detection model (scikit-learn)
- Produces detection metrics, charts and an HTML dashboard
- Replays audit records over a local HTTPS collector and correlates them with **Wireshark** packet captures
- Ships a **Splunk** app (indexes, props, dashboard views and SPL searches) and **Wazuh** detection rules for the same scenarios
- Runs the simulator and Splunk through **Docker Compose**

## Tech stack

- **Language:** Python (pandas, NumPy, scikit-learn, matplotlib)
- **SIEM / detection:** Splunk (SPL), Wazuh rules
- **Network analysis:** Wireshark / packet correlation
- **Infrastructure:** Docker, Docker Compose

## Skills demonstrated

- SOC detection engineering: turning attack behaviour into rules and measurable detections
- Log analysis and correlation across identity, storage and IAM events
- Applying ML anomaly detection to security telemetry
- Building and verifying a SIEM dashboard end to end

## Team

Group coursework project — built with my SecOps project team.
