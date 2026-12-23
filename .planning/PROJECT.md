# Intrusence — Project Context (GSD)

## Overview
**Project**: Intrusence — Intelligent Network Security Monitoring and Intrusion Detection Platform  
**Stage**: Phases 9–16 (Genuine CIC-IDS2017 ML Training, Real-Time Detection, Advanced Intelligence, Performance Optimisation, Research Validation, and Final Deployment)  
**Target Outcome**: Transform Intrusence from a synthetic-trained demonstration platform (`v2.0-synthetic_demo`) into a genuine, benchmark-trained, real-time network intrusion detection platform with reproducible research evidence.

## Verified Environment & Hardware
- **OS**: Windows (Microsoft Store Python 3.13.14)
- **CPU**: 8 logical cores (target: Intel Core i5-11320H class)
- **RAM**: 16.95 GB total (~4.53 GB free at audit start) — requires chunked processing and `float32`
- **Disk**: 345.34 GB free on `D:`
- **Node.js**: v26.4.0, npm 11.17.0
- **Packet Capture**: Scapy 2.6.1 + Windows Npcap (`C:\Windows\System32\Npcap\wpcap.dll` detected)
- **Primary Live Interface Observed**: `Ethernet 3` (`UP`, `capture_supported=True`, IPv4 `10.101.187.15`)
- **Python Packages**: `scikit-learn 1.9.1`, `pandas 3.0.6`, `numpy 2.5.3`, `scipy 1.18.1`, `fastapi 0.115.0`, `psutil 7.0.0`, `reportlab 4.2.4`, `pytest 8.3.3`

## Extension Availability Audit
- **GET SHIT DONE (GSD)**: Native CLI/extension not installed. Executed manually via persistent `.planning/{PROJECT,REQUIREMENTS,ROADMAP,STATE,DECISIONS,VERIFICATION}.md`.
- **Roo Code**: Native extension modes not installed. Executed manually via structured Architect / Code / Debug passes.
- **Ralph Loop**: Native extension not installed. Executed manually via bounded Plan → Implement → Test → Inspect → Fix → Retest → Verify → Document cycles (max 10 iterations per task).

## Baseline Status (Verified Against Actual Repository)
- React 19 + Vite 8 + Tailwind CSS v4 dashboard with **14 routed SOC pages** (`Dashboard`, `NetworkInterfaces`, `LiveTraffic`, `ActiveFlows`, `ThreatDetection`, `Events`, `Alerts`, `Incidents`, `Analytics`, `MLAnalytics`, `Assets`, `Reports`, `AuditLogs`, `Settings`) plus `Login`.
- FastAPI backend with SQLAlchemy 2.0 + SQLite WAL (`ainids.db` preserved with existing rows: 2 users, 389 traffic_events, 149 network_flows, 51 incidents, 103 alerts, 6 models, 8 monitoring_sessions, 30 traffic_statistics, 12 audit_logs, 51 incident_history, 6 reports).
- Scapy `AsyncSniffer` live capture, Npcap detection, interface management, packet filtering, bidirectional 5-tuple flow reconstruction (`FlowManager`), 67-feature schema v2.0.0 (`feature_schema.py`).
- Genuine `sklearn.ensemble.IsolationForest` and `sklearn.ensemble.RandomForestClassifier` artifacts exist in `models/` **but trained on synthetic demo data (`v2.0-synthetic_demo`)**.
- Official **CIC-IDS2017** CSV files (8 files, ~884.6 MB total) confirmed present in `datasets/raw/`.
- Automated tests: **50/50 pytest passing**; frontend `tsc --noEmit` exits 0.
- Windows startup scripts: `setup_windows.bat`, `start_intrusence.bat`, `stop_intrusence.bat`.
