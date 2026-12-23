# Intrusence — Architecture, Methodology & Operations Guide

## 1. Overview & Problem Statement
Intrusence is a passive, defensive, real-time Network Security Monitoring and Intrusion Detection Platform built as a B.Tech Cyber Security major project. It captures authorised live network traffic (via Scapy + Npcap/Libpcap), reconstructs bidirectional 5-tuple network flows, extracts a versioned 67-feature CIC-IDS2017-compatible schema, runs two-stage scikit-learn inference (Isolation Forest + Random Forest) on every eligible flow, computes dynamic 0–100 Project Risk Scores, correlates events into incidents, and streams updates to a React SOC dashboard over authenticated FastAPI WebSockets.

## 2. System Architecture & Data Flow
```
Live Traffic (Npcap/Libpcap) / PCAP File / Isolated Demo Simulator
        │
        ▼
Network Interface Manager (psutil + Scapy)
        │
        ▼
Packet Capture Worker (AsyncSniffer + bounded queue)
        │
        ▼
Packet Filtering Engine (validation, sub-ms dedup, direction, exclusions)
        │
        ▼
Bidirectional Flow Manager (5-tuple, Welford O(1) stats, FIN/RST/idle timeouts)
        │
        ▼
Feature Extraction Engine (67-feature versioned schema v2.0.0)
        │
        ▼
Unified Preprocessing (FlowPreprocessor, StandardScaler, schema hash check)
        │
        ├──► Stage 1: sklearn IsolationForest (benign-trained, 0–100 anomaly score)
        └──► Stage 2: sklearn RandomForestClassifier (multiclass attack labels + probas)
        │
        ▼
Combined 4-Way Detection Decision + Local Explainability (z-score × RF importance)
        │
        ▼
Dynamic Risk Engine (30% Severity + 25% Threat Conf + 20% Anomaly + 15% Freq + 10% Asset)
        │
        ▼
Event Correlation Engine (Incident aggregation + deduplicated Alerts + passive recommendations)
        │
        ▼
SQLite (WAL mode, additive migrations) + FastAPI REST + Authenticated WebSockets (/ws/*)
        │
        ▼
React SOC Dashboard (14 views) + PDF/CSV/JSON Report Generator
```

## 3. Operating Modes & Provenance Separation
- **Mode 1 — LIVE (`data_source="live"`):** Genuine packet capture on an authorised host interface via Npcap/Libpcap. Ordinary laptop adapters capture only traffic visible to that interface; organisation-wide visibility requires an authorised SPAN/mirror port or gateway.
- **Mode 2 — PCAP (`data_source="pcap"`):** Offline upload and timestamp-preserving flow reconstruction of `.pcap`/`.pcapng` files.
- **Mode 3 — DEMO (`data_source="demo"`):** Isolated synthetic flow simulator for UI demonstrations. Dashboard queries support strict `data_source` filtering so simulated events never contaminate live monitoring statistics.

## 4. Feature Schema & Preprocessing
- Canonical schema: `backend/flows/feature_schema.py` (`SCHEMA_VERSION = "2.0.0"`, 67 features, SHA-256 hash validated on model load).
- Undocumented/redundant CIC-IDS2017 bulk and subflow columns (`EXCLUDED_FEATURES`) are intentionally excluded rather than silently zero-filled.
- Both training and live inference use `FlowPreprocessor` (`backend/ml/preprocessing.py`), fitted strictly on the 80% training split to prevent data leakage.

## 5. Machine Learning & Combined Decision Logic
Both estimators evaluate every eligible flow (Stage 2 is never gated out by Stage 1):
- Normal anomaly + Benign class → `NORMAL_TRAFFIC`
- Abnormal anomaly + Malicious class → `STRONG_SUSPECTED_ATTACK`
- Normal anomaly + Malicious class → `SUSPECTED_KNOWN_ATTACK`
- Abnormal anomaly + Benign class → `UNCLASSIFIED_ANOMALY`
- Missing/invalid features or unloaded models → `INFERENCE_UNAVAILABLE` (never defaulted to benign)

## 6. Dataset Preparation (Real CIC-IDS2017)
1. Download the CIC-IDS2017 MachineLearningCSV files from the Canadian Institute for Cybersecurity (University of New Brunswick).
2. Place the `.csv` files in `datasets/raw/`.
3. Run:
   ```bash
   python -m backend.scripts.train_models --csv datasets/raw --max-rows 250000
   python -m backend.scripts.validate_models
   ```
4. If `datasets/raw/` is empty, `train_models.py` trains on `datasets/demo/synthetic_cicids2017.csv` and explicitly flags `dataset_type: "synthetic_demo"` + a visible UI warning so synthetic results are never mistaken for real-world benchmarks.

## 7. Security & Roles
- **admin:** Full access — user management, model reload, retention execution, monitoring controls, incident management.
- **analyst:** Start/stop live monitoring, PCAP analysis, alert/incident triage, asset creation, report export.
- **viewer:** Read-only dashboard, analytics, events, and report downloads.
- All WebSocket channels (`/ws/traffic`, `/ws/flows`, `/ws/alerts`, `/ws/statistics`, `/ws/system-health`) authenticate via JWT.

## 8. Known Limitations & Future Enhancements
- Encrypted application payloads (TLS/HTTPS) are inspected via flow metadata only; deep payload attacks cannot always be distinguished without TLS termination or endpoint telemetry.
- Local SQLite and in-memory login rate limiting target single-node deployment; production scale should use PostgreSQL + Redis.
- Passive defensive mode only — no automated firewall rule changes or host isolation.
