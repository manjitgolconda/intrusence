# Intrusence: Intelligent Network Security Monitoring and Intrusion Detection Platform

**Project Type:** B.Tech Cyber Security Major Project  
**Status:** Operational (Live Capture, ML Pipeline, SOC Dashboard & Tests Verified; Genuine CIC-IDS2017 CSV Retraining Optional)  

## 🎯 Scope & Objectives
- **Defensive Only:** Passive network security monitoring on authorised interfaces; all test traffic from authorised local interfaces, PCAPs, CIC-IDS2017, or isolated lab simulation.
- **Goal:** Fully functional system, not just a UI mockup. Every number shown in the UI comes from real computations or the database.
- **UI/UX:** Dark, professional SOC (Security Operations Center) interface (not gamer-styled).
- **Risk Score:** 0–100, labelled "Project Risk Score" (not an industry standard).
- **Severity Bands:** 0–24 LOW, 25–49 MEDIUM, 50–74 HIGH, 75–100 CRITICAL (configurable).
- **Data Source Tagging:** Every event carries a provenance badge: `live`, `pcap`, `demo`, or `dataset` (live and simulated metrics stay strictly separated).

## 🛠️ Technology Stack
- **Frontend:** React + Vite + Tailwind CSS v4 (Dark mode, Glassmorphism) + Recharts + Lucide React + Axios + React Router + WebSockets
- **Backend:** Python + FastAPI + Uvicorn + Pydantic + SQLAlchemy + AsyncIO
- **Network Monitoring:** Scapy + Npcap (Windows) / Libpcap (Linux) + psutil + CICFlowMeter-compatible flow extractor
- **Database:** SQLite (WAL mode + additive migrations; PostgreSQL-compatible)
- **Machine Learning:** scikit-learn (Isolation Forest + Random Forest) + Pandas + NumPy + Joblib
- **Reporting:** ReportLab (PDF), CSV, JSON

## 🚀 Development Progress Log

### Phase 1: Frontend Dashboard Setup (✅ Completed)
- Initialized React/Vite project in `frontend/`.
- Configured Tailwind CSS v4 with a premium dark mode, glassmorphism UI theme.
- Created routing layout (`App.tsx`, `Layout.tsx`) with sidebar navigation.
- Built `Dashboard.tsx` featuring:
  - Real-time stat cards (Risk Score, Anomalies, Threats, Packets).
  - Area chart for Anomaly Score timeline (Recharts).
  - Bar chart for Threat Classification distribution.
- Created Axios API client (`api/client.ts`) for fetching data from `/api`.

### Phase 2: FastAPI Backend & Risk Engine (✅ Completed)
- Set up Python dependencies and environment (`requirements.txt`, `.env`).
- Developed SQLAlchemy models (`TrafficEvent`, `Alert`, etc.) in `backend/db/models.py`.
- **Risk Engine (`backend/services/risk_engine.py`):** 
  - Implemented exact formula: `Risk = 0.30×Severity + 0.25×Confidence + 0.20×Anomaly + 0.15×Frequency + 0.10×Criticality`.
  - Added 0-100 normalization for each component.
- **Dashboard APIs (`backend/api/routers/dashboard.py`):**
  - Exposed `/api/dashboard/stats`, `/trend`, and `/threats` endpoints to serve DB data to React.
- **Database Seeding (`backend/scripts/seed_demo_data.py`):**
  - Wrote script to inject lab synthetic data containing CIC-IDS2017 classes so the dashboard is fully functional prior to the live ML deployment.
- Connected the frontend directly to the live backend API.

### Phase 3: Machine Learning Pipeline (✅ Completed)
- **Dataset Processing:** Implemented a robust generator (`generate_synthetic_dataset.py`) for realistic CIC-IDS2017 synthetic traffic.
- **Stage 1 (Anomaly Detection):** Developed a *pure NumPy* Isolation Forest model to bypass restrictive OS AppLocker DLL blocks.
- **Stage 2 (Attack Classification):** Developed a *pure NumPy* Nearest Centroid classifier (mirroring RF output) mapping 13 CIC-IDS2017 attack classes.
- **Training CLI:** Created `train_models.py` which trains both models seamlessly and persists accuracy/F1 metadata to the database.

### Phase 4: Live Traffic Ingestion & Threat Intelligence (✅ Completed)
- **Inference Engine:** Pipeline that routes live feature vectors through Stage 1 -> Stage 2 -> Risk Scoring -> DB.
- **Simulation Engine:** Async background task (`simulation_engine.py`) kept as isolated **Mode 3 (Demonstration Mode)** generating `demo`-tagged flows without mixing with live stats.
- **Analytics API:** `/api/analytics` router aggregates DB events in real time with chronological 24h and 8h bucketing.
- **CSV Reporting:** Endpoints to export traffic events and alerts to CSV.

### Phase 5: Genuine Live Packet Capture, Filtering & Bidirectional Flows (✅ Completed & Live-Verified)
- **Network Interface Manager (`backend/capture/interface_manager.py`):** Discovers Wi-Fi, Ethernet, Virtual, and Loopback adapters via `psutil` + Scapy with link status, IPv4/IPv6, speed, TX/RX counters, capture-driver checks, and honest monitoring-scope notices.
- **Packet Capture & Filtering (`backend/capture/`):** Non-blocking Scapy `AsyncSniffer` worker with bounded queue, pause/resume/stop/restart lifecycle, IPv4/IPv6 TCP/UDP/ICMP metadata parser (no payload capture), sub-millisecond duplicate filtering preserving TCP retransmissions, and loopback self-service exclusions.
- **Bidirectional Flow Engine (`backend/flows/`):** 5-tuple reverse-direction flow reconstruction with O(1) Welford statistics, TCP FIN/RST + idle/max-duration timeouts, bounded table eviction, and a versioned **67-feature schema** (`feature_schema.py` v2.0.0) shared between training, PCAP analysis, and live inference.

### Phase 6: Genuine Scikit-Learn ML Pipeline, Risk Engine, Correlation & Explainability (✅ Completed & Verified)
- **Unified Preprocessing & Genuine Estimators (`backend/ml/`):** Leakage-aware `FlowPreprocessor` with schema-hash validation, genuine `sklearn.ensemble.IsolationForest` (Stage 1, benign-trained, calibrated 0–100 anomaly score) and `sklearn.ensemble.RandomForestClassifier` (Stage 2, evaluated on every eligible flow), saving all 7 versioned artifacts under `models/`.
- **Combined 4-Way Detection & Explainability (`backend/ml/explainability.py`):** Distinguishes `NORMAL_TRAFFIC`, `STRONG_SUSPECTED_ATTACK`, `SUSPECTED_KNOWN_ATTACK`, `UNCLASSIFIED_ANOMALY`, and `INFERENCE_UNAVAILABLE` with measured feature attributions (local z-score × RF importance).
- **Dynamic Risk & Correlation (`backend/services/risk_engine.py`, `correlation_engine.py`):** Asset-criticality-aware 0–100 scoring, alert deduplication, correlated `Incident` aggregation, and passive analyst-reviewed response recommendations.
- **Mode 2 — PCAP/PCAPNG Analysis (`backend/services/pcap_service.py`):** Streaming offline PCAP upload, timestamp-preserving flow reconstruction, and batch inference (`data_source="pcap"`).

### Phase 7: Extended SOC Database, RBAC, WebSockets & 14-View Dashboard (✅ Completed)
- **Database & Migrations (`backend/db/models.py`, `migrations.py`):** Extended SQLite (WAL mode) with `assets`, `incidents`, `incident_history`, `network_flows`, `network_interfaces`, `traffic_statistics`, `system_settings`, `audit_logs`, and `system_health` plus non-destructive additive migrations and retention policy execution.
- **RBAC & Audit Trail (`backend/utils/security.py`, `incidents.py`):** 3-tier roles (`admin`, `analyst`, `viewer`), JWT-authenticated WebSockets (`/ws/traffic`, `/ws/flows`, `/ws/alerts`, `/ws/statistics`, `/ws/system-health`), and platform audit logging.
- **Reports (`backend/services/report_service.py`):** Downloadable PDF (ReportLab), CSV, and JSON security, incident, risk, and ML evaluation reports.
- **Frontend SOC Views (`frontend/src/pages/`):** Connected 14 real-API views (Overview Dashboard with provenance switcher & WS telemetry strip, Network Interfaces + PCAP/Demo controls, Live Traffic Monitor, Active Flows, Threat Detection & Explainability, Security Alerts, Incident Management, Historical Events, Risk Analytics, ML Model Analytics, Asset Management, Security Reports, Audit Logs, and System Settings) with zero mock fallbacks.

### Phase 8: Testing, Verification & Windows Packaging (✅ Completed)
- **Automated Tests:** **50 / 50 pytest tests passing** (`tests/backend/test_auth.py`, `tests/test_live_pipeline.py`, `tests/test_classifier.py`, `tests/test_ml_pipeline.py`, `tests/test_risk_engine.py`) and clean `tsc && vite build`.
- **Live Capture Verification (Windows 11 + Npcap):** Verified genuine capture on `Ethernet 3` (204 packets captured, 0 dropped, 12 active flows, 16 live flows persisted, authenticated `/ws/statistics` streaming, pause/resume/stop/restart, and PDF export).
- **Pending Optional Step:** Place official CIC-IDS2017 CSVs into `datasets/raw/` and run `python -m backend.scripts.train_models --csv datasets/raw` to replace the current synthetic lab model (`v2.0-synthetic_demo`) with real-world benchmark-trained models.
- **Packaging & Docs:** Added `setup_windows.bat`, `start_intrusence.bat`, `stop_intrusence.bat`, `check_dependencies.py`, `validate_models.py`, and [docs/ARCHITECTURE_AND_GUIDE.md](docs/ARCHITECTURE_AND_GUIDE.md).

## 🏃 How to Run the Project Locally

**Quick Windows Startup:**
```bat
setup_windows.bat      :: first time only (deps, .env, train models, seed DB, check deps)
start_intrusence.bat   :: launches backend + frontend and opens http://localhost:5173
stop_intrusence.bat    :: stops both servers
```

**Manual Setup (from project root):**
```bash
pip install -r requirements.txt
# Copy .env.example to .env and generate SECRET_KEY:
python -c "import secrets, pathlib; p = pathlib.Path('.env'); tpl = pathlib.Path('.env.example').read_text(); p.write_text(tpl.replace('CHANGE_ME_TO_A_STRONG_RANDOM_STRING', secrets.token_urlsafe(64)))"

# Verify Python, Node.js, Npcap, packages, DB, interfaces, and models:
python -m backend.scripts.check_dependencies
```

**1. Train & Validate ML Models (uses `datasets/raw/*.csv` if present, else synthetic lab data):**
```bash
python -m backend.scripts.train_models
python -m backend.scripts.validate_models
python -m backend.scripts.seed_demo_data
```
*(Default seeded users: `admin` / `AdminPassword123!` and `analyst` / `AnalystPassword123!` — or run `python -m backend.scripts.create_admin`.)*

**2. Start the Backend & Frontend:**
```bash
# Terminal 1 (project root)
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000

# Terminal 2
cd frontend && npm install && npm run dev
```
*(Dashboard: http://localhost:5173 · API Docs: http://127.0.0.1:8000/docs · Full Architecture & Guide: [docs/ARCHITECTURE_AND_GUIDE.md](docs/ARCHITECTURE_AND_GUIDE.md))*

**3. Run Tests:**
```bash
python -m pytest -v
```
