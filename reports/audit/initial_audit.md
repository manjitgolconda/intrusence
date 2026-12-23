# Intrusence — Initial Complete Project Audit (Phase 9)

**Audit Date**: 2026-12-23  
**Auditor**: Senior Cybersecurity Architect / ML Engineer (manual GSD + Roo Code Architect + Ralph Loop pass)  
**Repository**: `d:\intrusence-main`

## 1. Executive Summary
The existing Intrusence repository is a well-structured, functional full-stack SOC platform with genuine Scapy packet capture, bidirectional flow reconstruction, SQLite WAL persistence, FastAPI REST + WebSocket APIs, a 14-page React/Vite/Tailwind dashboard, PDF/CSV/JSON reporting, and **50/50 passing baseline automated tests** (plus clean `tsc --noEmit`).  
However, it currently runs on a **synthetic demonstration ML model (`v2.0-synthetic_demo`)**, contains **critical CICFlowMeter feature-semantics mismatches**, has a **naive training script** vulnerable to missing attacks and lacking a validation split/duplicate-group isolation, and is missing several Phase 13–16 advanced intelligence, security hardening, research evaluation, and UI features.

All 8 official **CIC-IDS2017** CSV files (~884.6 MB total) are confirmed present inside `datasets/raw/`.

## 2. Verification of Existing Project Claims (Section 2)
| Component | Status | Verification Evidence |
|---|---|---|
| React + Vite + Tailwind dashboard | VERIFIED | `frontend/package.json` (React 19, Vite 8, Tailwind v4); `tsc --noEmit` exits 0 |
| 14 SOC frontend pages | VERIFIED | 14 protected pages + Login in `frontend/src/App.tsx` |
| FastAPI backend + SQLAlchemy + SQLite WAL | VERIFIED | `backend/main.py`, `backend/db/session.py` (`PRAGMA journal_mode=WAL`), `ainids.db` populated |
| JWT auth + RBAC helpers | PARTIAL | JWT + `require_admin` / `require_analyst_or_admin` exist, but two routers leave mutations open to `viewer` (see Finding #6) |
| Scapy + Windows Npcap integration | VERIFIED | Scapy 2.6.1, `C:\Windows\System32\Npcap\wpcap.dll` detected |
| Network interface management & filtering | VERIFIED | `Ethernet 3` UP (`10.101.187.15`, `capture_supported=True`), `PacketFilter` with sub-ms dedup |
| Bidirectional flow reconstruction | VERIFIED | `FlowManager` with 5-tuple LRU + Welford O(1) stats |
| 67-feature schema | PARTIAL | `feature_schema.py` v2.0.0 exists, but contains semantic mismatches vs real CIC-IDS2017 (see Finding #2) |
| Isolation Forest & Random Forest pipelines | PARTIAL | Genuine sklearn estimators used in `model_manager.py`, **currently trained on `synthetic_cicids2017.csv`** |
| Dynamic risk scoring, correlation, explainability | VERIFIED (Baseline) | `risk_engine.py`, `correlation_engine.py`, `explainability.py` (z-score×RF importance — upgradeable to tree-path/TreeSHAP) |
| Incident management & WebSockets | VERIFIED | `incidents.py`, `/ws/{channel}` with JWT validation |
| PDF, CSV, JSON reporting | VERIFIED | `report_service.py` + `reports.py` tested in `test_live_pipeline.py` |
| Windows startup scripts | VERIFIED | `setup_windows.bat`, `start_intrusence.bat`, `stop_intrusence.bat` present |
| 50 automated tests | VERIFIED | `python -m pytest -v --tb=short` → 50 passed, 0 failed |

## 3. Database State Snapshot (`ainids.db`)
- `users`: 2 | `traffic_events`: 389 | `network_flows`: 149 | `incidents`: 51 | `incident_history`: 51
- `alerts`: 103 | `alert_audit_log`: 0 | `models`: 6 | `monitoring_sessions`: 8 | `traffic_statistics`: 30
- `network_interfaces`: 1 | `audit_logs`: 12 | `reports`: 6 | `assets`: 0 | `datasets`: 0 | `system_settings`: 0 | `system_health`: 0

## 4. Concrete Findings & Defects to Resolve

### Finding 1 — Synthetic Model Active in Live Mode (CRITICAL)
- `models/model_metadata.json` shows `model_version: "v2.0-synthetic_demo"`, `dataset_type: "synthetic_demo"`, trained on `synthetic_cicids2017.csv`.
- `backend/ml/model_manager.py` loads `models/` blindly with no distinction between `demo_only` synthetic models and validated benchmark-trained models. Live Mode must strictly refuse synthetic fallback and display `LIVE CAPTURE ACTIVE / ML DETECTION UNAVAILABLE` when no validated real-data model is active.

### Finding 2 — CICFlowMeter vs `feature_extractor.py` Semantic Mismatches (CRITICAL)
Preliminary inspection of `Tuesday-WorkingHours.pcap_ISCX.csv` (5,000 rows) revealed:
- **TCP flag columns** (`FIN Flag Count`, `SYN Flag Count`, `RST Flag Count`, `PSH Flag Count`, `ACK Flag Count`, `URG Flag Count`, `CWE Flag Count`, `ECE Flag Count`, `Fwd PSH Flags`, `Bwd PSH Flags`) appear as **`{0, 1}` binary indicators** in CIC-IDS2017 rather than cumulative packet counts. `feature_extractor.py` currently emits raw packet counts (e.g., `ACK Flag Count = 500`), causing severe train/live skew.
- **`Down/Up Ratio`** appears as integer floor division (`bwd_pkts // fwd_pkts`) in CIC-IDS2017, whereas `feature_extractor.py` computes floating-point division (`bwd_pkts / fwd_pkts`).
- **Constant-zero columns** (`Bwd PSH Flags`, `Bwd URG Flags`, `CWE Flag Count` — plus bulk features) must be verified across all ~2.83M rows in Phases 10–11 and excluded if zero-variance.
- **`Average Packet Size` vs `Packet Length Mean`**: Sample rows show `Average Packet Size` ≠ `Packet Length Mean` (CICFlowMeter divides sum by `total_pkts` vs `total_pkts + 1` quirk). Exact semantics will be audited in Phase 11.
- **Flow timeout mismatch**: `CaptureManager` hardcodes `idle_timeout_s=30.0`, `max_duration_s=300.0`, whereas CICFlowMeter uses `idle_timeout_s=120.0`.

### Finding 3 — Naive Training Script (`backend/scripts/train_models.py`) (HIGH)
- `load_csvs_chunked()` takes only the **first** `per_file_cap` rows per CSV (`max_rows=250_000` → ~31k rows/file), systematically missing attack classes occurring later in large files (e.g., `Heartbleed`, `Infiltration`, `Web Attacks`, `DDoS`).
- Only performs an 80/20 split (no dedicated validation split for hyperparameter/threshold tuning).
- No duplicate-group / conflicting-label analysis across files before splitting.
- Overwrites `models/` in-place without versioned directories, artifact checksums, or rollback capability.

### Finding 4 — Legacy v1 Model Files & Scripts (MEDIUM)
- `backend/services/ml_pipeline.py`, `backend/services/stage1_isolation_forest.py` (`NumpyIsolationForest`), and `backend/services/stage2_random_forest.py` (`NumpyCentroidClassifier`) remain alongside legacy `models/stage1_isolation_forest.joblib`, `models/stage2_random_forest.joblib`, and `models/scaler.joblib`.
- Existing unit tests (`test_ml_pipeline.py`, `test_classifier.py`) cover those modules, so they must remain isolated from live inference (never loaded by `ModelManager`) and kept strictly for backward compatibility.

### Finding 5 — Risk Band & Threshold Inconsistency (MEDIUM)
- `frontend/src/pages/Dashboard.tsx` `RiskGauge` uses thresholds `30 / 60 / 80`, whereas `backend/services/risk_engine.py` defines `0–24 LOW, 25–49 MEDIUM, 50–74 HIGH, 75–100 CRITICAL`.
- `backend/config/settings.py` defaults `ALERT_THRESHOLD = 30` instead of `25`.

### Finding 6 — Security, RBAC & Data-Source Isolation Gaps (HIGH)
- `backend/api/routers/events.py` (`PATCH /api/alerts/{alert_id}/status`) uses `get_current_user` instead of `require_analyst_or_admin`, permitting read-only `viewer` accounts to mutate alert status.
- `backend/api/routers/ml.py` (`POST /api/ml/simulate/start` and `/stop`) uses `get_current_user` instead of `require_analyst_or_admin`.
- `backend/api/routers/analytics.py` lacks `data_source` query filtering across all 5 endpoints (mixing `demo` and `live` data).
- `backend/api/routers/dashboard.py` does not filter `alert_q` by `data_source`.
- `backend/main.py` CORS configures `allow_methods=["*"]` and `allow_headers=["*"]`.
- `backend/scripts/seed_demo_data.py` uses hardcoded default passwords (`AdminPassword123!`, `AnalystPassword123!`) without forcing password change.

### Finding 7 — Missing Phase 13–16 Capabilities (PLANNED)
- Flow Investigation 13-stage journey API & page.
- Passive Network Topology API & interactive visualisation page.
- Model Drift Monitoring service (PSI/KS/OOR/prediction distribution) & UI.
- Incident Timeline & Analyst Feedback storage/export (separate from auto labels).
- Asynchronous TreeSHAP / exact RF tree-path explainability.
- Reproducible Research Evaluation Suite (Experiments 1–7, 20 PNG/SVG/PDF graphs, CSV/MD/PDF reports).
- Configurable performance benchmark harness (`5m/15m/30m/1h/6h`).
- New SOC frontend pages & operational state badges (`MODEL VALIDATED`, `MODEL UNAVAILABLE`, `DEMO MODE`, `LIVE MODE`, `PCAP MODE`, etc.).
- Utility `.bat` scripts (`inspect_dataset.bat`, `train_official_models.bat`, `validate_official_models.bat`, `run_all_tests.bat`, `run_benchmark.bat`, `generate_research_reports.bat`, `system_diagnostics.bat`).

## 5. Raw Dataset Confirmed Present (`datasets/raw/`)
| File | Size (MB) |
|---|---|
| `Monday-WorkingHours.pcap_ISCX.csv` | 168.73 |
| `Tuesday-WorkingHours.pcap_ISCX.csv` | 128.82 |
| `Wednesday-workingHours.pcap_ISCX.csv` | 214.74 |
| `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` | 49.61 |
| `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` | 79.25 |
| `Friday-WorkingHours-Morning.pcap_ISCX.csv` | 55.62 |
| `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` | 73.34 |
| `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` | 73.55 |

All 8 official CIC-IDS2017 capture periods are present. Note duplicate `Fwd Header Length` header column in all 8 files and leading/trailing whitespace on column names.

## 6. Stage A Execution Order
1. Install `matplotlib`.
2. **Phase 10**: Full chunked ingestion, cleaning, deduplication, conflict analysis, SHA-256 manifest, and plots (`backend/ml/dataset_processor.py`).
3. **Phase 11**: Feature compatibility validation across all ~2.83M rows + deterministic Scapy PCAP validation + schema v3.0.0 fixes (`backend/ml/feature_validator.py`).
4. **Phase 12**: Archive `v2.0-synthetic_demo`, upgrade `FlowPreprocessor`, leakage-aware 70/15/15 split, genuine `IsolationForest` + `RandomForestClassifier` training & validation tuning, hybrid test-set evaluation, and `models/v3.0-cicids2017/` + `models/registry.json`.
