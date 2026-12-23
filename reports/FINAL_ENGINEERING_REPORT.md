# Intrusence — Final Engineering Report (Phases 9–16)

**Project**: Intrusence — Intelligent Network Security Monitoring and Intrusion Detection Platform  
**Date**: 2026-12-23  
**Active Model**: `v3.0-cicids2017` (validated genuine scikit-learn Isolation Forest + Random Forest)  
**Active Feature Schema**: `v3.0.0` (`hash=f2719ca3d5ddae5f`, 65 verified compatible features)

---

## 1. Original Project Condition
At audit start (`reports/audit/initial_audit.md`), Intrusence had a working React 19 / Vite 8 / Tailwind v4 dashboard (14 routes), FastAPI + SQLAlchemy + SQLite WAL backend, Scapy + Windows Npcap live capture (`Ethernet 3`), bidirectional 5-tuple flow reconstruction, PDF/CSV/JSON reporting, 3 Windows `.bat` scripts, and **50/50 passing baseline tests** (`tsc --noEmit` exit 0). However, its active ML model was **`v2.0-synthetic_demo`**, trained on synthetic lab data (`synthetic_cicids2017.csv`).

## 2. Problems Discovered
1. **Synthetic model active in Live Mode** with no guard blocking synthetic fallback.
2. **CICFlowMeter vs live feature-extractor semantic mismatches** verified across all 2,830,743 CIC-IDS2017 rows:
   - All 10 TCP flag columns are strictly binary `{0, 1}` presence indicators in CIC-IDS2017 (not cumulative counts).
   - `Down/Up Ratio` is integer floor division (`bwd // fwd`) in CIC-IDS2017.
   - `Bwd PSH Flags` and `Bwd URG Flags` are constant `0` (zero variance) across all 2.83M rows.
   - 35 negative overflow rows exist in `Fwd Header Length` in the raw CSVs.
3. **Naive training script** (`train_models.py`) previously capped the first `per_file_cap` rows per CSV, missing late-file attacks, lacking a validation split, lacking exact-duplicate isolation, and overwriting `models/` in place without checksums or rollback.
4. **Risk band mismatch**: frontend `RiskGauge` used `30/60/80` and `settings.py` used `ALERT_THRESHOLD=30` vs backend `risk_engine.py`'s `25/50/75`.
5. **Security / RBAC / Isolation gaps**: `PATCH /api/alerts/{id}/status` and `POST /api/ml/simulate/*` allowed `viewer` role; `analytics.py` lacked `data_source` filters; `dashboard.py` `alert_q` lacked `data_source` filtering; CORS allowed wildcard methods/headers; `seed_demo_data.py` lacked env-var passwords and `must_change_password`.

## 3. Files Created
- **Planning (GSD)**: `.planning/{PROJECT,REQUIREMENTS,ROADMAP,STATE,DECISIONS,VERIFICATION}.md`
- **Audit**: `reports/audit/{initial_audit.md,baseline_tests.json,development_checklist.md}`
- **Backend ML & Services**: `backend/ml/{dataset_processor.py,feature_validator.py,training_pipeline.py,drift_monitor.py,research_experiments.py}`, `backend/services/topology_service.py`
- **Backend Routers**: `backend/api/routers/{topology.py,research.py}`
- **Scripts**: `backend/scripts/{run_benchmark.py,verify_live_capture.py}`
- **Frontend Pages (5 new, total 19 SOC pages + Login)**: `FlowInvestigation.tsx`, `NetworkTopology.tsx`, `DatasetManagement.tsx`, `ResearchEvaluation.tsx`, `SystemPerformance.tsx`
- **Tests**: `tests/test_phase10_16.py`
- **Windows Batch Scripts**: `inspect_dataset.bat`, `train_official_models.bat`, `validate_official_models.bat`, `run_all_tests.bat`, `run_benchmark.bat`, `generate_research_reports.bat`, `system_diagnostics.bat`
- **Datasets & Artifacts**: `datasets/processed/*`, `datasets/splits/*`, `models/v2.0-synthetic_demo/*`, `models/v3.0-cicids2017/*`, `models/registry.json`
- **Reports**: `reports/dataset/*` (8 files), `reports/features/*` (2 files), `reports/research/*` (20× PNG/SVG/PDF graphs, 4 CSV tables, JSON, MD, `research_results.pdf`), `reports/benchmarks/*` (`benchmark_results.json`, `system_health_report.md`, `live_verification.json`)

## 4. Files Modified
- `backend/flows/{feature_schema.py,feature_extractor.py}`
- `backend/ml/{preprocessing.py,model_manager.py,explainability.py}`
- `backend/db/{models.py,migrations.py}`
- `backend/config/settings.py`, `backend/main.py`, `backend/schemas/auth.py`
- `backend/services/{inference_engine.py,correlation_engine.py,pcap_service.py}`
- `backend/capture/capture_manager.py`
- `backend/api/routers/{monitoring.py,ml.py,incidents.py,events.py,analytics.py,dashboard.py,auth.py,system.py}`
- `backend/scripts/seed_demo_data.py`
- `frontend/src/{App.tsx,components/Layout.tsx,pages/Dashboard.tsx,pages/MLAnalytics.tsx,pages/Incidents.tsx}`
- `tests/test_live_pipeline.py`
- `start_intrusence.bat`

## 5. Dataset Statistics (Official CIC-IDS2017)
- **Source**: `MachineLearningCSV` — 8 official capture periods present (843.66 MB), raw files preserved untouched with SHA-256 checksums in `reports/dataset/dataset_inventory.json`.
- **Raw records**: `2,830,743` (`2,273,097` BENIGN = `80.30%`, `557,646` Malicious = `19.70%`).
- **Cleaned deduplicated records**: `2,498,105` (`2,072,961` BENIGN = `82.98%`, `425,144` Malicious = `17.02%`).
- **Removed**: `326,340` exact duplicate rows (16-byte `blake2b` row hashes), `719` ambiguous conflicting-label rows (ultra-rare classes protected), `0` missing labels.
- **Missing / Infinite**: `1,358` NaN + `4,376` `+Inf` cells kept as `float32 NaN` for train-only median imputation.
- **Rare classes 100% preserved**: `Heartbleed=11`, `Web Attack-SQL Injection=21`, `Infiltration=36`, `Web Attack-XSS=652`.

## 6. Feature Compatibility Results (Schema v3.0.0)
- **Total CIC-IDS2017 columns**: 78
- **VERIFIED COMPATIBLE**: **65**
- **EXCLUDED**: **13** (`Bwd PSH Flags`, `Bwd URG Flags`, `Fwd Header Length.1`, 6 bulk columns, 4 subflow columns)
- **Deterministic Scapy/Flow PCAP reference validation**: **28/28 PASS**

## 7. Genuine Model Training Results (`models/v3.0-cicids2017/`)
- **Split**: Deduplicated stratified 70/15/15 (`train=1,748,675`, `val=374,715`, `test=374,715`; zero index overlap verified).
- **Stage 1 (`sklearn.ensemble.IsolationForest`)**: Fit on `400,000` benign training flows; 5 candidates tuned on `val`; winning config `n_estimators=150, max_samples=512, max_features=0.8, contamination=0.05`; threshold `95.0` selected on full `X_val`.
- **Stage 2 (`sklearn.ensemble.RandomForestClassifier`)**: 6 candidates tuned on `204,238` rows (evaluated on full `X_val`); winning config `n_estimators=150, max_depth=30, min_samples_split=2, min_samples_leaf=1, max_features='sqrt', class_weight='balanced_subsample'`. Final fit on `900,000` rows (`100%` of 11 smaller classes + `0.5079` stratified ratio on 4 largest classes to fit 16 GB RAM budget; `303.3s`).
- **Total pipeline duration**: `933.4s` | **Model reload time**: `0.326s`.

## 8. Final Model Versions (`models/registry.json`)
- `v3.0-cicids2017` — `status: "validated"`, `promoted_for_live: true`, `dataset_type: "cic-ids2017"`, SHA-256 checksummed (12 artifacts).
- `v2.0-synthetic_demo` — `status: "demo_only"`, `promoted_for_live: false` (preserved for Demo Mode ONLY; strictly refused in Live Mode).

## 9. Actual Detection Metrics (Untouched Test Set, N = 374,715)
| System | Accuracy | Precision | Recall | F1 | Macro F1 | Wt F1 | FPR | FNR | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Isolation Forest (Stage 1) | 0.88212 | 0.68119 | 0.57774 | 0.62522 | — | — | 0.05545 | 0.42226 | 0.81566 | 0.53334 |
| Random Forest (Stage 2 Binary) | 0.99907 | 0.99573 | 0.99884 | 0.99728 | — | — | 0.00088 | 0.00116 | 0.99997 | 0.99988 |
| Random Forest (15-Class) | 0.99871 | — | — | — | 0.82969 | 0.99877 | 0.00088 | 0.00116 | 0.99997 | 0.99988 |
| Hybrid (IF OR RF) | 0.95308 | 0.78438 | 0.99890 | 0.87874 | — | — | 0.05632 | 0.00110 | 0.96826 | 0.76022 |
| Hybrid + Risk ≥ 50 | 0.91582 | 0.74120 | 0.77647 | 0.75842 | — | — | 0.05560 | 0.22353 | 0.97695 | 0.89553 |

Calibration (RF binary): `test_brier = 0.00164`, `test_ece = 0.00637`.  
Correlation Aggregation (Exp 5): `1,247` raw detections → `34` aggregated alerts (**`97.27%` alert reduction**).  
Unseen Attack-Class (Exp 6): `Bot` 2.05% hybrid catch, `PortScan` 0.36%, `Web Attack-Brute Force` **92.27%**.

## 10. Real-Time Integration Results (`Ethernet 3`)
- Interface discovery, Npcap driver detection, start/pause/resume/stop/restart lifecycle all **PASS** (`reports/benchmarks/live_verification.json`).
- Captured `526` processed packets (`2,533` raw, `2,007` Npcap duplicates removed), **`0` dropped**.
- Real `v3.0-cicids2017` flows persisted in `ainids.db` with full 65-feature JSON vectors (`8 NORMAL_TRAFFIC`, `2 UNCLASSIFIED_ANOMALY`, `7.028 ms/flow`).
- Mode 2 PCAP analysis verified (`1` flow reconstructed in `0.128s`).

## 11. Performance Benchmark Results
- **30.02s Live Benchmark on `Ethernet 3`** (`reports/benchmarks/system_health_report.md`):
  - `total_packets=4088`, `processed_packets=911`, `dropped_packets=0`, `completed_flows=26`, `analyzed_flows=26`, `invalid_flows=0`
  - `avg_cpu=26.33%`, `peak_cpu=49.9%`, `avg_ram=336.7 MB`, `peak_ram=338.0 MB`, `ram_growth=-16.4 MB`
  - `p50=23.357 ms`, `p95=42.575 ms`, `p99=44.283 ms`, `db_growth=0.291 MB`, `max_queue_depth=3`
- **Sustained Batch Throughput (Exp 7)**: batch-32 **`812.2 flows/sec`** (`P50=1.156 ms/flow`), batch-256 **`5,637.7 flows/sec`** (`P50=0.185 ms/flow`).
- Presets `5m/15m/30m/1h/6h` implemented in `run_benchmark.py` (only the executed 30.02s live run is claimed).

## 12. Security Improvements
- Strict refusal of synthetic fallback in Live Mode (`INFERENCE_UNAVAILABLE`).
- SHA-256 checksum verification of model artifacts before loading (tamper test passes).
- RBAC tightened: `viewer` receives `403` on alert mutation, simulation start/stop, and DB backup.
- Restricted CORS `allow_methods` and `allow_headers` (no wildcards).
- Strict `data_source` isolation across Dashboard alerts & all 5 Analytics endpoints.
- Env-var initial credentials with `must_change_password=True` flag + `POST /api/auth/change-password`.
- Safe online SQLite backup (`POST /api/system/backup`) and path-traversal-safe research graph serving.
- ZIP extraction protected against zip-slip attacks.

## 13. Automated Testing Results
- **Backend (`python -m pytest -v --tb=short`)**: **59 passed, 0 failed** (50 baseline + 9 Phase 10–16 tests) in `18.01s`.
- **Frontend (`npm run build` / `tsc && vite build`)**: **Exit 0** (2,545 modules, `4.47s`).

## 14. Research Graphs and Tables
- **20 graphs × 3 formats (PNG/SVG/PDF = 60 files)** under `reports/research/graphs/`.
- **4 CSV tables**: `experimental_results.csv`, `model_comparison.csv`, `per_class_metrics.csv`, `performance_benchmark.csv` under `reports/research/tables/`.
- **Reports**: `evaluation_report.md`, `limitations.md`, `reproducibility_guide.md`, `research_results.pdf`, `metrics/all_experiments.json`.

## 15. Installation Instructions
1. Ensure Python 3.13+, Node.js 18+, and Windows Npcap are installed.
2. Run `setup_windows.bat` (installs Python + frontend deps, creates `.env` with generated `SECRET_KEY`).

## 16. Startup Instructions
1. Run `start_intrusence.bat` (checks dependencies & validates `v3.0-cicids2017` — does NOT retrain on startup).
2. Open `http://localhost:5173`, log in, select an authorised interface (`Ethernet 3`), and click **Start Monitoring**.
3. Use `stop_intrusence.bat` to stop servers.

## 17. Known Limitations
See `reports/research/limitations.md` — notably single-day attack capture coupling in CIC-IDS2017, ultra-rare classes (`Heartbleed=11`, `SQL Injection=21`, `Infiltration=36`), 900k final RF fit cap for 16 GB RAM, offline benchmark vs live accuracy distinction, and passive host-interface visibility scope.

## 18. Remaining Development Work
- Optional longer-duration soak benchmarks (`1h`, `6h`) using `run_benchmark.bat 1h`.
- Optional installation of `shap` when wheels support Python 3.13 + NumPy 2.5 (exact Saabas tree-path attribution is currently active).
- Optional external labelled attack PCAP replay to validate live malicious recall outside synthetic flows.

## 19. Final Acceptance Checklist & Feature Status
| Category / Feature | Status |
|---|---|
| Official CIC-IDS2017 ingestion, cleaning, dedup, manifest, plots | **IMPLEMENTED AND VERIFIED** |
| Feature compatibility validation (65 active / 13 excluded, 28/28 PCAP) | **IMPLEMENTED AND VERIFIED** |
| Genuine Isolation Forest & Random Forest training (`v3.0-cicids2017`) | **IMPLEMENTED AND VERIFIED** |
| Versioned artifacts, SHA-256 checksums, registry, rollback | **IMPLEMENTED AND VERIFIED** |
| Live-mode synthetic refusal & real-time `Ethernet 3` capture | **IMPLEMENTED AND VERIFIED** |
| 13-stage Flow Investigation & exact RF tree-path explainability | **IMPLEMENTED AND VERIFIED** |
| Dynamic risk scoring (25/50/75 aligned) & correlation (`97.27%` reduction) | **IMPLEMENTED AND VERIFIED** |
| Passive Network Topology, Drift Monitoring (PSI), Timeline & Feedback | **IMPLEMENTED AND VERIFIED** |
| Research suite (7 experiments, 20 PNG/SVG/PDF graphs, PDF report) | **IMPLEMENTED AND VERIFIED** |
| RBAC, CORS, password change, DB backup, Windows `.bat` scripts | **IMPLEMENTED AND VERIFIED** |
| Multi-hour soak benchmarks (`1h`/`6h`) | **IMPLEMENTED BUT NOT LIVE-TESTED** (30s verified) |
| Native GSD / Roo Code / Ralph Loop CLI extensions | **BLOCKED BY EXTERNAL DEPENDENCY** (performed manually) |
| `shap` package on Python 3.13 + NumPy 2.5 | **BLOCKED BY EXTERNAL DEPENDENCY** (exact RF tree-path used) |

## 20. Project Demonstration Procedure
1. Launch `start_intrusence.bat` and sign in at `http://localhost:5173`.
2. Show the top bar badges: `v3.0-cicids2017`, `CIC-IDS2017`, `MODEL VALIDATED`.
3. Open **Datasets** → show 2.83M → 2.50M cleaning stats & 65-feature compatibility matrix.
4. Open **ML Analytics** → show real test-set metrics, version history, and drift monitor (`auto_retrain_enabled: false`).
5. Open **Network Interfaces** → select `Ethernet 3` → **Start Monitoring** → generate ordinary browser traffic → inspect **Live Traffic** and **Active Flows**.
6. Open **Flow Investigation** → select a captured flow → walk through all 13 stages → click **Explain (Tree-Path)**.
7. Open **Network Topology** → click an observed host to inspect peer history.
8. Open **Incidents** → review correlated incident, chronological timeline, submit analyst feedback, and export CSV.
9. Open **Research** → browse the 20 publication graphs and Exp 6 unseen-attack table.
10. Open **Performance** → show measured CPU/RAM/DB/latency telemetry.
