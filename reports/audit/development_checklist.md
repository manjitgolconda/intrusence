# Intrusence — Development Checklist (Phases 9–16)

## Phase 9 — Repository Audit & Baseline Verification
- [x] Inspect repository structure, backend, frontend, capture, ML, DB, tests, scripts
- [x] Verify `datasets/raw/` contains official CIC-IDS2017 CSVs
- [x] Run baseline automated tests (`50 passed, 0 failed`) & `tsc --noEmit`
- [x] Save `reports/audit/baseline_tests.json` (running)
- [x] Create `reports/audit/initial_audit.md`
- [x] Create `.planning/{PROJECT,REQUIREMENTS,ROADMAP,STATE,DECISIONS,VERIFICATION}.md`

## Phase 10 — Official CIC-IDS2017 Dataset Processing
- [ ] Install `matplotlib`
- [ ] Build `backend/ml/dataset_processor.py` (chunked, ZIP-safe, SHA-256, dedup, conflict check)
- [ ] Process all 8 capture periods → `datasets/processed/`
- [ ] Generate `reports/dataset/{dataset_inventory.json,dataset_summary.csv,class_distribution.csv,data_quality_report.md,dataset_cleaning_report.md,dataset_manifest.json,class_distribution.png,missing_values.png}`

## Phase 11 — Feature Compatibility Validation
- [ ] Build `backend/ml/feature_validator.py`
- [ ] Verify all 78 CIC-IDS2017 columns against full dataset stats
- [ ] Fix verified `feature_extractor.py` mismatches (`{0,1}` flags, `Down/Up Ratio`, etc.) & bump schema v3.0.0
- [ ] Verify extracted features against deterministic Scapy PCAP ground truth
- [ ] Generate `reports/features/{feature_compatibility.csv,feature_validation.md}` & `models/feature_schema.json`

## Phase 12 — Genuine Machine Learning Training
- [ ] Archive existing synthetic model to `models/v2.0-synthetic_demo/`
- [ ] Upgrade `FlowPreprocessor` (train-only median imputation + drift baseline quantiles)
- [ ] Build `backend/ml/training_pipeline.py` with leakage-aware 70/15/15 split (`datasets/splits/`)
- [ ] Train & validate `sklearn.ensemble.IsolationForest` (benign train only + threshold sweep on val)
- [ ] Train & validate `sklearn.ensemble.RandomForestClassifier` (tuning on val, final fit on train)
- [ ] Evaluate hybrid decision matrix once on untouched `X_test`
- [ ] Save all 12 versioned artifacts in `models/v3.0-cicids2017/` + `models/registry.json`
- [ ] Verify reload, estimator types, schema hash, checksums, and batch inference

## Phase 13–16 (Stage B — Pending Stage A Checkpoint Review)
- [ ] Phase 13: Real-time detection integration (refuse synthetic fallback in live mode) + Flow Investigation
- [ ] Phase 14: Risk scoring validation, TreeSHAP/tree-path explainability, passive topology, drift monitoring, incident timeline, analyst feedback
- [ ] Phase 15: Research experimentation (7 experiments, 20 PNG/SVG/PDF graphs, tables, reports)
- [ ] Phase 16: RBAC/CORS/security hardening, benchmarks, live capture verification, `.bat` scripts, full tests, final report
