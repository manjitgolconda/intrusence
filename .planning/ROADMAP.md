# Intrusence — Development Roadmap (Phases 9–16)

## Stage A (Dataset, Features & Genuine ML Training)
- **Phase 9 — Repository Audit & Baseline Verification**
  - Deliverables: `reports/audit/initial_audit.md`, `reports/audit/baseline_tests.json`, `reports/audit/development_checklist.md`, `.planning/*.md`.
  - Exit Gate: Baseline tests saved; all audit findings documented.
- **Phase 10 — Official CIC-IDS2017 Dataset Processing**
  - Deliverables: `backend/ml/dataset_processor.py`, `datasets/processed/*`, `reports/dataset/{dataset_inventory.json,dataset_summary.csv,class_distribution.csv,data_quality_report.md,dataset_cleaning_report.md,dataset_manifest.json,class_distribution.png,missing_values.png}`.
  - Exit Gate: All 8 capture periods processed, cleaned, deduplicated, fingerprinted, and plotted.
- **Phase 11 — Feature Compatibility Validation**
  - Deliverables: `backend/ml/feature_validator.py`, corrected `backend/flows/feature_schema.py` (v3.0.0) & `backend/flows/feature_extractor.py`, `models/feature_schema.json`, `reports/features/{feature_compatibility.csv,feature_validation.md}`.
  - Exit Gate: Every feature validated against full CIC-IDS2017 statistics and deterministic Scapy PCAP ground truth.
- **Phase 12 — Genuine Machine Learning Training**
  - Deliverables: Archived `models/v2.0-synthetic_demo/`, upgraded `FlowPreprocessor`, `backend/ml/training_pipeline.py`, `datasets/splits/*`, `models/v3.0-cicids2017/*`, `models/registry.json`.
  - Exit Gate: Genuine `IsolationForest` and `RandomForestClassifier` trained, validated, tested once on untouched test split, checksummed, and reload-verified.

## Stage B (Integration, Intelligence, Research & Final Deployment)
- **Phase 13 — Real-Time Detection Integration & Flow Investigation**
- **Phase 14 — Advanced Security Intelligence (Risk, Explainability, Topology, Drift, Timeline, Feedback)**
- **Phase 15 — Research Paper Experimentation (7 Experiments, 20 Graphs, PDF/MD/CSV)**
- **Phase 16 — Testing, Benchmarking, Security Hardening, Scripts & Final Delivery**
