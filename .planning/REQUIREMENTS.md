# Intrusence — Requirements Tracking (GSD)

Status legend: `VERIFIED` | `IN_PROGRESS` | `PENDING` | `PARTIAL` | `BLOCKED`

## Core Objectives (Phases 9–16)
| ID | Requirement | Phase | Status |
|---|---|---|---|
| REQ-01 | Complete repository audit & baseline tests saved (`reports/audit/`) | 9 | IN_PROGRESS |
| REQ-02 | Genuine CIC-IDS2017 dataset ingestion (8 capture periods, SHA-256) | 10 | PENDING |
| REQ-03 | Dataset cleaning, deduplication, conflict analysis & audit trail | 10 | PENDING |
| REQ-04 | Feature compatibility validation vs CIC-IDS2017 & PCAP ground truth | 11 | PENDING |
| REQ-05 | Shared versioned feature schema (`models/feature_schema.json`) | 11 | PENDING |
| REQ-06 | Leakage-aware 70/15/15 split with duplicate-group isolation | 12 | PENDING |
| REQ-07 | Genuine `sklearn.ensemble.IsolationForest` training & calibration | 12 | PENDING |
| REQ-08 | Genuine `sklearn.ensemble.RandomForestClassifier` training & tuning | 12 | PENDING |
| REQ-09 | Hybrid detection decision matrix evaluation | 12 | PENDING |
| REQ-10 | Versioned model artifacts (`models/v3.0-cicids2017/` + `registry.json` + rollback) | 12 | PENDING |
| REQ-11 | Real-time detection integration (no synthetic fallback in live mode) | 13 | PENDING |
| REQ-12 | Flow Investigation 13-stage journey visualisation | 13 | PENDING |
| REQ-13 | Dynamic risk scoring validation & UI band alignment (25/50/75) | 14 | PENDING |
| REQ-14 | Explainable ML (TreeSHAP or exact RF tree-path contributions) | 14 | PENDING |
| REQ-15 | Passive network topology visualisation | 14 | PENDING |
| REQ-16 | Model drift monitoring (PSI/KS/distribution/OOR/FP tracking) | 14 | PENDING |
| REQ-17 | Incident timeline & analyst feedback storage/export | 14 | PENDING |
| REQ-18 | Research paper experimentation (7 experiments, 20 PNG/SVG/PDF graphs, reports) | 15 | PENDING |
| REQ-19 | Security hardening (RBAC, CORS, provenance isolation, credentials) | 16 | PENDING |
| REQ-20 | Benchmarking, live verification, batch scripts, final tests & docs | 16 | PENDING |
