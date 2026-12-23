# Reproducibility Guide

## Environment
- Windows 11, Python 3.13.14, scikit-learn 1.9.1, pandas 3.0.6, numpy 2.5.3, scipy 1.18.1, matplotlib 3.11.2, scapy 2.6.1
- Fixed random seed: `42`

## End-to-End Reproduction Commands
```bat
REM 1. Process official CIC-IDS2017 CSVs placed in datasets\raw\
python -m backend.ml.dataset_processor

REM 2. Validate feature schema v3.0.0 & deterministic PCAP ground truth
python -m backend.ml.feature_validator

REM 3. Train genuine Isolation Forest & Random Forest (saves models\v3.0-cicids2017\)
python -m backend.ml.training_pipeline --rf-tune-max 200000 --rf-final-max 900000 --if-benign-max 400000 --n-jobs 2

REM 4. Run all 7 research experiments & generate 20 PNG/SVG/PDF graphs
python -m backend.ml.research_experiments

REM 5. Run automated verification suite
python -m pytest -v --tb=short
```

## Artifact Checksums
- Raw CSV SHA-256 checksums: `reports/dataset/dataset_inventory.json`
- Processed matrix SHA-256 checksums: `reports/dataset/dataset_manifest.json`
- Model artifact SHA-256 checksums: `models/v3.0-cicids2017/artifact_checksums.json`
