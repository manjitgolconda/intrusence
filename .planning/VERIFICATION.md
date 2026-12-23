# Intrusence — Verification Log (GSD)

| Timestamp | Phase | Check / Command | Result | Notes |
|---|---|---|---|---|
| 2026-12-23 | 9 | `python -m pytest -v --tb=short` | 50 passed, 0 failed (15.55s) | 20 deprecation warnings (jose, pydantic v2, reportlab, starlette) |
| 2026-12-23 | 9 | `npx tsc --noEmit` (frontend) | Exit 0 | Clean TypeScript compile |
| 2026-12-23 | 9 | Npcap & interface check | PASS | Npcap detected; `Ethernet 3` UP (`capture_supported=True`) |
| 2026-12-23 | 9 | `datasets/raw/` inventory check | PASS | 8 official CIC-IDS2017 CSVs present |
| 2026-12-23 | 10 | `python -m backend.ml.dataset_processor` | PASS (86.7s) | 2,830,743 raw -> 2,498,105 cleaned; 326,340 dups; 719 conflicts; 15 classes; 8 constant cols; 10 binary cols |
| 2026-12-23 | 11 | `python -m backend.ml.feature_validator` | PASS | Schema v3.0.0 (`f2719ca3d5ddae5f`), 65 verified, 13 excluded, 28/28 PCAP checks PASS |
| 2026-12-23 | 12 | `python -m backend.ml.training_pipeline` | PASS (933.4s) | `v3.0-cicids2017` validated; IF AUC=0.8157; RF Acc=0.99871, MacroF1=0.82969, WtF1=0.99877, BinFPR=0.00088; HybridOR Recall=0.99890 |
| 2026-12-23 | 12 | `python -m pytest -v --tb=short` | 50 passed, 0 failed (9.24s) | All tests passing against genuine `v3.0-cicids2017` model |
| 2026-12-23 | 12 | `python -m backend.scripts.validate_models` | PASS | Loaded `v3.0-cicids2017`, batch-32 latency 91.60 ms (2.862 ms/flow) |
| 2026-12-23 | 15 | `python -m backend.ml.research_experiments` | PASS (92.5s) | 7 experiments + 20 PNG/SVG/PDF graphs + 4 CSVs + `research_results.pdf` |
| 2026-12-23 | 16 | `npm run build` (frontend) | PASS (4.47s) | 2,545 modules, `tsc && vite build` exit 0 |
| 2026-12-23 | 16 | `python -m pytest -v --tb=short` | 59 passed, 0 failed (18.01s) | 50 baseline + 9 Phase 10–16 tests |
| 2026-12-23 | 16 | `python -m backend.scripts.verify_live_capture` | PASS | `Ethernet 3`: 526 processed, 0 dropped, `v3.0-cicids2017` flows saved; PCAP Mode 2 OK |
| 2026-12-23 | 16 | `python -m backend.scripts.run_benchmark --duration-seconds 30` | PASS (30.02s) | 911 processed, 0 dropped, 26 flows, peak RAM 338.0 MB, P50 23.357 ms |
