# Intrusence — Current State (GSD)

- **Active Stage**: Phases 9–16 COMPLETE
- **Active Model**: `v3.0-cicids2017` (validated, SHA-256 checksummed, `registry.json`)
- **Last Updated**: 2026-12-23
- **Active Blockers**: None (external items noted in `reports/FINAL_ENGINEERING_REPORT.md`)

## Final Verified Metrics
- **Dataset**: 2,830,743 raw → 2,498,105 cleaned CIC-IDS2017 rows across 15 classes (843.66 MB)
- **Feature Schema**: `v3.0.0` (`f2719ca3d5ddae5f`), 65 verified, 13 excluded, 28/28 PCAP checks PASS
- **Model `v3.0-cicids2017`**: IF `AUC=0.81566` / `F1=0.62522` | RF `Acc=0.99871` / `WtF1=0.99877` / `MacroF1=0.82969` / `BinFPR=0.00088` | HybridOR `Recall=0.99890` / `F1=0.87874`
- **Research Suite**: 7 experiments, 20 graphs × 3 formats (PNG/SVG/PDF), `97.27%` alert reduction, `812.2 flows/s` (batch 32)
- **Live Verification (`Ethernet 3`)**: 526 processed packets, 0 dropped, real `v3.0-cicids2017` flows persisted in `ainids.db`
- **Live Benchmark (30.02s)**: 911 processed packets, 0 dropped, 26 flows analyzed, peak RAM 338.0 MB, P50 23.357 ms
- **Tests**: **59/59 pytest PASS** (18.01s) | **Frontend `npm run build` PASS** (4.47s)
- **Final Report**: `reports/FINAL_ENGINEERING_REPORT.md`
