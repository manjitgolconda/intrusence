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


## UI/UX 2.0 Verification (2026-12-24 — `feat/ui-ux-2.0`)
- `npm run typecheck` (`tsc --noEmit`): **PASS (exit 0)**
- `npm run test` (`vitest run`): **PASS — 3/3 files, 10/10 tests** (`4.30s`)
  - Mandatory 16-step persistent filter lifecycle (navigation, refresh, WS filter enforcement, chip removal): **PASS**
  - User-scoped storage isolation, `sessionStorage` privacy split, logout cleanup, corrupted JSON recovery, offline research independence, singleton WS hub, canonical 25/50/75 risk bands: **PASS**
  - Design system palette audit (all 6 brand colors present, zero legacy `#E50914`/`#FF3131`/`#050505`/`#080808`, semantic green online dot): **PASS**
- `npm run build` (`vite build`): **PASS — 2,572 modules, `2.40s`** (`index.js` `118.70 kB` gzip, `index.css` `8.39 kB` gzip)
- `python -m pytest -v --tb=short`: **PASS — 59/59 passed (`13.13s`)**
- Browser live screenshots: **Blocked** (Chrome `DevToolsActivePort` missing; enable `chrome://inspect/#remote-debugging` to capture live screenshots).
- Full Report: `reports/UI_UX_2_COMPLETION_REPORT.md`

## Timestamp & Timezone + Network Monitoring Validation (2026-12-24 — `feat/ui-ux-2.0`)
- `npm run typecheck`: **PASS (exit 0)**
- `npm run test` (`vitest run`): **PASS — 4/4 files, 22/22 tests** (`7.29s`)
- `npm run build`: **PASS — 2,574 modules, `6.27s`**
- `python -m pytest -v --tb=short`: **PASS — 75/75 passed (`21.99s`)**
- `python -m backend.scripts.validate_network_monitoring`: **PASS** (`reports/benchmarks/network_monitoring_validation.json`)
  - Test A (20s `Ethernet` vs TShark): `1,101` processed vs `1,069` TShark IP, `5` dupes (`0.45%`), `0` dropped, `0` unaccounted, `STOPPED` + `0.0` rates; end-to-end trace `f87e2874508f413f` (`example.com` `104.20.23.154`) → `event_id=4620`, `65` features, `v3.0-cicids2017`, `NORMAL_TRAFFIC`, `risk=14`
  - Test B (`n_jobs=1` vs `n_jobs=2` + 61.11s soak): `max_if_score_diff=0.0`, `max_rf_proba_diff=0.0`, `0` false dupes, `0` dropped, `max queue_depth=2`, avg CPU `5.24%`, peak CPU `33.0%`, RAM `+1.09 MB`, P50 inference `19.016 ms`, DB write `30.837 ms`
  - Test C (Deterministic PCAP): `11 ok, 2 arp, 1 malformed`, `0` excluded (`ICMPv6` fixed), `4` flows, `0` NaN/Inf, `2024` timestamps preserved
- 10 evidence-based docs written under `docs/` (`NETWORK_MONITORING_AUDIT.md` … `KNOWN_LIMITATIONS.md`).


## Threat Intelligence Integration & Multi-Source Engine (2026-12-24 — `feat/ui-ux-2.0`)
- `python -m pytest -v --tb=short`: **PASS — 90/90 passed (`40.11s`, 49 warnings)** *(81 existing + 9 new TI tests; external HTTP providers mocked with `httpx.Client` since `.env` has no live keys)*
- `python -m backend.scripts.evaluate_threat_intelligence`: **PASS (`10.26s`)** → `reports/benchmarks/threat_intelligence_evaluation.json`
  - Part A (`50,000` held-out CIC-IDS2017 slice): IF `F1=0.61996`, RF raw `Acc=0.99904`/`MacroF1=0.90585`, RF gated@0.60 `Acc=0.99874`/`FPR=0.00060`, Hybrid IF+RF `Recall=0.99548`/`F1=0.88561`/`Unknown=4.202%`, `0` false escalations on 2k zero-TI check
  - Part B (`10` controlled multi-source fixtures): Exp 7 Complete Multi-Source **`10/10` expectations PASS**
- Frontend `npm run typecheck`: **PASS (exit 0)**
- Frontend `npm run test` (`vitest run`): **PASS — 4/4 files, 22/22 tests (`26.27s`)**
- Frontend `npm run build`: **PASS — 2,575 modules (`5.41s`)**
- Ports `8000` and `5173`: verified free (`Get-NetTCPConnection`).


## False Positive Correction & Severity Calibration (2026-12-24 — `feat/ui-ux-2.0`)
- `python -m backend.scripts.evaluate_false_positive_calibration`: **PASS (`22.02s`)** → `reports/benchmarks/false_positive_calibration.json`
  - Historical live replay (`58` rows): `POSSIBLE_SCANNING_ACTIVITY` `33 → 0`, `PROTOCOL_ANOMALY` `5 → 0`, `POSSIBLE_FLOODING_ACTIVITY` `3 → 0`, `SUSPICIOUS_BEHAVIOUR` `53 → 4`, `BENIGN_ANOMALY` `0 → 48`, `HIGH` severity `58 → 0` (`54 LOW`, `4 MEDIUM`)
  - 50k CIC-IDS2017 slice: `rf_gated_macro_f1=0.87141`, `hybrid_recall=0.99548`, `unknown_anomaly_rate=0.04202`, `HIGH` unclassified alerts `2,101 → 0`
  - 7 controlled lab fixtures: 3 normal (`BENIGN_ANOMALY`, `LOW`, risk `19`), 4 genuine threats (`HIGH`, risk `53–54`)
- `python -m pytest -v --tb=short`: **PASS — 96/96 passed (`49.14s`, 49 warnings)**
- Frontend `npm run typecheck`: **PASS (exit 0)** | `npm run test`: **4/4 files, 22/22 passed (`25.59s`)** | `npm run build`: **2,575 modules (`5.98s`)**
- Full Report: `docs/FALSE_POSITIVE_ROOT_CAUSE_AND_CALIBRATION.md`


## Unclassified Anomaly Root Cause Audit & Dashboard Integrity (2026-12-24 — `feat/ui-ux-2.0`)
- `python -m backend.scripts.audit_unclassified_anomalies`: **PASS (`47.76s`)** → `reports/benchmarks/unclassified_anomaly_audit.json`, `models/v3.0-cicids2017/calibration_candidates.json`
  - Exact `856` origin: `146` `v2.0-synthetic_demo` + `705` pre-Stage-3 `v3.0-cicids2017` + `5` post-Stage-3; `join_multiplication_detected = false`
  - IF math audit: `max_abs_diff = 0.0`, `clipped_at_100 = 0`, `predict() == -1` exact match
  - Fresh Session `#31` (`22s`, `Ethernet`): `41` flows, `100%` RF benign, `6 BENIGN_ANOMALY`, `0 UNCLASSIFIED_ANOMALY (0.0%)`, `40 LOW`, `1 MEDIUM`, `0 HIGH`/`CRITICAL`
  - Threshold sweep (`100k` val): kept `0.000` (highest F1 `0.62232`, recall `0.56192`)
- `python -m pytest -v --tb=short`: **PASS — 99/99 passed (`73.15s`, 54 warnings)**
- Frontend `npm run typecheck`: **PASS (exit 0)** | `npm run test`: **4/4 files, 22/22 passed (`15.83s`)** | `npm run build`: **2,575 modules (`2.57s`)**
- 5 Reports written under `docs/`.


## Analytics Denominator Correction, Outbound Rules & Extended Validation (2026-12-24 — `feat/ui-ux-2.0`)
- `python -m backend.scripts.run_extended_live_validation --duration-seconds 300 --interface Ethernet`: **PASS (`317.71s`)** → `reports/benchmarks/extended_live_validation.json`
  - Live 5-min (`Session #33`): `289` flows, `100%` RF benign, `40 BENIGN_ANOMALY`, `1 UNCLASSIFIED (0.35%)`, `2 SUSPICIOUS (0.69%)`, `0` scan/proto/flood, `286 LOW / 1 MED / 2 HIGH`
  - Read-only 15-min replay (`Session #29`, `875` flows): `0.57%` unclassified, `0.57%` suspicious, `870 LOW / 5 MED / 0 HIGH`
  - Read-only 36-min replay (`Session #17`, `1,582` flows): `2.65%` unclassified, `0.19%` suspicious, `1,582 LOW / 0 HIGH`
  - 50k CIC-IDS2017: `precision=0.79758`, `recall=0.99548`, `f1=0.88561`, `rf_gated_macro_f1=0.87141`
- `python -m pytest -v --tb=short`: **PASS — 102/102 passed (`60.72s`, 56 warnings)**
- Frontend `npm run typecheck`: **PASS (exit 0)** | `npm run test`: **4/4 files, 22/22 passed (`25.75s`)** | `npm run build`: **2,575 modules (`1.11s`)**
- 3 Reports written: `ANALYTICS_DENOMINATOR_AUDIT.md`, `OUTBOUND_TRANSFER_RULE_VALIDATION.md`, `EXTENDED_LIVE_VALIDATION.md`.


## Intelligent Report Narrative Engine (2026-12-24 — `feat/ui-ux-2.0`)
- `python -m pytest -v --tb=short`: **PASS — 115/115 passed (`70.71s`, 58 warnings)** *(includes 13 new tests in `tests/test_intelligent_reporting.py` covering all 12 required scenarios, 3 report styles, PDF/CSV/JSON consistency, XML escaping, and API auth)*
- Frontend `npm run typecheck`: **PASS (exit 0)** | `npm run test`: **4/4 files, 22/22 passed (`17.90s`)** | `npm run build`: **2,575 modules (`2.80s`)**
- Live `ainids.db` smoke test (`latest` Session `#34` `292` events & `all` `5,998` events × `executive`/`detailed`/`technical`): **6/6 PASS (`9/9` consistency validation checks each)**
- Live backend restarted cleanly on `http://127.0.0.1:8000` (`{"status":"healthy","service":"Intrusence","version":"0.1.0"}`); Vite dev server live on `http://127.0.0.1:5173/`.
- Doc: `docs/INTELLIGENT_REPORT_ENGINE.md`.


## Developer Credit & Watermark System (2026-12-25 — `feat/ui-ux-2.0`)
- `python -m pytest -v --tb=short`: **PASS — 130/130 passed (`73.04s`, 60 warnings)** *(includes 15 new tests in `tests/test_developer_watermark_branding.py` covering centralized sync, all 12 report types, multi-page PDF cover/watermark/footer, and raw CSV header metadata)*
- Frontend `npm run typecheck`: **PASS (exit 0)** | `npm run test`: **5/5 files, 27/27 passed (`17.21s`)** *(includes 5 new tests in `frontend/src/__tests__/developerWatermark.test.tsx`)* | `npm run build`: **2,577 modules (`4.10s`)**
- Live `ainids.db` PDF audit (`daily_summary`, `network_traffic`, `threat_intelligence`, `incident_report`, `custom_report`): **5/5 PASS** (`7–8` pages, all 4 devs, `Page X of Y` + Report ID on every page, exact `pages*2 + 1` credit occurrences, `validation_passed: true`)
- Doc: `docs/DEVELOPER_WATERMARK_BRANDING.md`.


## Premium Typographic PDF Watermark Redesign (2026-12-25 — `feat/ui-ux-2.0`)
- Redesigned PDF watermark: `INTRUSENCE` (`66 pt`, extra-bold `2 Tr`, `#A52E36`, `13%` opacity) + single-line `Powered by Manjit Golconda · G. Andrew · T. Vinod Kumar · E. Manikanth Reddy` (`7.5 pt`, regular fill-only isolated `q...Q`, `#A52E36`, `22%` opacity), centered at `30°`, page-size scaled (`A4`/`Letter`/`A5`), drawn once per page in `BrandedNumberedCanvas.save()`.
- Visually inspected rendered PDF pages: `sample_detailed_all.pdf` (`7/7` pages, incl. high-res Page 7) and `sample_executive_latest.pdf` (`3/3` pages) — fixed `2 Tr` stroke leak onto secondary text via isolated `saveState()`/`restoreState()`.
- `python -m pytest tests/test_developer_watermark_branding.py tests/test_intelligent_reporting.py tests/test_live_pipeline.py -v --tb=short`: **PASS — 35/35 passed (`32.83s`, 6 warnings)**.


## Real Threat Intelligence Activation — AbuseIPDB & ThreatFox (2026-12-25 — `feat/ui-ux-2.0`)
- Fixed swapped keys in gitignored `.env` (`ABUSEIPDB_API_KEY` 80-char hex, `THREATFOX_API_KEY` 48-char hex); zero secrets printed or leaked in APIs.
- Live API proof: AbuseIPDB `HTTP 200 OK` (`1.1.1.1` cached `758.27 ms -> 0.0 ms`, quota `996` remaining); ThreatFox `HTTP 200 OK` (`1,960` available, `250` synced, dedup re-sync `0 inserted / 250 updated`).
- Fixed `local_ioc_provider.py` `_normalize_local_ioc()` bug (`ip:port` + explicit `port` now matches exactly; wrong port/bare IP return `False`) and `intelligence_manager.py` local token-bucket pacing (`PARTIAL -> COMPLETED` on Event `#11067`, `1,305.58 ms`).
- `python -m pytest -v --tb=short`: **PASS — 132/132 passed (`61.43s`, 61 warnings)**.
- Frontend `npm run typecheck`: **PASS (exit 0)** | `npm run test`: **5/5 files, 27/27 passed (`10.87s`)** | `npm run build`: **2,577 modules (`9.42s`)**.
- Live services running: `http://127.0.0.1:8000` (`worker.running: true`) and `http://127.0.0.1:5173/`.
- Doc: `docs/REAL_THREAT_INTELLIGENCE_ACTIVATION.md`.


## Suricata & Zeek Sensor Integration — Hybrid IDS (2026-12-25 — `feat/ui-ux-2.0`)
- **Environment Audit**: WSL2 Ubuntu 26.04 LTS has `Suricata 8.0.3 RELEASE` + Emerging Threats Open (`69,785` rule lines / `53,800` enabled, `suricata -T` valid, `ips_mode: false`); **Zeek** `OPTIONAL_NOT_INSTALLED` (no Ubuntu 26.04 apt candidate; Kali WSL2 `libc6 < 2.38` conflict). Live physical NIC Suricata/Zeek visibility NOT claimed (`WSL2 eth0` is NAT; native `OISF.Suricata` needs elevated UAC install).
- **Offline Lab PCAP Evaluation (`reports/benchmarks/sensor_hybrid_evaluation.json`)**:
  - `benign_lab.pcap` (`17` pkts, `3` flows): Intrusence `317.74 ms`, `0` ML alerts; Suricata `8.0.3` `3,024.08 ms`, **`0` alerts (`0%` FP)**, `0` malformed, ingest `0.53 ms`.
  - `attack_lab.pcap` (`20` pkts, `13` flows): Intrusence `183.52 ms`, `0` ML alerts (short synthetic probes); Suricata `8.0.3` `1,331.56 ms`, **`6` genuine EVE alerts**, **`6/6 (100%)` correlated** to events `[4, 5, 8, 9, 14, 16]`, `0` unmatched, `121.45 ms`; re-ingest & worker poll skipped **`6/6` duplicates** (`7.89 ms` / `8.15 ms`).
  - RSS `402.8 MB -> 341.9 MB`, temp DB `640.0 KB`.
- `python -m pytest -v --tb=short`: **PASS — 136/136 passed (`80.68s`, 66 warnings)** *(includes `tests/test_sensors_integration.py` `4/4 PASS`)*
- Frontend `npm run typecheck`: **PASS (exit 0)** | `npm run test`: **5/5 files, 27/27 passed (`8.00s`)** | `npm run build`: **2,577 modules (`3.51s`)**.
- Live API check: `GET http://127.0.0.1:8000/api/health` (`200`), `http://127.0.0.1:5173/` (`200`), `GET http://127.0.0.1:8000/api/intelligence/sensors/status` (`200`, `19,934.5 ms` cold WSL2 probe; `suricata.status="READY_OFFLINE_PCAP"`, `zeek.status="OPTIONAL_NOT_INSTALLED"`, `process_rss_mb=313.3`).
- 5 deliverables: `docs/SURICATA_INTEGRATION.md`, `docs/ZEEK_INTEGRATION.md`, `docs/SENSOR_CORRELATION_VALIDATION.md`, `docs/SENSOR_PERFORMANCE_REPORT.md`, `docs/HYBRID_DETECTION_EVALUATION.md`.


## VirusTotal v3 Live Activation & Telemetry Fix (2026-12-25 — `feat/ui-ux-2.0`)
- Configured `VIRUSTOTAL_API_KEY` in gitignored `.env` (`git check-ignore -v .env` confirmed); zero raw secrets printed or exposed in APIs, tests, docs, or logs.
- Fixed `VirusTotalProvider.lookup()` (`backend/services/threat_intelligence/virustotal_provider.py`) to populate both `last_lookup_utc` and `last_sync_utc` on HTTP `200` and `404` responses (matching `AbuseIPDBProvider`).
- Restarted FastAPI backend cleanly on `http://127.0.0.1:8000` (after clearing stale PID `42716`).
- Live verification:
  - `POST /api/intelligence/providers/virustotal/test` (`1.1.1.1`): `HTTP 200`, `ok: true`, `status: "NOT_FOUND"`, `latency_ms: 1496.98`, `secret_leaked: false`.
  - `GET /api/intelligence/providers` & `GET /api/intelligence/statistics`: `HTTP 200`, `providers_configured: 4`, `providers_available: 4`, `virustotal.status: "READY"`, `circuit_breaker: "CLOSED"`, `last_error: null`, `secret_leaked: false`.
  - `POST /api/events/11067/enrich` (paced `16s` after test for `4 req/min` tier): live `1,550.24 ms` (`HTTP 200`, `COMPLETED`, `evidence_count: 0`, `UNCLASSIFIED_ANOMALY`, `secret_leaked: false`); cached repeat `184.09 ms` (`HTTP 200`, `COMPLETED`, `secret_leaked: false`); cache stats `entries: 5, hits: 7, misses: 1, hit_rate_pct: 87.5`; `last_lookup` & `last_sync` updated `2026-12-25T15:49:39.686Z -> 2026-12-25T15:50:13.167Z`.
- `python -m pytest -v --tb=short`: **PASS — 136/136 passed (`98.04s`, 66 warnings)** *(includes new VT `200`/`404` telemetry & non-leak assertions in `tests/test_threat_intelligence.py`)*.
- Live services verified: `http://127.0.0.1:8000/api/health` (`200`) and `http://127.0.0.1:5173/` (`200`).


## Full 4-Key Live Reverification — AbuseIPDB, ThreatFox, VirusTotal & URLhaus (2026-12-25 — `feat/ui-ux-2.0`)
- Updated gitignored `.env` (`git check-ignore -v .env` confirmed) with exact trimmed key lengths: `ABUSEIPDB_API_KEY` (`80`), `THREATFOX_API_KEY` (`48`), `VIRUSTOTAL_API_KEY` (`64`), `URLHAUS_API_KEY` (`48`). Zero raw secrets printed or exposed anywhere.
- Hardened `URLhausProvider.lookup()` and `ThreatFoxProvider.lookup()` to return `ERROR` on non-`ok`/`no_result(s)` JSON `query_status` (preventing auth errors from being masked as `NOT_FOUND`) and updated `URLhausProvider.lookup()` to populate both `last_lookup_utc` and `last_sync_utc`.
- Cleared stale backend PID `43236` on port `8000` and restarted FastAPI cleanly on `http://127.0.0.1:8000`.
- Live verification results (`leaked: []` across all responses):
  - `POST /api/intelligence/providers/abuseipdb/test`: `HTTP 200`, `ok: true`, `status: "NOT_FOUND"`, `1,191.97 ms`, `quota_remaining: 995`.
  - `POST /api/intelligence/providers/threatfox/test`: `HTTP 200`, `ok: true`, `status: "NOT_FOUND"`, `1,048.44 ms`.
  - `POST /api/intelligence/providers/virustotal/test`: `HTTP 200`, `ok: true`, `status: "NOT_FOUND"`, `1,062.15 ms`.
  - `POST /api/intelligence/providers/urlhaus/test`: `HTTP 200`, `ok: true`, `status: "NOT_FOUND"`, `1,171.11 ms`.
  - `POST /api/intelligence/providers/threatfox/sync?days=1&limit=250`: `HTTP 200`, `ok: true`, `total_available: 1984`, `fetched: 250`, `inserted: 90`, `updated: 160`, `rejected: 0`, `3,386.54 ms`.
  - `GET /api/intelligence/providers` & `GET /api/intelligence/statistics`: `providers_configured: 5`, `providers_available: 5`, `active_iocs: 345`, `total_iocs: 345`; all 5 active providers `READY`/`CLOSED`/`last_error: null`; all 4 external providers have non-null `last_lookup` and `last_sync`; optional `greynoise` remains `UNCONFIGURED`.
  - `POST /api/events/11067/enrich`: `HTTP 200`, `enrichment_status: "COMPLETED"`, `1,035.34 ms`, `evidence_count: 0`, `UNCLASSIFIED_ANOMALY`, `leaked: []`; cache `entries: 6, hits: 4, misses: 1, hit_rate_pct: 80.0`.
- `python -m pytest -v --tb=short`: **PASS — 136/136 passed (`94.23s`, 66 warnings)** *(includes new URLhaus & ThreatFox JSON auth-error and telemetry assertions in `tests/test_threat_intelligence.py`)*.


## Zeek WSL2 Integration Fix — `Zeek 8.0.12` Active (2026-12-25 — `feat/ui-ux-2.0`)
- Detected genuine **`/opt/zeek/bin/zeek version 8.0.12`** in WSL2 `Ubuntu` (`Ubuntu 26.04 LTS`, `x86_64`) including `community-id-logging.zeek`.
- Added configurable `ZEEK_WSL_DISTRO`, `ZEEK_BIN_PATH`, `ZEEK_MODE`, `ZEEK_INTERFACE`, `ZEEK_LOG_DIR` (`d:\intrusence-main\logs\zeek`, gitignored via `logs/`).
- Fixed 3 Windows→WSL defects (`which zeek` missing `/opt/zeek/bin`, `bash -c` `$var` expansion, CRLF stdin on `bash -s`) by sending raw UTF-8 LF bytes over `stdin` (`bash -s`) and parsing `ip -br addr` in Python.
- Hybrid PCAP evaluation (`reports/benchmarks/sensor_hybrid_evaluation.json`):
  - `benign_lab.pcap`: Suricata `8.0.3` `558.28 ms` (`0` alerts, `0%` FP); Zeek `8.0.12` `1,566.52 ms` (`8` rows across `conn/dns/ssl/http/weird`, `7` correlated, `1` unmatched, `8/8` dupes skipped, worker `17.8 ms`).
  - `attack_lab.pcap`: Suricata `8.0.3` `383.85 ms` (`6/6` correlated, `6/6` dupes skipped); Zeek `8.0.12` `884.05 ms` (`15` rows across `conn/dns/http`, `15/15` correlated, `0` unmatched, `15/15` dupes skipped, worker `14.13 ms`).
  - DB totals: Suricata `6/6` correlated, Zeek `22/23` correlated (`1` unmatched), `672.0 KB`, RSS `401.6 -> 343.2 MB`.
- 5s live WSL2 `eth0` probe: `9` packets received, `0 (0.00%)` dropped (Hyper-V NAT `172.20.240.0/20` only; does NOT see host `192.168.0.198`).
- Live API & tailer verification (after clearing stale PID `33684`): `GET /api/intelligence/sensors/status` (`200`, `leaked=[]`, `zeek.status="LOG_TAILING"`, `running_label="Yes (Log Tailing)"`, `binary_path="/opt/zeek/bin/zeek"`, `version="/opt/zeek/bin/zeek version 8.0.12"`); `SensorIngestionWorker` tailed `4/4` real Zeek JSON records (`conn: 2, dns: 1, http: 1`) from `d:\intrusence-main\logs\zeek` with `0` errors, `0` malformed, `process_rss_mb=269.2`.
- `python -m pytest -v --tb=short`: **PASS — 139/139 passed (`125.56s`, 66 warnings)** *(includes 3 new WSL2 Zeek tests in `tests/test_sensors_integration.py`)*.
- Frontend: `npm run typecheck` **PASS (exit 0)** | `npm run test` **5/5 files, 27/27 PASS (`12.79s`)** | `npm run build` **2,577 modules (`3.51s`)**.
- TI providers unchanged: `5/5` configured & `READY` (`345` active IOCs, `leaked=[]`).


## GreyNoise Anonymous Community API Activation — `6/6` TI Providers Active (2026-12-25 — `feat/ui-ux-2.0`)
- Added `GREYNOISE_ENABLED=true`, `GREYNOISE_ALLOW_ANONYMOUS=true`, `GREYNOISE_DAILY_BUDGET=25` in `backend/config/settings.py`, `.env.example`, and gitignored `.env` (`GREYNOISE_API_KEY=` empty).
- Upgraded `GreyNoiseProvider` (`backend/services/threat_intelligence/greynoise_provider.py`): omits auth header completely in `ANONYMOUS_COMMUNITY` mode, parses `X-Ratelimit-Limit`/`Remaining`/`Reset` headers, marks `connectivity_verified=true` only after a genuine `200`/`404` response (never treating `404` as benign proof), enforces local daily budget (`CACHE_ONLY` when exhausted) and `429` pause window (`RATE_LIMITED`), and exposes distinct readiness states (`READY_ANONYMOUS`, `READY_AUTHENTICATED`, `RATE_LIMITED`, `CACHE_ONLY`, `UNAVAILABLE`, `DISABLED`).
- Updated `IntelligenceManager` (`test_provider` uses `8.8.8.8` for GreyNoise & caches result; `providers_available` counts `READY`, `READY_ANONYMOUS`, `READY_AUTHENTICATED`) and `ThreatIntelligenceTab.tsx` (displays `Access Mode: Community API`, `API Key: Not required`, `Last Successful Lookup`, `Daily Budget`, `Cache`).
- Live verification (after clearing stale PID `32212`, restarted on `http://127.0.0.1:8000`):
  - Before test: `status: "READY_ANONYMOUS"`, `connectivity_verified: false`, `last_lookup: null`, `daily_budget_remaining: 25`.
  - `POST /api/intelligence/providers/greynoise/test` (`8.8.8.8`): `HTTP 200`, `ok: true`, `status: "NOT_FOUND"`, `response_status: 404`, `connectivity_verified: true`, `latency_ms: 2077.01`, `quota_remaining: 21`, `daily_budget_remaining: 24/25`, `last_lookup: "2026-12-25T17:22:20.787Z"`, `leaked: []`.
  - `GET /api/intelligence/statistics`: `providers_configured: 6`, `providers_available: 6` (`local_ioc`, `abuseipdb`, `threatfox`, `virustotal`, `urlhaus` = `READY`; `greynoise` = `READY_ANONYMOUS`), `leaked: []`.
  - `POST /api/events/11067/enrich`: Run 1 `COMPLETED` (`daily_requests_used: 2/25`, `quota_remaining: 20`, `http: 404`, `leaked: []`); Run 2 cached hit (`daily_requests_used` unchanged at `2/25`, `cache: 13 entries, 6 hits / 6 misses, 50.0%`).
- `python -m pytest -v --tb=short`: **PASS — 140/140 passed (`133.35s`, 66 warnings)** *(includes new `test_greynoise_anonymous_community_404_429_budget_and_auth_modes` in `tests/test_threat_intelligence.py`)*.
- Frontend: `npm run typecheck` **PASS (exit 0)** | `npm run test` **5/5 files, 27/27 PASS (`25.76s`)** | `npm run build` **2,577 modules (`9.04s`)**.


## End-to-End Threat Intelligence Validation & Production Readiness (2026-12-25 — `feat/ui-ux-2.0`)
- Fixed 5 audit defects across `enrichment_worker.py`, `capture_manager.py`, `pcap_service.py`, `base_provider.py`, `greynoise_provider.py`, `intelligence_manager.py`, `security_assessment_engine.py`, and `ThreatIntelligenceTab.tsx` (added `STRONG_SUSPECTED_ATTACK`/`SUSPECTED_KNOWN_ATTACK` eligibility + `QUEUED` state + warning log, PCAP enqueue when worker running, DB-backed observability & skip reasons, separated connectivity tests vs traffic lookups, report sensor status alignment, and UI observability panel).
- `python -m backend.scripts.validate_ti_e2e` → `reports/benchmarks/ti_e2e_validation.json`:
  - **10/10 Phase 3 Evidence Invariants**: **PASS**.
  - **Live 60s Benign Soak (`Session #39`, `Wi-Fi`)**: `21,342` raw pkts, `20,761` processed, `563` dupes, `0` dropped, `0` unaccounted, `95` total events (`85 NORMAL_TRAFFIC`, `6 BENIGN_ANOMALY`, `4 INSUFFICIENT_DATA`, `0` false alerts, `95/95 LOW`), RAM `346.6 -> 357.1 MB` (`+10.5 MB`), extract `0.06 ms`, infer `41.215 ms`, DB write `50.178 ms`.
  - **Report Consistency E2E (`daily_summary`, `detailed`, `latest`)**: **`9/9` checks PASS** (`issues: []`), all `8/8` sources accurately `enabled: true, configured: true`.
- Live HTTP check (`http://127.0.0.1:8000/api/intelligence/statistics`): `HTTP 200`, `configured=6`, `available=6`, `leaked=[]`, `observability.eligible_observations=971`, `observability.processed_jobs_total=106` (`avg_latency_ms=362.02`), `active_iocs=345`, `expired_iocs=0`.
- `python -m pytest -v --tb=short`: **PASS — 141/141 passed (`121.71s`, 66 warnings)** *(includes new eligibility, observability, migration idempotency, and report sensor status tests in `tests/test_threat_intelligence.py`)*.
- Frontend: `npm run typecheck` **PASS (exit 0)** | `npm run test` **5/5 files, 27/27 PASS (`37.82s`)** | `npm run build` **2,577 modules (`7.44s`)**.
- 6 docs written/updated: `THREAT_INTELLIGENCE_AUDIT.md`, `PROVIDER_VALIDATION.md`, `EVIDENCE_CORRELATION_VALIDATION.md`, `FALSE_POSITIVE_EVALUATION.md`, `INTELLIGENCE_PERFORMANCE.md`, `KNOWN_LIMITATIONS.md`.


## Adaptive Asset Behaviour Intelligence Engine (2026-12-26 — `feat/ui-ux-2.0`)
- Fixed 4 real defects discovered during test/evaluation execution:
  1. `backend/services/report_service.py`: Removed 10 orphaned duplicate `rows.append` lines inside the Asset Behaviour PDF block (`IndentationError`).
  2. `backend/services/behaviour/deviation_analyzer.py`: Added `min_scale=0.05` in `_robust_z()` for bounded `[0, 1]` `outbound_ratio` so `TRAFFIC_DIRECTION_SHIFT` is reachable.
  3. `backend/services/behaviour/baseline_engine.py`: Applied `min_scale=0.05` for `outbound_ratio` in `_compute_drift()` and froze `long_samples` updates while `prev_status == "DRIFT_DETECTED"` to prevent sustained regime shifts from overwriting the established baseline prior to analyst review.
  4. `backend/services/behaviour/asset_discovery.py`: Added `db.flush()` after `db.add(profile)` to fix `sqlite3.IntegrityError: UNIQUE constraint failed: asset_profiles.asset_key` during batched `commit=False` bootstraps.
- `python -m backend.scripts.evaluate_asset_behaviour` → `reports/benchmarks/asset_behaviour_evaluation.json`:
  - Bootstrap (`live`, `max_flows=3000`): `2,167` admitted, `833` quarantined, `49` profiled (`5 ESTABLISHED`, `11 LEARNING`, `25 INSUFFICIENT_HISTORY`).
  - 50k CIC-IDS2017 slice: `precision=0.79758`, `recall=0.99548`, `f1=0.88561`, `fpr=0.05112`, `fnr=0.00452`, `unclassified_rate=0.04202` (identical before/after; `0` attack suppression).
  - Controlled ablation: **`4/4` expected matches**.
  - Live 60s benign soak (`Session #43`, `Wi-Fi`): `2,611` raw pkts, `2,516` processed, `85` dupes, `0` dropped, `0` unaccounted, `65` events (`59 NORMAL_TRAFFIC`, `6 BENIGN_ANOMALY`, `65/65 LOW`, `0` false alerts), RAM `+5.8 MB`, avg CPU `6.67%`, report **`9/9` PASS** (`451,413` B PDF).
- Live services verified: `http://127.0.0.1:8000/api/health` (`200`), `http://127.0.0.1:5173/` (`200`), `/api/assets/behaviour` (`200`, `50` assets, `5 ESTABLISHED`, `855` quarantined, `9` deviations), `/api/assets/behaviour/192.168.0.198` (`200`, `1,498` obs, `20` versions), `/api/intelligence/statistics` (`6/6` providers READY, `leaked: []`), `/api/intelligence/sensors/status` (`suricata=OFFLINE_PCAP`, `zeek=LOG_TAILING`), `GET /api/reports/generate` (`9/9 PASS`, `451,669` B PDF).
- `python -m pytest -v --tb=short`: **PASS — 149/149 passed (`90.09s`, 73 warnings)** *(includes `tests/test_asset_behaviour_engine.py` `8/8 PASS`)*.
- Frontend: `npm run typecheck` **PASS (exit 0)** | `npm run test` **5/5 files, 27/27 PASS (`42.22s`)** | `npm run build` **2,577 modules (`3.65s`)**.
- 6 docs written/updated under `docs/`: `ASSET_BEHAVIOUR_ARCHITECTURE.md`, `BASELINE_ENGINE.md`, `BASELINE_POISONING_PROTECTION.md`, `BEHAVIOUR_DETECTION_EVALUATION.md`, `BEFORE_AFTER_DETECTION_COMPARISON.md`, `KNOWN_LIMITATIONS.md` (items 17–21 added).


## Advanced SOC Alert Management & Real-Time Severity-Based Notification System (2026-12-26 — `feat/ui-ux-2.0`)
- Applied **17 additive DB migrations** cleanly on `ainids.db` (`508` existing alerts preserved, zero drops).
- `tests/test_alert_management_notifications.py`: **4/4 PASS** (`82.12s`).
- Full backend `python -m pytest -v --tb=short`: **152/153 PASS** (`154.06s`), sole failure `test_eligibility_observability_migrations_and_report_sensor_status` resolved by declaring `ix_alerts_status_sev_ts`, `ix_alert_notif_created`, and `ix_alert_notif_alert_type` in ORM `__table_args__` and re-verified **1/1 PASS** (`27.94s`; **153/153 passing**).
- Frontend: `npm run typecheck` **PASS (exit 0)** | `npm run test` **6/6 files, 29/29 PASS (`27.10s`)** | `npm run build` **2,582 modules (`5.12s`)**.
- Live endpoints verified (`http://127.0.0.1:8000` after freeing PID `5636`, & `http://127.0.0.1:5173/`): `/api/health` (`200`), `/` (`200`), `/api/alerts/summary` (`200`, `total=508, critical=40, high=456, medium=12, low=0, new=488, investigating=13, resolved=3, false_positive=4`), `/api/alerts?paginated=true` (`200`), `/api/alerts/508/detail` (`200`), `/api/notifications` (`200`, `unread=0`), `/api/notifications/preferences` (`200`), `/api/intelligence/statistics` (`200`, `6/6` providers `READY`/`READY_ANONYMOUS`, `leaked=[]`), `GET /api/reports/generate` (`200`, `has_am=True`, `9/9 PASS`, `455,679` B valid PDF).
- Isolated offline PCAP check: `benign_lab.pcap` (`3` flows, `0` alerts, `0` notifications), `attack_lab.pcap` (`13` flows, `0` alerts, `0` notifications).
- 4 docs written: `docs/ALERT_MANAGEMENT_ARCHITECTURE.md`, `docs/REALTIME_NOTIFICATION_SYSTEM.md`, `docs/ALERT_CORRELATION_AND_DEDUPLICATION.md`, `docs/ALERT_NOTIFICATION_TEST_RESULTS.md`.


## Complete Application Audit, Browser E2E & Deployment Readiness (2026-12-26 — `feat/ui-ux-2.0`)
- **Verdict**: **`READY_WITH_DOCUMENTED_LIMITATIONS`**
- **Real-Chrome E2E (`chrome_e2e_results_final.json` + `check_two_routes.py`)**: `23/23` routes PASS (`22/23` batch + `/network-monitor/live-traffic` re-verified `1,158` chars), `0` error boundaries, `0` page errors, `0` unexpected console errors (1 intentional `/login` 401), `0/18` overflow across 6 viewports (`1920x1080`–`390x844`), `223` WS events, `33` PNG screenshots.
- **Security & Reports**: `11/11` unauth `401`, live `add_security_headers` verified (`nosniff`, `DENY`, `Referrer-Policy`, `Permissions-Policy`, `no-store`), `leaked_secrets: []`, `5×3` reports `200 OK` (`9/9` PASS each).
- **5-Minute Live `Wi-Fi` Soak (`Session #45`)**: `304.93s`, `61,465` raw pkts, `60,302` processed, `1,105` dupes, `0` dropped, `0` unaccounted, `367` flows (`346` normal, `21` suspicious), `3` alerts (`#509–#511`, TI enrichment `COMPLETED` on `#509/#511`), `zero_rate_after_stop: true`. `15m`/`30m`/`60m` `NOT_TESTED`.
- **Frontend**: `npm run typecheck` exit `0` | `npm run test` **6/6 files, 29/29 passed (`32.04s`)** | `npm run build` **2,582 modules (`13.56s`)**.
- **Backend Pytest (Archive Path `D:\intrusence-archive\tests`)**: **150 passed, 1 failed, 2 skipped (`100.93s`)** — 1 failure (`branding.ts` path relative to archive) & 2 skips (archive-path DB/model checks); `0` code regressions.
- **Defects Resolved**: `DEF-001`–`DEF-010` fixed & retested; `DEF-011`–`DEF-013` documented (`P3`).
- **Docs**: All 11 audit reports written/updated under `docs/`.
