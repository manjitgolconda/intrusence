# Intrusence — Current State (GSD)

- **Active Stage**: Complete Application Audit, Browser-Based E2E Testing, Defect Resolution & Deployment Readiness — COMPLETE (`READY_WITH_DOCUMENTED_LIMITATIONS`)
- **Branch**: `feat/ui-ux-2.0` (rollback checkpoint: `fix/audit-and-glitches` at `0861e7a`)
- **Active Model**: `v3.0-cicids2017` (production `raw_decision_threshold=0.0` kept; risk weights `0.30/0.25/0.20/0.15/0.10` unchanged)
- **Last Updated**: 2026-12-26 (`23:46 IST` / `2026-12-26T18:16:12Z`)
- **Active Blockers**: Chrome `DevToolsActivePort` not enabled (`chrome://inspect/#remote-debugging`, mitigated via Playwright real Chrome); CodeRabbit `start_security_scans` (`usage_billing_required`); native Windows `OISF.Suricata` requires elevated UAC install (WSL2 `eth0` Hyper-V NAT cannot observe Windows host physical NIC).

## Verified Metrics (Complete Application Audit & Real-Chrome E2E)
- **Defects Resolved & Retested**: `10/10` (`DEF-001`–`DEF-010`); `0` open P0/P1/P2 defects; `3` documented P3 items (`DEF-011` login lab card, `DEF-012` same-minute timeline ticks, `DEF-013` cold-load spinner).
- **Real-Chrome E2E (`chrome_e2e_results_final.json` + `check_two_routes.py`)**: **`23/23`** routes verified, `0` error boundaries, `0` JS page errors, `0` unexpected console errors (only intentional `/login` 401), `0/18` horizontal overflow across 6 viewports (`1920x1080`–`390x844`), `223` WS events, alerts filter reload + `AlertInvestigationDrawer` + all 3 popups + `NotificationCenterDrawer` verified.
- **Security & Data Integrity**: `11/11` unauth `401`, SQLi/XSS `0` rows, traversal `404`/`400`, `leaked_secrets: []`, live `add_security_headers` middleware verified on `:8000`, `13,789` events / `508` alerts (`501` open) / `53` assets / `345` IOCs / `6/6` TI providers reconciled.
- **Reports (`5 × JSON/CSV/PDF`)**: `15/15` `200 OK`, `9/9` self-validation checks, exact developer credit & valid PDFs.
- **5-Minute Live `Wi-Fi` Soak (`Session #45`)**: `304.93s`, `61,465` raw pkts, `60,302` processed, `0` dropped, `0` unaccounted, `367` flows, `3` alerts (`#509–#511`, live TI enrichment `COMPLETED` on `#509/#511`), `zero_rate_after_stop: true`; `15m`/`30m`/`60m` `NOT_TESTED`.
- **Regressions**: Frontend `typecheck` exit `0`, Vitest **`6/6` (`29/29`)**, build **`2,582` modules (`13.56s`)**; archived backend `pytest` **`150 passed, 1 failed, 2 skipped`** (`0` code regressions — 3 archive-path artifacts).
- **11 Docs Written**: `COMPLETE_APPLICATION_AUDIT.md`, `BROWSER_E2E_TEST_RESULTS.md`, `FEATURE_COVERAGE_MATRIX.csv`, `DEFECT_REGISTER.csv`, `UI_UX_AUDIT.md`, `SECURITY_AUDIT.md`, `DATA_INTEGRITY_AUDIT.md`, `PERFORMANCE_STABILITY_REPORT.md`, `REPORT_GENERATION_VALIDATION.md`, `DEPLOYMENT_READINESS_REPORT.md`, `KNOWN_LIMITATIONS.md` (items 1–28).

## Verified Metrics (Advanced SOC Alert Management & Real-Time Notification System)
- **DB Schema & Migrations**: `17` additive migrations applied cleanly on `ainids.db` (zero data loss — `508` existing alerts preserved); 3 new ORM tables (`alert_notifications`, `user_notification_states`, `user_notification_preferences`) + 13 nullable `alerts` cols + 2 `alert_audit_log` cols + matching composite indexes.
- **Backend & APIs**: `notification_service.py`, `notifications.py` router, upgraded `events.py` (`GET /api/alerts/summary`, paginated/sortable `GET /api/alerts`, 16-section `GET /api/alerts/{id}/detail`, `PATCH /api/alerts/{id}/status` with `ACKNOWLEDGED`, `POST /api/alerts/{id}/notes`), upgraded `correlation_engine.py`, `connection_manager.py`, `ws.py`, `capture_manager.py`, `pcap_service.py`, `enrichment_worker.py`.
- **Reports**: `alert_management_summary` added in `report_narrative_generator.py` & `report_service.py` (**`9/9 PASS`**, `455,679` B valid PDF, cover/watermark/credits intact).
- **Frontend**: `NotificationContext.tsx`, `SeverityPopupStack.tsx` (upper-right, priority queue `CRITICAL > HIGH > MEDIUM`, max 3, hover pause, Escape, reduced motion), `NotificationCenterDrawer.tsx`, `AlertInvestigationDrawer.tsx`, `NotificationSettingsSection.tsx`, upgraded `Layout.tsx` (unread bell badge), `AlertsTab.tsx` (8 KPI cards + 6 tabs + sorting), `SettingsTab.tsx` (9 settings + local previews), `wsHub.ts` (`skipReplay` + `onReconnect`).
- **Live Verification (`http://127.0.0.1:8000` & `http://127.0.0.1:5173/`)**: `/api/health` (`200`), `/` (`200`), `/api/alerts/summary` (`200`, `total=508`), `/api/alerts?paginated=true` (`200`), `/api/alerts/508/detail` (`200`), `/api/notifications` (`200`, `unread=0`), `/api/notifications/preferences` (`200`), `/api/intelligence/statistics` (`200`, `6/6` providers READY, `leaked: []`), `GET /api/reports/generate` (`200`, `9/9 PASS`, `455,679` B PDF).
- **Isolated Offline PCAP Check**: `benign_lab.pcap` (`3` flows, `0` alerts/notifs), `attack_lab.pcap` (`13` flows, `0` alerts/notifs).
- **Backend Pytest**: `tests/test_alert_management_notifications.py` **4/4 PASS**; full suite **152/153 PASS**, sole migration-index failure fixed and re-verified **1/1 PASS** (**153/153 passing**).
- **Frontend**: `npm run typecheck` **PASS (exit 0)** | `npm run test` **6/6 files, 29/29 PASS (`27.10s`)** | `npm run build` **2,582 modules (`5.12s`)**.
- **4 Docs Written**: `docs/ALERT_MANAGEMENT_ARCHITECTURE.md`, `docs/REALTIME_NOTIFICATION_SYSTEM.md`, `docs/ALERT_CORRELATION_AND_DEDUPLICATION.md`, `docs/ALERT_NOTIFICATION_TEST_RESULTS.md`.

## Verified Metrics (Adaptive Asset Behaviour Intelligence Engine)
- **Phase 1 DB Reconciliation (`975` eligible vs `110` enrichment jobs — 100% explained)**: `855` pre-TI (`session_id < 28`), `2` legacy `NULL`-session, `110/110` post-TI `COMPLETED` `EnrichmentJob` rows (`0` failed/dupes, avg `362.02 ms`), `8` post-TI offline script runs with worker stopped.
- **New Architecture**: `backend/services/behaviour/{asset_discovery,baseline_engine,deviation_analyzer}.py`, 5 new ORM tables (`asset_profiles`, `asset_baselines`, `baseline_version_history`, `behaviour_deviations`, `baseline_quarantine`), `GET/POST /api/assets/behaviour*`, `AssetsTab.tsx` (`Behaviour Intelligence` + `Asset Investigation Drawer`), `report_narrative_generator.py` & `report_service.py` (**Asset Behaviour & Baseline Intelligence** section).
- **Evaluation Benchmark (`reports/benchmarks/asset_behaviour_evaluation.json`)**:
  - **Bootstrap (`ainids.db`, `live`, `max_flows=3000`)**: `2,167` admitted, `833` quarantined, `49` profiled (`5 ESTABLISHED`, `11 LEARNING`, `25 INSUFFICIENT_HISTORY`); post-soak **`50` profiled (`5/11/34`, `855` quarantined, `9` informational deviations)**.
  - **50k Held-Out CIC-IDS2017 Slice**: `precision=0.79758`, `recall=0.99548`, `f1=0.88561`, `fpr=0.05112`, `fnr=0.00452`, `unclassified_rate=0.04202` (**0 attack suppression** — missing baselines stay `UNCERTAIN_NO_BASELINE`).
  - **Controlled Deviation Ablation**: **`4/4` expected matches** (`CONFIRMS_NORMAL` on normal HTTPS/DNS, `CONFIRMS_UNUSUAL` on exfil burst & port scan).
  - **Isolated Lab PCAPs**: `benign_lab.pcap` (`3` flows, `0` deviations), `attack_lab.pcap` (`13` flows, `0` deviations).
  - **Live 60s Benign Soak (`Session #43`, `Wi-Fi`)**: `2,611` raw pkts, `2,516` processed, `85` dupes, **`0` dropped**, **`0` unaccounted**, `65` events (`59 NORMAL_TRAFFIC`, `6 BENIGN_ANOMALY`, **`65/65 LOW`**, **`0` false alerts**), extract `0.116 ms`, infer `52.014 ms`, DB write `31.664 ms`, RAM `358.2 -> 364.0 MB` (`+5.8 MB`), avg CPU `6.67%`, DB `+2,648.0 KB`, detailed report **`9/9` PASS** (`451,413` B PDF).
- **Live Services**: FastAPI `http://127.0.0.1:8000` (`200`), Vite `http://127.0.0.1:5173/` (`200`), `/api/assets/behaviour` (`200`), `/api/assets/behaviour/192.168.0.198` (`200`, `ESTABLISHED`, `1,498` obs, `20` versions), `/api/intelligence/statistics` (`6/6` providers READY, `leaked: []`), `/api/intelligence/sensors/status` (`suricata=OFFLINE_PCAP`, `zeek=LOG_TAILING`), `GET /api/reports/generate` (`9/9 PASS`, `451,669` B PDF).
- **Backend Pytest (`python -m pytest -v --tb=short`)**: **149/149 PASS** (`90.09s`, 73 warnings; includes `tests/test_asset_behaviour_engine.py` `8/8 PASS`).
- **Frontend**: `npm run typecheck` **PASS (exit 0)** | `npm run test` **5/5 files, 27/27 PASS (`42.22s`)** | `npm run build` **2,577 modules (`3.65s`)**.
- **6 Docs Written/Updated**: `docs/ASSET_BEHAVIOUR_ARCHITECTURE.md`, `docs/BASELINE_ENGINE.md`, `docs/BASELINE_POISONING_PROTECTION.md`, `docs/BEHAVIOUR_DETECTION_EVALUATION.md`, `docs/BEFORE_AFTER_DETECTION_COMPARISON.md`, `docs/KNOWN_LIMITATIONS.md` (items 17–21 appended).

## Verified Metrics (E2E Threat Intelligence Validation & Production Readiness)
- **All 6 TI Providers Active (`6/6` configured & available, `leaked: []`)**: `local_ioc`, `abuseipdb`, `threatfox`, `virustotal`, `urlhaus` (`READY`), `greynoise` (`READY_ANONYMOUS`).
- **Passive Sensors**: Suricata `8.0.3` (`OFFLINE_PCAP`, WSL2 `Ubuntu`), Zeek `8.0.12` (`LOG_TAILING`, WSL2 `Ubuntu`, `d:\intrusence-main\logs\zeek`).
- **E2E Pipeline Validation (`reports/benchmarks/ti_e2e_validation.json`)**:
  - **10/10 Phase 3 Evidence Invariants**: **PASS**.
  - **Live 60s Benign Soak (`Session #39`, `Wi-Fi`)**: `21,342` raw pkts, `20,761` processed, `563` dupes, `0` dropped, `0` unaccounted, `95` total events (`85 NORMAL_TRAFFIC`, `6 BENIGN_ANOMALY`, `4 INSUFFICIENT_DATA`, `0` false alerts, `95/95 LOW`), RAM `346.6 -> 357.1 MB` (`+10.5 MB`), extract `0.06 ms`, infer `41.215 ms`, DB write `50.178 ms`.
  - **Report Consistency E2E (`daily_summary`, `detailed`, `latest`)**: **`9/9` checks PASS** (`issues: []`), `8/8` sources accurately `enabled: true, configured: true`.
  - **DB Historical Audit**: `12,952` events, `12,710` flows, `106/106` `EnrichmentJob` `COMPLETED` (avg `362.02 ms`), `345` active / `0` expired IOCs, `13` cache entries.
- **Backend Pytest (`python -m pytest -v --tb=short`)**: **141/141 PASS** (`121.71s`, 66 warnings).
- **Frontend**: `npm run typecheck` **PASS (exit 0)** | `npm run test` **5/5 files, 27/27 PASS (`37.82s`)** | `npm run build` **2,577 modules (`7.44s`)**.
- **6 Deliverables Written**: `docs/THREAT_INTELLIGENCE_AUDIT.md`, `docs/PROVIDER_VALIDATION.md`, `docs/EVIDENCE_CORRELATION_VALIDATION.md`, `docs/FALSE_POSITIVE_EVALUATION.md`, `docs/INTELLIGENCE_PERFORMANCE.md`, `docs/KNOWN_LIMITATIONS.md`.

## Verified Metrics (GreyNoise Anonymous Community API — 6/6 TI Providers Ready)
- **All 6 TI Providers Active (`6/6` configured & available, `leaked: []`)**: `local_ioc` (`READY`), `abuseipdb` (`READY`), `threatfox` (`READY`), `virustotal` (`READY`), `urlhaus` (`READY`), `greynoise` (**`READY_ANONYMOUS`**, `Access Mode: Community API`, `API Key: Not required`, `daily_budget: 25`, `cache_enabled: true`).
- **Live Connectivity (`POST /api/intelligence/providers/greynoise/test`, `8.8.8.8`)**: `HTTP 200`, `ok: true`, `status: NOT_FOUND`, `response_status: 404` (genuine GreyNoise no-record response — no auth header sent, never classified as benign), `connectivity_verified: true`, `latency_ms: 2077.01`, `quota_remaining: 21`, `daily_budget_remaining: 24/25`, `last_lookup: 2026-12-25T17:22:20.787Z`.
- **Live Enrichment & Cache (`POST /api/events/11067/enrich`)**: Run 1 `COMPLETED` (`daily_requests_used: 2/25`, `quota_remaining: 20`, `http: 404`); Run 2 cached hit (`daily_requests_used` unchanged at `2/25`, `cache: 13 entries, 6 hits / 6 misses, 50.0%`).
- **Backend Pytest (`python -m pytest -v --tb=short`)**: **140/140 PASS** (`133.35s`, 66 warnings).
- **Frontend**: `npm run typecheck` **PASS (exit 0)** | `npm run test` **5/5 files, 27/27 PASS (`25.76s`)** | `npm run build` **2,577 modules (`9.04s`)**.

## Verified Metrics (Zeek WSL2 Integration Fix — `Zeek 8.0.12`)
- **Zeek Sensor (`LOG_TAILING`)**: `WSL2_UBUNTU` (`Ubuntu 26.04 LTS`), `/opt/zeek/bin/zeek version 8.0.12`, JSON + Community ID policy (`configs/zeek/intrusence.zeek`), tailing `d:\intrusence-main\logs\zeek` (`running: true`, `"Yes (Log Tailing)"`, never falsely `LIVE_RUNNING`).
- **Root Causes Fixed**: (1) `which zeek` missed `/opt/zeek/bin`; (2) `wsl.exe -- bash -c` expanded `$c` prematurely; (3) Windows `text=True` CRLF broke `bash -s`. Switched `_probe_wsl_zeek()` to raw UTF-8 LF bytes over `stdin` (`bash -s`) + configurable `ZEEK_WSL_DISTRO`, `ZEEK_BIN_PATH`, `ZEEK_MODE`, `ZEEK_INTERFACE`, `ZEEK_LOG_DIR`.
- **Hybrid Offline PCAP Evaluation (`reports/benchmarks/sensor_hybrid_evaluation.json`)**:
  - `benign_lab.pcap`: Suricata `8.0.3` `558.28 ms` (`0` alerts, `0%` FP); Zeek `8.0.12` `1,566.52 ms` (`conn: 3, dns: 1, ssl: 1, http: 2, weird: 1` = `8` records, `7` correlated, `1` unmatched, `8/8` dupes skipped, worker `17.8 ms`).
  - `attack_lab.pcap`: Suricata `8.0.3` `383.85 ms` (`6/6` correlated, `6/6` dupes skipped); Zeek `8.0.12` `884.05 ms` (`conn: 13, dns: 1, http: 1` = `15` records, **`15/15` correlated**, `0` unmatched, `15/15` dupes skipped, worker `14.13 ms`).
  - Totals: `suricata_correlated: 6/6`, `zeek_correlated: 22/23` (`1` unmatched), `db_size_kb: 672.0`, RSS `401.6 -> 343.2 MB`.
- **5s Live WSL2 `eth0` Probe**: `9` pkts received, `0 (0.00%)` dropped, Hyper-V NAT `172.20.240.0/20` only.
- **Live Log Tailer (`d:\intrusence-main\logs\zeek`)**: `4/4` real Zeek JSON records ingested across `3` batches (`conn`, `dns`, `http` with native Community IDs), `0` errors, `0` malformed, `process_rss_mb: 269.2 MB`.
- **Backend Pytest (`python -m pytest -v --tb=short`)**: **139/139 PASS** (`125.56s`, 66 warnings).
- **Frontend**: `npm run typecheck` **PASS (exit 0)** | `npm run test` **5/5 files, 27/27 PASS** (`12.79s`) | `npm run build` **2,577 modules (`3.51s`)**.
- **TI Providers**: `5/5` configured & `READY` (`local_ioc`, `abuseipdb`, `threatfox`, `virustotal`, `urlhaus`; `345` active IOCs; `0` secrets leaked).

## Verified Metrics (All 4 External TI Keys Reverified — 5/5 Providers Ready)
- **Live Providers (`5/5` configured & `READY`, `0` secrets leaked)**: `local_ioc` (`345` active IOCs), `abuseipdb` (`quota_remaining: 995`), `threatfox` (`1,984` available, `250` synced), `virustotal`, `urlhaus` (`circuit_breaker: CLOSED`, `last_error: null`); optional `greynoise` `UNCONFIGURED`.
- **Live Connectivity Tests (`POST /api/intelligence/providers/{name}/test`, `1.1.1.1`)**:
  - `abuseipdb`: `HTTP 200`, `ok: true`, `NOT_FOUND`, `1,191.97 ms`, `quota_remaining: 995`
  - `threatfox`: `HTTP 200`, `ok: true`, `NOT_FOUND`, `1,048.44 ms`
  - `virustotal`: `HTTP 200`, `ok: true`, `NOT_FOUND`, `1,062.15 ms`
  - `urlhaus`: `HTTP 200`, `ok: true`, `NOT_FOUND`, `1,171.11 ms`
- **ThreatFox Sync (`POST /api/intelligence/providers/threatfox/sync?days=1&limit=250`)**: `HTTP 200`, `ok: true`, `total_available: 1984`, `inserted: 90`, `updated: 160`, `rejected: 0`, `3,386.54 ms`.
- **E2E Enrichment (`POST /api/events/11067/enrich`)**: `HTTP 200`, `COMPLETED`, `1,035.34 ms`, `leaked: []`; cache `entries: 6, hits: 4, misses: 1, hit_rate_pct: 80.0`.
- **Hardening**: `URLhausProvider.lookup()` and `ThreatFoxProvider.lookup()` now reject invalid JSON `query_status` as `ERROR` instead of `NOT_FOUND`; `URLhausProvider` now records both `last_lookup_utc` and `last_sync_utc`.
- **Backend Pytest (`python -m pytest -v --tb=short`)**: **136/136 PASS** (`94.23s`, 66 warnings).
- **Live Services**: FastAPI backend on `http://127.0.0.1:8000` (`200 OK`) & Vite on `http://127.0.0.1:5173/` (`200 OK`).

## Verified Metrics (VirusTotal v3 Live Activation)
- **Live Providers (`4/4` configured & `READY`, `0` secrets leaked)**: `local_ioc`, `abuseipdb`, `threatfox`, `virustotal` (`circuit_breaker: CLOSED`, `last_error: null`).
- **VirusTotal v3 Connectivity (`POST /api/intelligence/providers/virustotal/test`, `1.1.1.1`)**: `HTTP 200`, `ok: true`, `status: NOT_FOUND`, `latency_ms: 1496.98`, `last_lookup` & `last_sync` populated (`2026-12-25T15:49:39.686Z` -> `2026-12-25T15:50:13.167Z`).
- **E2E Enrichment (`POST /api/events/11067/enrich`)**: Live `1,550.24 ms` (`COMPLETED`, `secret_leaked: false`) -> Cached `184.09 ms` (`COMPLETED`, `secret_leaked: false`); cache stats `entries: 5, hits: 7, misses: 1, hit_rate_pct: 87.5`.
- **Telemetry Fix**: `VirusTotalProvider.lookup()` now updates `last_lookup_utc` and `last_sync_utc` on both HTTP `200` and `404` responses.
- **Backend Pytest (`python -m pytest -v --tb=short`)**: **136/136 PASS** (`98.04s`, 66 warnings).
- **Live Services**: FastAPI backend on `http://127.0.0.1:8000` (`200 OK`) & Vite on `http://127.0.0.1:5173/` (`200 OK`).

## Verified Metrics (Suricata & Zeek Sensor Integration — Hybrid IDS)
- **Suricata Sensor (`READY_OFFLINE_PCAP`)**: `WSL2_UBUNTU`, `Suricata 8.0.3 RELEASE`, Emerging Threats Open (`69,785` rule lines / `53,800` enabled), `ips_mode: false`, metadata-only passive config (`configs/suricata/suricata-intrusence.yaml`).
- **Zeek Sensor (`OPTIONAL_NOT_INSTALLED`)**: Structured JSON adapter + `configs/zeek/intrusence.zeek` ready and unit-tested; binary unavailable in Ubuntu 26.04/Kali WSL2 without `libc6` downgrade.
- **Offline Lab PCAP Hybrid Evaluation (`reports/benchmarks/sensor_hybrid_evaluation.json`)**:
  - `benign_lab.pcap` (`17` pkts, `3` flows): Intrusence `317.74 ms`, `0` ML alerts; Suricata `8.0.3` `3,024.08 ms`, **`0` alerts (`0%` FP)**, `0` malformed, ingest `0.53 ms`.
  - `attack_lab.pcap` (`20` pkts, `13` flows): Intrusence `183.52 ms`, `0` ML alerts (short synthetic probes); Suricata `8.0.3` `1,331.56 ms`, **`6` genuine EVE alerts**, **`6/6 (100%)` correlated** to events `[4, 5, 8, 9, 14, 16]`, `0` unmatched, `121.45 ms`; re-ingest & worker poll skipped **`6/6` duplicates** (`7.89 ms` / `8.15 ms`).
  - RSS `402.8 MB -> 341.9 MB`, temp DB `640.0 KB`.
- **Backend Pytest (`python -m pytest -v --tb=short`)**: **136/136 PASS** (`80.68s`, 66 warnings; includes `tests/test_sensors_integration.py` `4/4 PASS`).
- **Frontend**: `npm run typecheck` **PASS** (exit 0) | `npm run test` **5/5 files, 27/27 PASS** (`8.00s`) | `npm run build` **PASS** (`2,577` modules, `3.51s`).
- **Live Services**: FastAPI backend on `http://127.0.0.1:8000` (`GET /api/intelligence/sensors/status` `200 OK`, `READY_OFFLINE_PCAP` + `OPTIONAL_NOT_INSTALLED`, `process_rss_mb: 313.3`) & Vite on `http://127.0.0.1:5173/` (`200 OK`).
- **5 Deliverables**: `docs/SURICATA_INTEGRATION.md`, `docs/ZEEK_INTEGRATION.md`, `docs/SENSOR_CORRELATION_VALIDATION.md`, `docs/SENSOR_PERFORMANCE_REPORT.md`, `docs/HYBRID_DETECTION_EVALUATION.md`.

## Verified Metrics (Real Threat Intelligence Activation — AbuseIPDB & ThreatFox)
- **Live Providers (`READY`, 0 secrets leaked)**: `local_ioc` (`250` active IOCs), `abuseipdb` (`HTTP 200 OK`, quota `996` remaining, `758.27 ms` live / `0.0 ms` cached), `threatfox` (`HTTP 200 OK`, `1,960` available in 24h, `250` synced, dedup `0 inserted / 250 updated`).
- **E2E Enrichment (`Event #11067`)**: `COMPLETED` (`1,305.58 ms`), original ML untouched, zero fabricated matches; `ip_port` exact-match bug fixed (`47.250.127.169:443` `True`, port `1` `False`, bare IP `False`).
- **Backend Pytest (`python -m pytest -v --tb=short`)**: **132/132 PASS** (`61.43s`)
- **Frontend**: `npm run typecheck` **PASS** (exit 0) | `npm run test` **5/5 files, 27/27 PASS** (`10.87s`) | `npm run build` **PASS** (`2,577` modules, `9.42s`)
- **Live Services**: Backend on `http://127.0.0.1:8000` (`worker.running: true`) & Vite on `http://127.0.0.1:5173/`.
- **Doc**: `docs/REAL_THREAT_INTELLIGENCE_ACTIVATION.md`.

## Verified Metrics (Developer Credit & Watermark System)
- **Backend Pytest (`python -m pytest -v --tb=short`)**: **130/130 PASS** (`73.04s`, 115 existing + 15 new branding/watermark/PDF tests)
- **Frontend**: `npm run typecheck` **PASS** (exit 0) | `npm run test` **5/5 files, 27/27 PASS** (`17.21s`) | `npm run build` **PASS** (`2,577` modules, `4.10s`)
- **Live `ainids.db` Multi-Page PDF Audit (5 report types)**: **5/5 PASS** (`7–8` pages, all 4 exact developers, diagonal watermark + wrapped footer + `Page X of Y` + Report ID on every page, `validation_passed: true`)
- **PDF Watermark Redesign**: `INTRUSENCE` (`66 pt`, extra-bold `2 Tr`, `#A52E36`, `13%` opacity) + single-line `Powered by Manjit Golconda · G. Andrew · T. Vinod Kumar · E. Manikanth Reddy` (`7.5 pt`, fill-only isolated `q...Q`, `#A52E36`, `22%` opacity), rotated `30°`, visually inspected on all 7 pages of `sample_detailed_all.pdf` & all 3 pages of `sample_executive_latest.pdf`. Targeted suites (`test_developer_watermark_branding.py`, `test_intelligent_reporting.py`, `test_live_pipeline.py`): **35/35 PASS** (`32.83s`).
- **Doc**: `docs/DEVELOPER_WATERMARK_BRANDING.md`.

## Verified Metrics (Intelligent Report Narrative Engine)
- **Backend Pytest (`python -m pytest -v --tb=short`)**: **115/115 PASS** (`70.71s`, 102 existing + 13 new 12-scenario reporting tests)
- **Frontend**: `npm run typecheck` **PASS** (exit 0) | `npm run test` **4/4 files, 22/22 PASS** (`17.90s`) | `npm run build` **PASS** (`2,575` modules, `2.80s`)
- **Live `ainids.db` Smoke Test (6 style×scope runs)**: All **6/6 PASS (`9/9` validation checks each)** — `latest` (`Session #34`, `292` events, `Low observed security risk`) & `all` (`5,998` events, `Critical security concern`)
- **Doc**: `docs/INTELLIGENT_REPORT_ENGINE.md`.

## Verified Metrics (Analytics Correction & Extended Live Validation)
- **Backend Pytest (`python -m pytest -v --tb=short`)**: **102/102 PASS** (`60.72s`, 99 existing + 3 new analytics/outbound tests)
- **Frontend**: `npm run typecheck` **PASS** (exit 0) | `npm run test` **4/4 files, 22/22 PASS** (`25.75s`) | `npm run build` **PASS** (`2,575` modules, `1.11s`; `RiskAnalyticsTab` `50.89 kB → 15.16 kB`)
- **Extended Validation (`reports/benchmarks/extended_live_validation.json`, `317.71s`)**:
  - **Live 5-min (`Session #33`, `Ethernet`, `300s`)**: `289` flows, `100%` RF benign, `40 BENIGN_ANOMALY`, `1 UNCLASSIFIED (0.35%)`, `2 SUSPICIOUS (0.69%)`, `0` scan/proto/flood, `286 LOW / 1 MED / 2 HIGH`
  - **Replay 15-min (`Session #29`, `875` flows)**: `0.57%` unclassified, `0.57%` suspicious, `870 LOW / 5 MED / 0 HIGH`
  - **Replay 36-min (`Session #17`, `1,582` flows)**: `2.65%` unclassified, `0.19%` suspicious, `1,582 LOW / 0 HIGH`
  - **50k CIC-IDS2017**: `recall=0.99548`, `f1=0.88561`, `rf_gated_macro_f1=0.87141`
- **3 Reports**: `ANALYTICS_DENOMINATOR_AUDIT.md`, `OUTBOUND_TRANSFER_RULE_VALIDATION.md`, `EXTENDED_LIVE_VALIDATION.md`.

## Verified Metrics (Unclassified Anomaly Audit — Phases 1–11)
- **Root Cause of `856` Unclassified Anomalies**: `146` (`17.1%`) obsolete `v2.0-synthetic_demo` + `705` (`82.4%`) pre-Stage-3 `v3.0-cicids2017` (`contextual_assessment=NULL`) + only `5` (`0.6%`) post-Stage-3; zero join duplication (`992 == 992`).
- **Fresh Benign Live Session `#31` (`22s`, `Ethernet`)**: `41` flows, `100%` RF benign, `7` IF anoms (`17.07%`), `6 BENIGN_ANOMALY`, **`0 UNCLASSIFIED_ANOMALY (0.0%)`**, `0 HIGH`/`CRITICAL`.
- **IF Math Audit**: `max_abs_diff = 0.0`, exact `predict() == -1` match, `0` clipped at `100.0` or `99.99`.
- **Backend Pytest (`python -m pytest -v --tb=short`)**: **99/99 PASS** (`73.15s`, 96 existing + 3 new audit tests)
- **Frontend**: `npm run typecheck` **PASS** (exit 0) | `npm run test` **4/4 files, 22/22 PASS** (`15.83s`) | `npm run build` **PASS** (`2,575` modules, `2.57s`)
- **5 Reports**: `UNCLASSIFIED_ANOMALY_ROOT_CAUSE.md`, `DETECTION_STAGE_BREAKDOWN.md`, `LIVE_FEATURE_DRIFT_REPORT.md`, `BENIGN_TRAFFIC_VALIDATION.md`, `MODEL_CALIBRATION_RESULTS.md`.

## Verified Metrics (False Positive Correction & Severity Calibration)
- **Backend Pytest (`python -m pytest -v --tb=short`)**: **96/96 PASS** (`49.14s`, 90 existing + 6 new calibration tests)
- **Frontend**: `npm run typecheck` **PASS** (exit 0) | `npm run test` **4/4 files, 22/22 PASS** (`25.59s`) | `npm run build` **PASS** (`2,575` modules, `5.98s`)
- **Before/After Calibration (`reports/benchmarks/false_positive_calibration.json`, `22.02s`)**:
  - Historical live replay (`58` rows): `POSSIBLE_SCANNING_ACTIVITY` `33 → 0`, `PROTOCOL_ANOMALY` `5 → 0`, `POSSIBLE_FLOODING_ACTIVITY` `3 → 0`, `SUSPICIOUS_BEHAVIOUR` `53 → 4`, `BENIGN_ANOMALY` `0 → 48`, `HIGH` severity `58 → 0` (`54 LOW`, `4 MEDIUM`)
  - 50k CIC-IDS2017 slice: `rf_gated_macro_f1=0.87141`, `hybrid_recall=0.99548`, `unknown_anomaly_rate=0.04202`, `HIGH` unclassified alerts `2,101 → 0`
  - 7 controlled lab fixtures: 3 normal (`BENIGN_ANOMALY`, `LOW`, risk `19`), 4 genuine threats (`HIGH`, risk `53–54`)
- **Report**: `docs/FALSE_POSITIVE_ROOT_CAUSE_AND_CALIBRATION.md`

## Verified Metrics (Threat Intelligence Integration — Phases 1–7)
- **Backend Pytest (`python -m pytest -v --tb=short`)**: **90/90 PASS** (`40.11s`, 81 existing + 9 new TI tests)
- **Frontend**: `npm run typecheck` **PASS** (exit 0) | `npm run test` **4/4 files, 22/22 PASS** (`26.27s`) | `npm run build` **PASS** (`2,575` modules, `5.41s`)
- **7-Experiment TI Evaluation (`reports/benchmarks/threat_intelligence_evaluation.json`, `10.26s`)**:
  - Part A (`50,000` held-out CIC-IDS2017 rows): IF only `F1=0.61996`/`FPR=0.05057` | RF raw `Acc=0.99904`/`MacroF1=0.90585` | RF gated@0.60 `Acc=0.99874`/`FPR=0.00060`/`MacroF1=0.87141` | Hybrid IF+RF `Acc=0.95672`/`Recall=0.99548`/`F1=0.88561`/`Unknown=4.202%` | `0` false escalations with no historical TI
  - Part B (`10` controlled multi-source fixtures): Exp 7 Complete Multi-Source **`10/10` expectations PASS**
- **Docs**: 10 new + 1 updated docs under `docs/` (`THREAT_INTELLIGENCE_*.md`, `IOC_DATABASE_DESIGN.md`, `SURICATA_INTEGRATION.md`, `ZEEK_INTEGRATION.md`, `ANOMALY_CLASSIFICATION_ENGINE.md`, `EVIDENCE_CORRELATION_LOGIC.md`, `CLASSIFICATION_EVALUATION.md`, `DEPLOYMENT_GUIDE.md`)
- **Ports**: `8000` and `5173` verified free.

## Verified Metrics (Network Monitoring Validation + Timestamp/Timezone + UI/UX 2.0)
- **TypeScript (`npm run typecheck`)**: PASS (exit 0)
- **Vitest (`npm run test`)**: **4/4 files, 22/22 tests PASS** (`7.29s`)
- **Production Build (`npm run build`)**: PASS (`6.27s`, 2,574 modules)
- **Backend Pytest (`python -m pytest -v --tb=short`)**: **75/75 PASS** (`21.99s`)
- **Live Validation (`Ethernet`, `192.168.0.198`)**:
  - 20s vs TShark: `1,101` processed vs `1,069` TShark IP, `0` dropped, `0` unaccounted, `STOPPED` + `0.0` rates verified
  - 61.11s soak: `0` false duplicates (down from `78.0%`), `0` dropped, max queue depth `2` (down from `2,630`), avg CPU `5.24%`, peak CPU `33.0%`, RAM `+1.09 MB`, P50 inference `19.016 ms`, DB write `30.837 ms`
  - `n_jobs=1` vs `n_jobs=2`: `max_if_score_diff = 0.0`, `max_rf_proba_diff = 0.0`
  - Deterministic PCAP: `11 ok, 2 arp, 1 malformed`, `0` excluded (`ICMPv6` fixed), `4` flows, `0` NaN/Inf, `2024` timestamps preserved
- **Reports**: 10 evidence-based docs under `docs/` (`NETWORK_MONITORING_AUDIT.md`, `REAL_TRAFFIC_VALIDATION.md`, `FEATURE_COMPATIBILITY_MATRIX.md`, `MODEL_INFERENCE_VALIDATION.md`, `DETECTION_EVALUATION.md`, `PERFORMANCE_BENCHMARK.md`, `SECURITY_HARDENING.md`, `DEPLOYMENT_GUIDE.md`, `NETWORK_MONITORING_TEST_RESULTS.md`, `KNOWN_LIMITATIONS.md`)

## Phases 9–16 Verified Baseline
- **Dataset**: 2,830,743 raw → 2,498,105 cleaned CIC-IDS2017 rows across 15 classes (843.66 MB)
- **Feature Schema**: `v3.0.0` (`f2719ca3d5ddae5f`), 65 verified, 13 excluded, 28/28 PCAP checks PASS
- **Model `v3.0-cicids2017`**: IF `AUC=0.81566` / `F1=0.62522` | RF `Acc=0.99871` / `WtF1=0.99877` / `MacroF1=0.82969` / `BinFPR=0.00088` | HybridOR `Recall=0.99890` / `F1=0.87874`
- **Research Suite**: 7 experiments, 20 graphs × 3 formats (PNG/SVG/PDF), `97.27%` alert reduction, `812.2 flows/s` (batch 32)
