# Intrusence — Append-Only Change Log

> **STRICT APPEND-ONLY POLICY**
>
> - Always **append** new entries chronologically at the **bottom** of this file.
> - **Never** delete, truncate, rewrite, reorder, or overwrite any previous entry.
> - Record every code, configuration, dependency, model, database, UI, test, or documentation update with both **IST (`Asia/Kolkata`)** and **UTC (`Z`)** timestamps, exact files changed, summary of changes, and verification results.

---

## Entry 1 — Commit `04a1dcb` — Initial Commit
- **Reference:** Git commit `04a1dcb`
- **Summary:** Initial AI-NIDS platform baseline with FastAPI backend, SQLite database, React/Vite frontend, and initial ML pipeline.

---

## Entry 2 — Commit `37054c2` — Phases 9–16: CIC-IDS2017 ML v3.0, Live Integration, SOC Intelligence, Research Suite & Hardening
- **Reference:** Git commit `37054c2` (2026-12-23)
- **Summary:**
  - Ingested official CIC-IDS2017 dataset (`2,830,743` raw → `2,498,105` cleaned rows across 15 classes; `843.66 MB`).
  - Defined versioned `v3.0.0` feature schema (`schema_hash: f2719ca3d5ddae5f`) with 65 verified active features and 13 excluded features.
  - Trained genuine `sklearn` `IsolationForest` (`AUC=0.81566`, `F1=0.62522`) + `RandomForestClassifier` (`Acc=0.99871`, `WtF1=0.99877`, `MacroF1=0.82969`, `BinFPR=0.00088`) artifacts under `models/v3.0-cicids2017/`.
  - Integrated real-time Scapy/Npcap live capture, Flow Investigation, passive network topology, drift monitoring, and 7 research experiments (20 graphs × PNG/SVG/PDF).
  - Applied application security hardening (mandatory `SECRET_KEY`, JWT auth/RBAC, zip-slip block, SHA-256 artifact checksum verification, synthetic fallback refusal in Live Mode).
- **Verification:** `python -m pytest -v --tb=short` — **59/59 passed**; `npm run build` — **2,545 modules**.

---

## Entry 3 — Commit `0861e7a` — Audit & Glitch Fixes (`fix/audit-and-glitches`)
- **Reference:** Git commit `0861e7a` (branch `fix/audit-and-glitches`, preserved as rollback checkpoint)
- **Summary:** Resolved backend authentication, synchronization, and warning bugs alongside frontend UI glitches.

---

## Entry 4 — 2026-12-24 — UI/UX 2.0 Complete Enterprise Frontend Modernization
- **Branch:** `feat/ui-ux-2.0`
- **Summary:**
  - Applied official dark Burgundy / Wine / Crimson / Coral / Peach / Blush palette (`#351016`, `#A52E36`, `#E25454`, `#FF806A`, `#FFB29D`, `#FFE5DE`).
  - Consolidated navigation from 19 flat sidebar items to 6 primary destinations (`Dashboard`, `Network Monitor`, `Security Center`, `Analytics & Reports`, `AI & Research`, `System`) with horizontal internal tabs and 18 legacy URL redirects.
  - Removed 18 superseded flat legacy page files under `frontend/src/pages/`.
  - Implemented Zustand user-scoped persistent filter store, 7 reusable hooks, compact `FilterToolbar` with removable chips/presets, `sessionStorage` isolation for sensitive searches, singleton `wsHub`, Standard/Advanced display mode, `Ctrl+K` command palette, 6-step onboarding, and collision-aware Network Map.
  - Added Vitest test setup (`frontend/vitest.config.ts`, `frontend/src/test/setup.ts`), `persistentFilters.test.tsx`, `navigationAndStorage.test.tsx`, and `designSystemAudit.test.ts`.
  - Written planning docs under `.planning/` and completion report `reports/UI_UX_2_COMPLETION_REPORT.md`.
- **Verification:** `npm run typecheck` exit `0`, `npm run test` (3/3 files, 10/10 passed), `npm run build` (2,572 modules, `2.40s`), `pytest` (59/59 passed).

---

## Entry 5 — 2026-12-24 — Complete Timestamp & Timezone Correction (UTC Storage / IST Display)
- **Branch:** `feat/ui-ux-2.0`
- **Root Cause:** Existing SQLite records were already accurate UTC; backend serialization dropped trailing `Z`, causing browsers to interpret UTC strings ambiguously. **Zero database records were modified or shifted.**
- **Key Files Added/Modified:**
  - Added `backend/utils/datetime_utils.py` (`UTC`, `IST = ZoneInfo("Asia/Kolkata")`, `serialize_utc`, `format_display`, `local_date_range_to_utc`, `preset_range_to_utc`, `from_unix_timestamp`).
  - Added `tzdata` to `requirements.txt`.
  - Added authenticated `GET /api/system/time` in `backend/api/routers/system.py`.
  - Updated backend routers (`events`, `incidents`, `monitoring`, `dashboard`, `analytics`, `reports`, `system`, `ml`, `research`), services (`report_service`, `topology_service`, `health_service`), `capture_manager.py`, and `connection_manager.py` to emit canonical ISO 8601 UTC (`...Z`).
  - Added `frontend/src/utils/dateTime.ts` and `frontend/src/components/ui/DateTimeComponents.tsx` (`Timestamp`, `RelativeTimestamp`, `LiveClock`, `TimezoneSelector`).
  - Added Time & Date Preferences (`Asia/Kolkata` IST default) in `SettingsTab.tsx` and RTT-adjusted clock skew monitoring in `SystemHealthTab.tsx`.
  - Added `tests/test_timestamps.py` (9 tests) and `frontend/src/__tests__/timestamps.test.tsx` (12 tests); updated `persistentFilters.test.tsx` to canonical ISO UTC (`...Z`).
  - Added `docs/TIMESTAMP_AUDIT.md`, `docs/TIMEZONE_ARCHITECTURE.md`, and `docs/TIMESTAMP_VERIFICATION.md`.
- **Verification:** `tests/test_timestamps.py` — **9/9 passed** (`5.30s`); frontend `npm run typecheck` exit `0`, `npm run test` — **4/4 files, 22/22 passed**, `npm run build` — **2,574 modules**.

---

## Entry 6 — 2026-12-24 13:34 IST (`2026-12-24T08:04Z`) — Real-Time Network Monitoring Validation, Optimization & Deployment Readiness
- **Branch:** `feat/ui-ux-2.0`
- **Files Modified / Added:**
  - `backend/capture/packet_parser.py` — Added `parse_scapy_packet_detailed()` (`arp`, `non_ip`, `unsupported_l4`, `truncated_or_malformed`, `invalid_timestamp`), bounds checks, and `ip_id`/`tcp_seq` extraction.
  - `backend/capture/packet_capture.py` — Added `STARTING`/`STOPPING` states, separate `non_ip_skipped`, `malformed_packets`, `enqueued_packets` counters (preserving `parse_errors` alias), `started_at_utc`, and `last_packet_at_utc`.
  - `backend/capture/packet_filter.py` — Fixed false TCP-burst duplicate drops (`69.5%–78.0%` → `0.00%` in 60s soak) by adding `ip_id` + `tcp_seq` and replacing linear `deque(maxlen=2048)` with O(1) bounded `OrderedDict(4096)`; fixed silent `ICMPv6` exclusion bug (`"ICMPv6"` vs `"ICMPV6"` case mismatch).
  - `backend/services/pcap_service.py` — Switched to `parse_scapy_packet_detailed()` and added `raw_packets`, `non_ip_skipped`, `malformed_packets` to return summary.
  - `backend/flows/feature_schema.py`, `backend/flows/flow_manager.py`, `backend/flows/flow_record.py` — Exported `DEFAULT_FLOW_MAX_DURATION_S = 120.0`, aligned `FlowConfig.max_duration_s = 120.0`, guarded out-of-order timestamps/negative durations, and added optional `ip_id`/`tcp_seq` to `PacketMeta`.
  - `backend/capture/capture_manager.py` — Aligned `max_duration_s = 120.0`, switched tick scheduling to `time.monotonic()`, expired flows strictly on the 1s tick, reset live rates to `0.0` on stop while preserving `last_packet_at`, pushed final `STOPPED` WebSocket broadcast, and exposed reconciled `packet_counters` (`unaccounted_capture == 0`, `unaccounted_filter == 0`).
  - `backend/ml/model_manager.py` — Enforced `n_jobs=1` on loaded `IsolationForest` and `RandomForestClassifier` (`max_if_score_diff = 0.0`, `max_rf_proba_diff = 0.0`, `1.18×–3.11×` speedup).
  - `backend/services/inference_engine.py` — Replaced N+1 queries inside `predict_batch_flows()` with 2 bulk `IN (...)` lookups (`_bulk_asset_criticality`, `_bulk_recent_attack_frequency`).
  - `backend/db/models.py`, `backend/db/migrations.py` — Added idempotent composite SQLite indexes `ix_traffic_src_pred_ts`, `ix_traffic_src_ts`, and `ix_flows_src_end`.
  - `backend/api/routers/system.py` — Added authenticated 7-point `GET /api/system/readiness` and fixed its `check_capture_environment()` lookup to read `capture_driver_available` and `driver_detail` (now returns `"Npcap detected (Scapy=yes)"`).
  - `frontend/src/pages/network/CaptureSetupTab.tsx`, `frontend/src/pages/system/SystemHealthTab.tsx`, `frontend/src/pages/Dashboard.tsx` — Added lifecycle states, reconciled counters, `Last Captured`, `0` live rates when stopped, and 7-point Deployment Readiness card.
  - `backend/scripts/validate_network_monitoring.py`, `reports/benchmarks/network_monitoring_validation.json` — Executed Test A (20s simultaneous live capture vs TShark on `Ethernet` `192.168.0.198`), Test B (`n_jobs=2` vs `n_jobs=1` + 61.11s soak), and Test C (deterministic 14-packet PCAP fixture).
  - `tests/test_network_monitoring_validation.py` — Added 7 automated tests covering parser, `ICMPv6`, TCP burst non-duplicate, `120s` cap, reconciled counters & rate reset, `n_jobs=1` equivalence & synthetic refusal, bulk risk lookups & PCAP traceability, and `/api/system/readiness`.
  - Added 10 evidence-based reports under `docs/`: `NETWORK_MONITORING_AUDIT.md`, `REAL_TRAFFIC_VALIDATION.md`, `FEATURE_COMPATIBILITY_MATRIX.md`, `MODEL_INFERENCE_VALIDATION.md`, `DETECTION_EVALUATION.md`, `PERFORMANCE_BENCHMARK.md`, `SECURITY_HARDENING.md`, `DEPLOYMENT_GUIDE.md`, `NETWORK_MONITORING_TEST_RESULTS.md`, `KNOWN_LIMITATIONS.md`.
  - Updated `.planning/STATE.md` and `.planning/VERIFICATION.md`.
- **Verification:**
  - `python -m pytest -v --tb=short` — **75/75 passed** (`21.99s`) before readiness detail fix; `tests/test_network_monitoring_validation.py` — **7/7 passed** (`12.01s`) after fix.
  - Frontend: `npm run typecheck` exit `0`, `npm run test` — **4/4 files, 22/22 passed** (`7.29s`), `npm run build` — **2,574 modules** (`6.27s`).
  - Live soak (61.11s on `Ethernet`): `0` false duplicates, `0` dropped, max queue depth `2` (down from `2,630`), avg CPU `5.24%` (down from `13.07%`), peak CPU `33.0%` (down from `95.8%`), RAM `+1.09 MB`, P50 inference `19.016 ms`, DB write `30.837 ms` (down from `99.542 ms`).
  - Live backend smoke test (`http://127.0.0.1:8000`): `/api/health` → `200`, `/api/system/readiness` → `401` unauthenticated, `200` (`ready: true`, `"Npcap detected (Scapy=yes)"`) authenticated.
- **Known External Blocks:** Chrome `DevToolsActivePort` (`chrome://inspect/#remote-debugging`) and CodeRabbit billing (`usage_billing_required`). No remote Git push executed.

---

## Entry 7 — 2026-12-24 13:45 IST (`2026-12-24T08:15Z`) — Permanent Append-Only Change Log & Workspace Rule
- **Branch:** `feat/ui-ux-2.0`
- **Files Added:**
  - `CHANGELOG.md` — Created permanent append-only change log and backfilled Entries 1–6 chronologically without altering any existing application data.
  - `AGENTS.md` — Added always-on workspace rule requiring all future modifications to be appended to `CHANGELOG.md` without ever removing prior entries.
- **Verification:** Confirmed both files created cleanly and non-empty.

---

## Entry 8 — 2026-12-24 14:15 IST (`2026-12-24T08:45Z`) — Advanced Anomaly Classification (Phases 1–12)
- **Branch:** `feat/ui-ux-2.0`
- **Root Causes Identified & Fixed:**
  1. **Linear IF clipping at `benign_p05 = -0.001635`:** `78.7%` (`591/751`) of live `UNCLASSIFIED_ANOMALY` records and `13.562%` (`50,820/374,715`) of test flows were hard-clipped to `100.0`, and `2,804` test flows (`17.36%` of live anomalies) were flagged despite `IsolationForest.predict() == +1`. Replaced with smooth exponential tail scaling aligned strictly with `raw < 0.0` (`0.0%` clipped to `100.0`).
  2. **CICFlowMeter `Fwd PSH Flags` mismatch:** Verified `1.000000` exact equality with `SYN Flag Count` across `100,000` CIC-IDS2017 validation rows. Updated `feature_extractor.py` to match training semantics for deployed `v3.0-cicids2017` without retraining.
  3. **Missing RF attack confidence threshold & ambiguous UI confidence:** `96.0%` (`721/751`) of live `UNCLASSIFIED_ANOMALY` had `P(BENIGN) >= 0.50` while low-confidence live RF attacks were previously accepted without threshold. Added `RF_ATTACK_CONFIDENCE_THRESHOLD = 0.60` (validation sweep cut attack FPR `38%`: `0.00086 → 0.00053`, exact-class accuracy `0.99413 → 0.99664`) and separated `benign_probability`, `highest_attack_class`, `highest_attack_probability`, and top-3 candidates.
- **Files Added:**
  - `backend/services/host_baseline.py` — Anti-poisoning host behavioural baselines (`MIN_OBSERVATIONS = 20`, `14d` expiration, drift indicators).
  - `backend/services/contextual_analyzer.py` — Stage 3 Contextual Anomaly Analyzer (`ctx-1.0.0`, 10 evidence-backed behavioural categories, zero invented confidence percentages).
  - `backend/scripts/evaluate_anomaly_classification.py` — Full `374,715`-row before/after comparison, unseen-attack holdout (`PortScan`/`Bot`), and read-only replay of historical live `UNCLASSIFIED_ANOMALY` flows.
  - `reports/benchmarks/anomaly_classification_evaluation.json` — Raw empirical evaluation output.
  - `tests/test_advanced_anomaly_classification.py` — 6 automated test suites covering parity, smooth IF, RF separation, all Stage 3 categories, baseline anti-poisoning/expiration, risk capping, and event feedback/baselines endpoints.
  - `docs/ANOMALY_ROOT_CAUSE_ANALYSIS.md`, `docs/CONTEXTUAL_ANOMALY_ARCHITECTURE.md`, `docs/CONFIDENCE_CALIBRATION_REPORT.md`, `docs/BEHAVIOURAL_BASELINE_REPORT.md`, `docs/ANOMALY_CLASSIFICATION_EVALUATION.md` (incl. Phase 9 modern dataset assessment).
- **Files Modified:**
  - `backend/flows/feature_extractor.py`, `backend/ml/model_manager.py`, `backend/db/models.py`, `backend/db/migrations.py`, `backend/services/risk_engine.py`, `backend/services/inference_engine.py`, `backend/services/correlation_engine.py`, `backend/api/routers/events.py`, `backend/api/routers/incidents.py`, `backend/api/routers/monitoring.py`.
  - `frontend/src/utils/terminology.ts`, `frontend/src/store/useAppStore.ts`, `frontend/src/pages/security/DetectionsTab.tsx`, `frontend/src/pages/security/SecurityInvestigationDrawer.tsx`, `frontend/src/pages/network/FlowInvestigationTab.tsx`.
- **Verification:**
  - `python -m pytest -v --tb=short` — **81/81 passed** (`36.60s`).
  - Frontend: `npm run typecheck` exit `0`, `npm run test` — **4/4 files, 22/22 passed** (`11.63s`), `npm run build` — **2,574 modules** (`3.76s`).
  - Evaluation (`374,715` test flows): `100.0` clip saturation `13.562% → 0.0%`; accuracy among accepted `0.99866 → 0.99912`; accepted attack exact-class accuracy `0.99362 → 0.99615`; binary FPR `0.00088 → 0.00057` (`-35.2%`); `Bot` F1 `0.75000 → 0.82655`; ECE `0.00601` / Brier `0.00358`. Tradeoff: multiclass macro F1 (if rejected counted as `BENIGN`) `0.82969 → 0.73608` because rare low-support classes route to analyst review below `0.60`.
  - Unseen-attack holdout (`PortScan`, `Bot`): `0.00%` misclassified as a wrong known attack (`0/1000`, `0/293`); standalone IF flagged `0.20%` (`PortScan`) and `2.05%` (`Bot`), confirming the need for Stage 3 contextual windows.
  - Historical live replay (`682` flows): `100.0` saturation `73.17% → 0.00%`; `260` `NORMAL_TRAFFIC`, `368` `SUSPICIOUS_BEHAVIOUR`, `25` `BENIGN_ANOMALY`, `29` `UNCLASSIFIED_ANOMALY`.
  - Live backend restart (`http://127.0.0.1:8000`): `/api/health` → `200`, `/api/baselines` → `401` unauth / `200` (`count: 0`) auth, `/api/events` → `6,292` preserved historical records, `/api/system/readiness` → `ready: true`.
- **Preserved:** `models/v3.0-cicids2017/` untouched (no retraining), all prior `CHANGELOG.md` entries untouched, Burgundy/Coral UI theme and IST/UTC timestamps intact.

---

## Entry 9 — 2026-12-24 20:20 IST (`2026-12-24T14:50Z`) — Fix `stop_intrusence.bat` & Stop Running Servers
- **Branch:** `feat/ui-ux-2.0`
- **Root Cause:** `stop_intrusence.bat` previously matched only `WINDOWTITLE eq Intrusence Backend*` and `Intrusence Frontend*`, so servers launched outside `start_intrusence.bat` (or lingering child processes) could not be stopped by it.
- **Files Modified:**
  - `stop_intrusence.bat` — Retained window-title `taskkill` commands and added port-based cleanup for TCP ports `8000` and `5173` with final listener verification output.
- **Actions & Verification:**
  - Cancelled running daemon tasks `task-548` (frontend `:5173`) and `task-1208` (backend `:8000`).
  - Executed `cmd /c d:\intrusence-main\stop_intrusence.bat` — stopped lingering PID `21764` on port `8000`, confirmed no listener on port `5173`.
  - `Get-NetTCPConnection -LocalPort 8000,5173 -State Listen` returned empty (`VERIFIED: Ports 8000 and 5173 are completely free.`).


---

## Entry 10 — 2026-12-24 20:50 IST (`2026-12-24T15:20:35Z`) — Threat Intelligence Integration & Multi-Source Anomaly Classification Engine
- **Branch:** `feat/ui-ux-2.0`
- **Files Added:**
  - `backend/services/threat_intelligence/`: `__init__.py`, `privacy.py`, `base_provider.py`, `cache_manager.py`, `local_ioc_provider.py`, `abuseipdb_provider.py`, `threatfox_provider.py`, `virustotal_provider.py`, `greynoise_provider.py`, `urlhaus_provider.py`, `evidence_correlator.py`, `intelligence_manager.py`, `enrichment_worker.py`
  - `backend/services/sensors/`: `__init__.py`, `suricata_sensor.py`, `zeek_sensor.py`
  - `backend/api/routers/intelligence.py`
  - `backend/scripts/evaluate_threat_intelligence.py`
  - `tests/test_threat_intelligence.py`
  - `frontend/src/pages/security/ThreatIntelligenceTab.tsx`
  - `reports/benchmarks/threat_intelligence_evaluation.json`
  - `docs/`: `THREAT_INTELLIGENCE_ARCHITECTURE.md`, `THREAT_INTELLIGENCE_PROVIDER_GUIDE.md`, `IOC_DATABASE_DESIGN.md`, `SURICATA_INTEGRATION.md`, `ZEEK_INTEGRATION.md`, `ANOMALY_CLASSIFICATION_ENGINE.md`, `EVIDENCE_CORRELATION_LOGIC.md`, `THREAT_INTELLIGENCE_PRIVACY.md`, `CLASSIFICATION_EVALUATION.md`, `THREAT_INTELLIGENCE_TEST_RESULTS.md`
- **Files Modified:**
  - `backend/config/settings.py`, `.env.example`, `backend/db/models.py`, `backend/db/migrations.py`, `backend/main.py`, `backend/capture/capture_manager.py`, `backend/api/routers/events.py`, `backend/services/contextual_analyzer.py`
  - `frontend/src/App.tsx`, `frontend/src/pages/security/SecurityCenterLayout.tsx`, `frontend/src/pages/security/DetectionsTab.tsx`, `frontend/src/pages/security/SecurityInvestigationDrawer.tsx`, `frontend/src/pages/system/SettingsTab.tsx`, `frontend/src/store/useAppStore.ts`, `frontend/src/utils/terminology.ts`
  - `docs/DEPLOYMENT_GUIDE.md`, `.planning/STATE.md`, `.planning/VERIFICATION.md`
- **Summary:**
  - Implemented non-blocking multi-source Threat Intelligence & Evidence Correlation (`ti-1.0.0`, `v2.1-ti-aware`) preserving original immutable ML predictions and risk scores separately from enriched classifications.
  - Added 7 ORM tables (`ThreatIntelligenceProvider`, `ThreatIndicator`, `IntelligenceLookupCache`, `EnrichmentJob`, `EventEvidence`, `EnrichedClassification`, `SignatureAlert`) and 3 additive summary columns on `TrafficEvent`.
  - Built offline-capable Local IOC DB (strict `ip_port`, expiry exclusion, duplicate-safe JSON/CSV import), 5 optional TLS-verified external provider adapters (`verify=True`, `TokenBucketRateLimiter`, `CircuitBreaker`, `Retry-After`, secret-safe logging, strict public-indicator privacy gate), `feed_lineage` deduplication (`abuse_ch`), conflict detection (`CONFLICTING`), bounded `PriorityQueue` async worker with WS `enrichment` broadcast, and optional Suricata/Zeek strict bidirectional 5-tuple + ±5s sensor ingest.
  - Updated Security Center (`Threat Intelligence` tab, persistent enrichment/evidence filters & column in `DetectionsTab`, 5-section `SecurityInvestigationDrawer` with `Enrich / Re-Enrich`) and `Settings → Threat Intelligence` (enable/disable & local-only toggles; zero API keys exposed).
- **Verification (Exact Observed Results):**
  - `python -m backend.scripts.evaluate_threat_intelligence` — **PASS (`10.26s`)** → `reports/benchmarks/threat_intelligence_evaluation.json` (Part A 50k CIC-IDS2017 slice: IF `F1=0.61996`, RF raw `Acc=0.99904`/`MacroF1=0.90585`, RF gated@0.60 `Acc=0.99874`/`FPR=0.00060`, Hybrid IF+RF `Recall=0.99548`/`F1=0.88561`/`Unknown=4.202%`, `0` false escalations on 2k zero-TI check; Part B 10 controlled fixtures: Exp 7 **`10/10` PASS**).
  - `python -m pytest -v --tb=short` — **90 passed, 0 failed, 49 warnings (`40.11s`)** *(external provider HTTP calls mocked via `httpx.Client`; `.env` has no live TI API keys)*.
  - Frontend: `npm run typecheck` exit `0`, `npm run test` — **4/4 files, 22/22 passed (`26.27s`)**, `npm run build` — **2,575 modules (`5.41s`)**.
  - `Get-NetTCPConnection -LocalPort 8000,5173 -ErrorAction SilentlyContinue` — empty (`PORTS_FREE: 8000, 5173`).
- **Preserved:** `models/v3.0-cicids2017/`, historical `ainids.db`, rollback branch `fix/audit-and-glitches` (`0861e7a`), all prior `CHANGELOG.md` entries (1–9), Burgundy/Coral UI theme, IST/UTC timestamps, persistent filters.


---

## Entry 11 — 2026-12-24 21:08 IST (`2026-12-24T15:38:53Z`) — False Positive Correction, ML Decision Fusion & Severity Calibration (`ctx-2.0.0`, `v2.2-evidence-calibrated`)
- **Branch:** `feat/ui-ux-2.0`
- **Root Causes Identified (from live `ainids.db` rows `#6442–#7003`):**
  1. `contextual_analyzer.py` flagged established bidirectional CDN HTTPS/QUIC browsing and reverse server-to-client ephemeral ports as `POSSIBLE_SCANNING_ACTIVITY` (`33` live rows).
  2. Flow-level `SYN Flag Count > 0 and FIN Flag Count > 0` flagged normal completed TCP teardowns as `PROTOCOL_ANOMALY (STRONG)` (`5` live rows).
  3. `pkt_rate >= 500` flagged balanced 2.44 MB bidirectional HTTPS downloads as `POSSIBLE_FLOODING_ACTIVITY` (`Event #6597`).
  4. `risk_engine.py` weighted `0.55 * norm_anomaly` for `UNCLASSIFIED_ANOMALY`/`SUSPICIOUS_BEHAVIOUR`, causing every Stage 1 anomaly on default criticality (`3.0`) to score `>= 51.25 (HIGH)` even with `RF benign = 99.3%–100%`; `_recent_attack_frequency` also counted `ANOMALY` rows.
  5. `model_manager.py` defaulted `highest_attack_class` to `'Bot'` at `0.0%` probability and omitted `summed_attack_probability`; `correlation_engine.py` printed `benign_probability` as `confidence=100.0%` inside suspicious Alert descriptions.
- **Files Added:**
  - `backend/scripts/evaluate_false_positive_calibration.py`
  - `tests/test_false_positive_calibration.py`
  - `reports/benchmarks/false_positive_calibration.json`
  - `docs/FALSE_POSITIVE_ROOT_CAUSE_AND_CALIBRATION.md`
- **Files Modified:**
  - `backend/flows/flow_record.py` — Added per-packet `syn_fin_same_packet`, `syn_rst_same_packet`, `null_flag_packets`, `syn_ack_seen` counters and exposed them in `summary()` (65-feature schema `v3.0.0` untouched).
  - `backend/ml/model_manager.py` — Added `summed_attack_probability`; set `highest_attack_class = None` when `highest_attack_probability == 0.0`.
  - `backend/services/correlation_engine.py` — Fixed Alert descriptions to show `rf_benign` / `rf_attack` for `ANOMALY` events instead of `confidence=100.0%`.
  - `backend/services/contextual_analyzer.py` — Upgraded to `ctx-2.0.0`: reverse server ephemeral filter, probe-only vertical vs horizontal scan rules (`>= 8` probe ports/hosts, `>= 60%` probe ratio), per-packet `SYN+FIN` protocol check, balanced web download flood exclusion, modern HTTPS/QUIC/CDN `BENIGN_ANOMALY` corroboration (`RF benign >= 95%`, `summed_attack < 5%`), `rule_id` & scan metadata.
  - `backend/services/risk_engine.py` — Upgraded to `v2.2-evidence-calibrated`: base weights (`0.20*anom + 0.15*freq + 0.10*crit`) + `evidence_bonus` (`STRONG: +30`, `MODERATE: +15`, `LOW/WEAK: +0`), strong-benign ceilings (`<= 39` weak/unclassified, `<= 49` moderate; `STRONG` behavioural overrides uncapped).
  - `backend/services/inference_engine.py` — Restricted `_recent_attack_frequency` / `_bulk_recent_attack_frequency` to genuine suspicious decisions; routed low-strength `UNUSUAL_CONNECTION_BEHAVIOUR` with `RF benign >= 95%` to `UNCLASSIFIED_ANOMALY`; passed `evidence_strength`, `benign_probability`, and `summed_attack_probability` into `calculate_risk_score`.
  - `backend/api/routers/events.py` — Serialized derived `summed_attack_probability`.
  - `frontend/src/pages/security/DetectionsTab.tsx`, `frontend/src/pages/security/SecurityInvestigationDrawer.tsx` — Added `Summed Attack Prob` tile, `None (0.00%)` candidate display, amber Model Disagreement / High Uncertainty banner, `RF Benign ≥95%` pill, exact `Rule ID` and scan metrics.
  - `tests/test_live_pipeline.py` — Updated `test_risk_engine_benign_never_inflated_and_unclassified_anomaly` for calibrated ceilings + strong override check.
  - `.planning/STATE.md`, `.planning/VERIFICATION.md`.
- **Verification (Exact Observed Results):**
  - `python -m backend.scripts.evaluate_false_positive_calibration` — **PASS (`22.02s`)** → `reports/benchmarks/false_positive_calibration.json`:
    - Historical live replay (`58` rows): `POSSIBLE_SCANNING_ACTIVITY` **`33 → 0`**, `PROTOCOL_ANOMALY` **`5 → 0`**, `POSSIBLE_FLOODING_ACTIVITY` **`3 → 0`**, `SUSPICIOUS_BEHAVIOUR` **`53 → 4`**, `BENIGN_ANOMALY` **`0 → 48`**, `HIGH` severity **`58 → 0`** (`54 LOW`, `4 MEDIUM`).
    - 50k CIC-IDS2017 slice: `rf_gated_macro_f1=0.87141`, `hybrid_recall=0.99548`, `hybrid_fpr=0.05112`, `unknown_anomaly_rate=0.04202`, `HIGH` unclassified alerts **`2,101 → 0`**.
    - 7 controlled lab fixtures: 3 normal (`BENIGN_ANOMALY`, `LOW`, risk `19`), 4 genuine threats (`HIGH`, risk `53–54`).
  - `python -m pytest -v --tb=short` — **96 passed, 0 failed, 49 warnings (`49.14s`)**.
  - Frontend: `npm run typecheck` exit `0`, `npm run test` — **4/4 files, 22/22 passed (`25.59s`)**, `npm run build` — **2,575 modules (`5.98s`)**.
- **Preserved:** `models/v3.0-cicids2017/`, 65-feature schema `v3.0.0`, historical `ainids.db` rows, rollback branch `fix/audit-and-glitches` (`0861e7a`), all prior `CHANGELOG.md` entries (1–10). Note: local dev servers were detected listening on `:5173` (PID `39444`) and `:8000` (PID `39676`) and were left untouched; restart the backend to load the updated Python modules if not running with `--reload`.


---

## Entry 12 — 2026-12-24 21:31 IST (`2026-12-24T16:01:30Z`) — Unclassified Anomaly Root Cause Audit, Dashboard Integrity & Fresh Live Validation
- **Branch:** `feat/ui-ux-2.0`
- **Root Causes Proven (Read-Only on `ainids.db` + `models/v3.0-cicids2017/`):**
  1. `856` `Unclassified Anomaly` rows in Threat Category Breakdown came from all-time cross-session aggregation with no session scope and no `BENIGN_ANOMALY` exclusion: `146` (`17.1%`) obsolete `v2.0-synthetic_demo` sessions (`5–8`), `705` (`82.4%`) pre-Stage-3 `v3.0-cicids2017` sessions (`9–25`, `contextual_assessment=NULL`), and only `5` (`0.6%`) post-Stage-3 rows. Zero SQL join multiplication (`992 == 992`).
  2. Isolation Forest math verified exact (`max_abs_diff = 0.0`, `is_anom == (predict() == -1)`, `0` clipped at `100.0`/`99.99`); legacy `thresholds.json` metadata clarified via runtime `active_stage1_scoring()`.
  3. Live IF anomaly rate (`9.83%` historical / `7.46%` post-Entry-8 vs `4.96%` train benign) reflects modern Windows 11/HTTP2 domain shift (`ACK Flag Count`, `Active Mean/Max/Min/Std`, `FIN Flag Count` `17.6%` OOR, `Init_Win_bytes_backward` `14.6%` OOR). Threshold sweep kept production `0.000` (highest F1 `0.62232`, recall `0.56192`).
- **Files Added:**
  - `backend/scripts/audit_unclassified_anomalies.py`
  - `tests/test_unclassified_anomaly_audit.py`
  - `reports/benchmarks/unclassified_anomaly_audit.json`
  - `models/v3.0-cicids2017/calibration_candidates.json`
  - `docs/`: `UNCLASSIFIED_ANOMALY_ROOT_CAUSE.md`, `DETECTION_STAGE_BREAKDOWN.md`, `LIVE_FEATURE_DRIFT_REPORT.md`, `BENIGN_TRAFFIC_VALIDATION.md`, `MODEL_CALIBRATION_RESULTS.md`
- **Files Modified:**
  - `backend/ml/model_manager.py` — Added `active_stage1_scoring()` and exposed in `status()`.
  - `backend/api/routers/analytics.py` — Added `resolve_session_id()`, zero-join-duplication `load_effective_maps()`, `effective_threat_label()`, `session_id`/`classification_view`/`include_benign_anomalies` filters, `GET /api/analytics/sessions`, and `GET /api/analytics/stage-breakdown`.
  - `backend/api/routers/dashboard.py` — Added `session_id`, `classification_view`, `include_benign_anomalies`, `benignAnomalies` field, and excluded `BENIGN_ANOMALY`/`INSUFFICIENT_DATA` from threat counts.
  - `backend/services/contextual_analyzer.py` — Added clean bidirectional UDP/53 DNS corroboration (`clean_bidirectional_dns_query`) and adjusted `modern_https_quic_cdn_domain_shift` to `RF benign >= 0.90` / `summed_attack < 0.10`.
  - `frontend/src/pages/analytics/RiskAnalyticsTab.tsx`, `frontend/src/pages/Dashboard.tsx` — Added Session Scope (`Latest Session` / `All Sessions` / individual sessions) and Classification View (`Latest Effective` / `Original ML`) selectors with accurate subtitles.
  - `.planning/STATE.md`, `.planning/VERIFICATION.md`.
- **Verification (Exact Observed Results):**
  - `python -m backend.scripts.audit_unclassified_anomalies` — **PASS (`47.76s`)**; fresh benign live Session `#31` (`22s`, `Ethernet`): `41` flows, `100%` RF benign, `6 BENIGN_ANOMALY`, **`0 UNCLASSIFIED_ANOMALY (0.0%)`**, `40 LOW`, `1 MEDIUM`, `0 HIGH`/`CRITICAL`.
  - `python -m pytest -v --tb=short` — **99 passed, 0 failed, 54 warnings (`73.15s`)**.
  - Frontend: `npm run typecheck` exit `0`, `npm run test` — **4/4 files, 22/22 passed (`15.83s`)**, `npm run build` — **2,575 modules (`2.57s`)**.
- **Preserved:** `models/v3.0-cicids2017/` production weights/thresholds untouched, zero historical DB rows deleted or modified, all prior `CHANGELOG.md` entries (1–11) preserved.


---

## Entry 13 — 2026-12-24 21:49 IST (`2026-12-24T16:19:07Z`) — Analytics Denominator Correction, 4-Tier Outbound Rules & Extended Live Validation (`ctx-2.1.0`)
- **Branch:** `feat/ui-ux-2.0`
- **Root Causes Resolved:**
  1. `RiskAnalyticsTab.tsx` rendered a misleading 100% solid donut (`1/1`) and single-axis radar mislabelled *Attack Family Coverage*.
  2. Naive outbound rule (`>= 500 KB`, ratio `> 3×`, `not corroborated_benign`) flagged single Google HTTPS upload `Event #7479` (`172.217.114.4:443`, `577.3 KB`, `RF benign=94%`) as `SUSPICIOUS_OUTBOUND_DATA_TRANSFER` (`MEDIUM`, `38`).
  3. Missing/learning/expired baselines were conflated with positive drift rather than explicit uncertainty.
- **Files Added:**
  - `backend/scripts/run_extended_live_validation.py`
  - `tests/test_analytics_and_outbound_calibration.py`
  - `reports/benchmarks/extended_live_validation.json`
  - `docs/`: `ANALYTICS_DENOMINATOR_AUDIT.md`, `OUTBOUND_TRANSFER_RULE_VALIDATION.md`, `EXTENDED_LIVE_VALIDATION.md`
- **Files Modified:**
  - `backend/api/routers/analytics.py` — Added `classify_event_bucket()` and `GET /api/analytics/classification-overview` (mutually exclusive all-traffic buckets summing to `total_eligible_flows`, threat-only dual percentages, original vs effective table, session metrics, zero join duplication).
  - `backend/services/host_baseline.py` — Added explicit 3-state `baseline_evidence` (`CONFIRMS_NORMAL`, `CONFIRMS_UNUSUAL`, `UNCERTAIN_NO_BASELINE`).
  - `backend/services/contextual_analyzer.py` — Upgraded to `ctx-2.1.0` with 4-tier evidence-based outbound rules (`NORMAL_OUTBOUND_TRANSFER`, `UNUSUAL_OUTBOUND_TRANSFER`, `SUSPICIOUS_OUTBOUND_DATA_TRANSFER`, `POSSIBLE_DATA_EXFILTRATION`) and sustained multi-flow tracking.
  - `backend/services/inference_engine.py`, `backend/services/threat_intelligence/evidence_correlator.py` — Routed `NORMAL_OUTBOUND_TRANSFER` → `BENIGN_ANOMALY`, low-evidence `UNUSUAL_OUTBOUND_TRANSFER` → `UNCLASSIFIED_ANOMALY`, and upgraded outbound+IOC/Suricata → `POSSIBLE_DATA_EXFILTRATION`.
  - `frontend/src/store/useAppStore.ts`, `frontend/src/pages/analytics/RiskAnalyticsTab.tsx` — Persisted `sessionId` & `classificationView`; removed donut & single-axis radar; rendered Overview KPIs, All-Traffic Classification bars, empty/single/multi Observed Threat Distribution with dual denominators, Original vs Effective table, and Severity Trend.
  - `.planning/STATE.md`, `.planning/VERIFICATION.md`.
- **Verification (Exact Observed Results):**
  - `python -m backend.scripts.run_extended_live_validation --duration-seconds 300 --interface Ethernet` — **PASS (`317.71s`)** → `reports/benchmarks/extended_live_validation.json`:
    - Live 5-min (`Session #33`): `289` flows, `100%` RF benign, `40 BENIGN_ANOMALY`, `1 UNCLASSIFIED (0.35%)`, `2 SUSPICIOUS (0.69%)`, `0` scan/proto/flood, `286 LOW / 1 MEDIUM / 2 HIGH / 0 CRITICAL`.
    - Read-only 15-min replay (`Session #29`, `875` flows): `0.57%` unclassified, `0.57%` suspicious, `870 LOW / 5 MEDIUM / 0 HIGH`.
    - Read-only 36-min replay (`Session #17`, `1,582` flows): `2.65%` unclassified, `0.19%` suspicious, `1,582 LOW / 0 HIGH`.
    - 50k CIC-IDS2017: `precision=0.79758`, `recall=0.99548`, `f1=0.88561`, `rf_gated_macro_f1=0.87141`.
    - Event `#7479` fixture → `UNUSUAL_OUTBOUND_TRANSFER` (`LOW`, `23`); `6 MB` non-web-port exfil fixture → `POSSIBLE_DATA_EXFILTRATION` (`HIGH`, `54`).
  - `python -m pytest -v --tb=short` — **102 passed, 0 failed, 56 warnings (`60.72s`)**.
  - Frontend: `npm run typecheck` exit `0`, `npm run test` — **4/4 files, 22/22 passed (`25.75s`)**, `npm run build` — **2,575 modules (`1.11s`, `RiskAnalyticsTab` `50.89 kB → 15.16 kB`)**.
- **Preserved:** `models/v3.0-cicids2017/`, all `856` historical unclassified records, prior `CHANGELOG.md` entries (1–12), Burgundy/Coral theme, IST/UTC timestamps, persistent filters.


---

## Entry 14 — 2026-12-24 22:25 IST (`2026-12-24T16:55:43Z`) — Official Intrusence Logo & Favicon Branding Integration
- **Branch:** `feat/ui-ux-2.0`
- **Source Asset:** Uploaded transparent RGBA PNG (`2000×2000`, tight-cropped to `1867×1889` and padded symmetrically to `2002×2002` with Pillow `LANCZOS`).
- **Files Added:**
  - `frontend/public/intrusence-logo.png` (`512×512` RGBA, `289,716` bytes)
  - `frontend/public/apple-touch-icon.png` (`180×180` RGBA, `50,393` bytes)
  - `frontend/public/favicon-32x32.png` (`32×32` RGBA, `2,781` bytes)
  - `frontend/public/favicon.ico` (`16, 32, 48` multi-size ICO, `9,057` bytes)
- **Files Modified:**
  - `frontend/index.html` — Replaced `/vite.svg` with `/favicon.ico`, `/favicon-32x32.png`, `/apple-touch-icon.png`, and `<meta name="theme-color" content="#351016" />`.
  - `frontend/src/components/Layout.tsx` — Replaced sidebar `<Shield>` icon box with clickable `<img src="/intrusence-logo.png" />` (`w-9 h-9` expanded / `w-10 h-10` collapsed); removed unused `Shield` import.
  - `frontend/src/pages/Login.tsx` — Replaced `<Shield>` emblem box with `<img src="/intrusence-logo.png" className="w-32 h-32 ..." />` above `<h1>Intrusence</h1>` (retained `Shield` import used on submit button).
  - `backend/services/report_service.py` — Embedded `frontend/public/intrusence-logo.png` (`46×46`) in the PDF report header table with graceful fallback and updated table header colors to `#351016` / `#A52E36`.
- **Verification (Exact Observed Results):**
  - Frontend: `npm run typecheck` exit `0`, `npm run test` — **4/4 files, 22/22 passed (`29.28s`)**, `npm run build` — **2,575 modules (`19.64s`)**.
  - Backend: `python -m pytest tests/test_live_pipeline.py -v --tb=short` — **6 passed, 2 warnings (`10.41s`)** (PDF export test verified).
  - Live backend restarted cleanly on `http://127.0.0.1:8000` (`task-1688`); Vite dev server live on `http://127.0.0.1:5173/`.
- **Preserved:** All prior `CHANGELOG.md` entries (1–13), Burgundy/Coral theme, IST/UTC timestamps, persistent filters, ML models, and historical DB data.



---

## Entry 15 — 2026-12-24 22:40 IST (`2026-12-24T17:10:39Z`) — Intelligent Report Narrative, Security Assessment & Recommendation Engine
- **Branch:** `feat/ui-ux-2.0`
- **Files Added:**
  - `backend/services/reporting/__init__.py`
  - `backend/services/reporting/report_evidence_builder.py` — Single immutable, deduplicated report snapshot builder (reusing `analytics.py` bucket/effective-map helpers, chunked SQLite `IN` queries, prior-period comparison only when prior data exists, live ML/health/TI/sensor telemetry).
  - `backend/services/reporting/security_assessment_engine.py` — Network Activity Summary, Detailed Threat Assessment with plain-English glossary, Anomaly & FP Assessment, TI Summary (6 providers + Suricata + Zeek), 5-Factor Risk Assessment (`v2.2-evidence-calibrated`, 5 holistic overall levels), and chronological Incident Investigation Narratives.
  - `backend/services/reporting/recommendation_engine.py` — Prioritized (`P1–P4`), strictly passive defensive threat playbooks, condition-gated system-health recommendations, weak/unclassified anomaly `P1` guardrail, and deduplicated Immediate / Short-Term / Long-Term Action Plan.
  - `backend/services/reporting/report_summary_engine.py` — Data-bound Executive Summary prose generator and `validate_report_consistency()` (9 automated checks).
  - `backend/services/reporting/report_narrative_generator.py` — Style-aware orchestrator (`executive`, `detailed`, `technical`) preserving all legacy report keys.
  - `tests/test_intelligent_reporting.py` — 13 tests covering all 12 required scenarios, all 3 styles, PDF/CSV/JSON cross-format consistency, XML escaping, and `/api/reports/preview` + `/api/reports/generate` auth.
  - `docs/INTELLIGENT_REPORT_ENGINE.md` — Architecture, API/format specs, safety rules, and verification evidence.
- **Files Modified:**
  - `backend/services/report_service.py` — Wired `build_report_data()` to `build_intelligent_report()` (100% backward compatible); upgraded `render_report_csv()` and `render_report_pdf()` (preserving `intrusence-logo.png` + `#351016`/`#A52E36`, adding vector horizontal bar charts, Overall Assessment banner, XML escaping, style-aware sections, and validation footer).
  - `backend/api/routers/reports.py` — Added `GET /api/reports/preview`; added `report_style`, `session_id`, `time_range`, `start_date`, `end_date` query params to `GET /api/reports/generate` and persisted `period_start`/`period_end` on `Report` rows.
  - `frontend/src/store/useAppStore.ts` — Added persistent `reportStyle` (`'detailed'` default) and `sessionId` (`'latest'` default) to `ReportsFilters`.
  - `frontend/src/pages/analytics/ReportsTab.tsx` — Added Report Style selector, Capture Scope selector (from `/api/analytics/sessions`), and live **Preview Narrative** panel showing Overall Assessment, Validation pill, Executive Summary, Threat Assessments, Recommendations (`P1–P4`), Action Plan, and Limitations.
  - `.planning/STATE.md`, `.planning/VERIFICATION.md` — Updated with Entry 15 completion and test evidence.
- **Verification (Exact Observed Results):**
  - `python -m pytest -v --tb=short` — **115 passed, 0 failed, 58 warnings (`70.71s`)** (102 existing + 13 new reporting tests).
  - Frontend `npm run typecheck; npm run test; npm run build` — `tsc --noEmit` exit `0`, Vitest **4/4 files, 22/22 passed (`17.90s`)**, `vite build` **2,575 modules (`2.80s`)**.
  - Live read-only `ainids.db` smoke test (6 combinations of `latest`/`all` × `executive`/`detailed`/`technical`): **6/6 PASS (`9/9` validation checks each)**; `latest` Session `#34` (`292` events, `Low observed security risk`, PDF `442,463–448,701` bytes); `all` (`5,998` events, `Critical security concern`, `9` recs, PDF `444,790–457,294` bytes).
  - Backend restarted cleanly on `http://127.0.0.1:8000` (`GET /api/health` → `{"status":"healthy","service":"Intrusence","version":"0.1.0"}`); Vite dev server running on `http://127.0.0.1:5173/`.
- **Preserved:** All prior `CHANGELOG.md` entries (1–14), `models/v3.0-cicids2017/`, historical `ainids.db`, Burgundy/Coral theme, official logo, IST/UTC timestamps, persistent filters.



---

## Entry 16 — 2026-12-25 12:12 IST (`2026-12-25T06:42:32Z`) — Centralized Developer Credit & Watermark System
- **Branch:** `feat/ui-ux-2.0`
- **Canonical Credit:** `Powered by Manjit Golconda · G. Andrew · T. Vinod Kumar · E. Manikanth Reddy` (ASCII HTTP header: `Powered by Manjit Golconda | G. Andrew | T. Vinod Kumar | E. Manikanth Reddy`).
- **Files Added:**
  - `backend/config/branding.py` — Centralized backend branding config (developers, watermark text, ASCII HTTP header variant, official 6 brand hex colours, logo path, PDF watermark & footer configs).
  - `frontend/src/config/branding.ts` — Centralized frontend branding config synced with backend.
  - `frontend/src/components/ui/DeveloperWatermark.tsx` — Reusable non-fixed component with `footer`, `login`, and `preview` variants (single-line desktop, balanced 2-line tablet/mobile wrap).
  - `tests/test_developer_watermark_branding.py` — 15 backend tests (sync, all 12 report types, multi-page PDF cover/watermark/footer, machine-readable CSV + HTTP metadata headers).
  - `frontend/src/__tests__/developerWatermark.test.tsx` — 5 Vitest/RTL tests covering all variants, Login page branding, and non-fixed shared Layout placement.
  - `docs/DEVELOPER_WATERMARK_BRANDING.md` — Architecture, UI/PDF specs, verification matrix, and defect fixes.
- **Files Modified:**
  - `frontend/src/components/Layout.tsx` — Mounted `<DeveloperWatermark />` inside shared `<main>` shell so all authenticated sections & tabs display it without duplicating code.
  - `frontend/src/pages/Login.tsx` — Used centralized `LOGO_SRC` and added `<DeveloperWatermark variant="login" />` bottom branding block.
  - `frontend/src/pages/analytics/ReportsTab.tsx` — Added missing report types (`network_traffic`, `threat_detection`, `threat_intelligence`, `custom_report`) and mounted `<DeveloperWatermark variant="preview" />` inside Preview Narrative.
  - `backend/services/reporting/report_evidence_builder.py` — Extended `PERIOD_DAYS` with the 4 report types and added unique `report_id` (`INT-YYYYMMDD-HHMMSS-XXXXXX`).
  - `backend/services/reporting/report_narrative_generator.py` — Added `report_id`, `powered_by`, and `branding` metadata to generated report dicts.
  - `backend/services/report_service.py` — Upgraded PDF generation to `BaseDocTemplate` + `PageTemplate` + two-pass `BrandedNumberedCanvas` (`bottomMargin=58`), adding Page 1 Cover Page (logo, title, metadata box, `POWERED BY` card), diagonal `5.5%` opacity `#351016` watermark behind content, wrapped every-page footer with `Report ID` + `Generated` + `Page X of Y`, and `meta,report_id`/`meta,powered_by` in summary CSV.
  - `backend/api/routers/reports.py` — Added `X-Intrusence-Platform`, `X-Intrusence-Powered-By` (ASCII-safe), and `X-Intrusence-Report-Id` response headers while keeping raw CSV rows untouched.
  - `backend/ml/research_experiments.py` — Updated PDF template for future runs to reuse centralized cover credit, diagonal watermark, and wrapped footer (did not overwrite historical artifacts).
  - `.planning/STATE.md`, `.planning/VERIFICATION.md` — Updated with Entry 16 verification evidence.
- **Root Causes Fixed During Verification:**
  - Replaced Latin-1 middle dot `·` (`0xB7`) with ASCII `|` in HTTP `X-Intrusence-Powered-By` header to fix Starlette `UnicodeDecodeError`.
  - Updated PDF audit decoder to handle ReportLab's `/ASCII85Decode /FlateDecode` streams (`base64.a85decode(..., adobe=True)` + `zlib.decompress`).
  - Stripped JS comments in `developerWatermark.test.tsx` before asserting absence of `fixed`/`sticky` positioning classes.
- **Verification (Exact Observed Results):**
  - `python -m pytest -v --tb=short` — **130 passed, 0 failed, 60 warnings (`73.04s`)**.
  - Frontend `npm run typecheck` exit `0` | `npm run test` — **5/5 files, 27/27 passed (`17.21s`)** | `npm run build` — **2,577 modules (`4.10s`)**.
  - Live read-only `ainids.db` PDF audit (`daily_summary`, `network_traffic`, `threat_intelligence`, `incident_report`, `custom_report`) — **5/5 PASS**: `7–8` pages (`460,598–464,615` bytes), all 4 exact developer names, all `Page X of Y` footers, Report ID on every page, `15–17` credit occurrences (`pages*2 + 1`), `validation_passed: true`.
- **Preserved:** All prior `CHANGELOG.md` entries (1–15), historical generated reports, `models/v3.0-cicids2017/`, `ainids.db`, Burgundy/Coral theme, official logo, IST/UTC timestamps, persistent filters, and raw CSV column schemas.



---

## Entry 17 — 2026-12-25 12:22 IST (`2026-12-25T06:52:32Z`) — Premium Typographic PDF Watermark Redesign
- **Branch:** `feat/ui-ux-2.0`
- **Design Parameters:**
  - Primary text: `INTRUSENCE` (`66 pt` on A4, `Helvetica-Bold` + `2 Tr` stroke `1.15 pt`, `#A52E36`, `13%` opacity `/ca .13`).
  - Secondary text: `Powered by Manjit Golconda · G. Andrew · T. Vinod Kumar · E. Manikanth Reddy` (`7.5 pt` on A4, regular `Helvetica`, fill-only `0 w` in isolated `q...Q` state, `#A52E36`, `22%` opacity `/ca .22`, single line directly beneath `INTRUSENCE` at `secondary_y=-15.5`).
  - Combined composition: centered on `(page_w/2, page_h/2)`, rotated `30°`, scaled proportionally for `A4`/`Letter`/`A5` with margin clamping, rendered once per page inside `BrandedNumberedCanvas.save()` so opaque table cells never hide it.
- **Files Modified:**
  - `backend/config/branding.py` — Updated `PDF_WATERMARK_CONFIG` with `angle=30`, `color="#A52E36"`, `primary_font_size=66.0`, `primary_opacity=0.13`, `primary_stroke_width=1.15`, `secondary_font_size=7.5`, `secondary_opacity=0.22` (backward-compat aliases preserved).
  - `backend/services/report_service.py` — Added `_compute_watermark_layout()` (dynamic page-size scaling + margin clamping), redesigned `_draw_diagonal_watermark()` with isolated `saveState()`/`restoreState()` blocks for primary & secondary text, moved watermark call into `BrandedNumberedCanvas.save()` before `_draw_footer()`, and removed `onPage=_draw_diagonal_watermark` from `PageTemplate`.
  - `backend/ml/research_experiments.py` — Removed duplicate `onPage=_draw_diagonal_watermark` so future research PDFs draw the redesigned watermark once per page via `BrandedNumberedCanvas`.
  - `tests/test_developer_watermark_branding.py` — Updated config assertions (`30°`, `#A52E36`, `60–72 pt`, `10–15%`, `7–8 pt`, `20–25%`), added PDF stream assertions (`/ca 0?\.13`, `/ca 0?\.22`, `0?\.866025` rotation, `2 Tr`), and added `test_watermark_scales_safely_across_page_sizes` (`A4`, `Letter`, `A5`).
  - `docs/DEVELOPER_WATERMARK_BRANDING.md`, `.planning/STATE.md`, `.planning/VERIFICATION.md` — Documented redesigned watermark specs and visual inspection results.
- **Root Causes Fixed During Ralph Loop Visual Inspection:**
  1. High-res Page 7 visual inspection caught ReportLab leaking `2 Tr` / `1.15 w` stroke from `INTRUSENCE` onto the `7.5 pt` developer credit (`setTextRenderMode(0)` skipped on canvas-tracked state). Fixed by isolating primary & secondary text inside separate `saveState()`/`restoreState()` blocks with explicit `setLineWidth(0.0)`.
  2. ReportLab omits leading zeros in PDF floats (`/ca .13`, `.866025 .5 -0.5 .866025`); updated test regexes accordingly.
  3. Nudged `secondary_y` from `-14.0` to `-15.5 * scale` for cleaner vertical breathing room beneath `INTRUSENCE`.
- **Verification (Exact Observed Results):**
  - Visually inspected rendered PDF pages: `sample_detailed_all.pdf` (`7/7` pages + high-res Page 7 & Page 2 after fix) and `sample_executive_latest.pdf` (`3/3` pages) — crisp, centered, unclipped single-line credit visible on every page without obscuring text, charts, tables, or footers.
  - `python -m pytest tests/test_developer_watermark_branding.py tests/test_intelligent_reporting.py tests/test_live_pipeline.py -v --tb=short` — **35 passed, 0 failed, 6 warnings (`32.83s`)** (preceding full suite before regex fix passed `130/131` with only the `.866025` regex failing).
- **Preserved:** All prior `CHANGELOG.md` entries (1–16), all report contents/charts/tables/narratives/recommendations/footers, historical artifacts, `models/v3.0-cicids2017/`, and `ainids.db`.



---

## Entry 18 — 2026-12-25 20:35 IST (`2026-12-25T15:05:42Z`) — Real Threat Intelligence Activation & Verification (AbuseIPDB & ThreatFox)
- **Branch:** `feat/ui-ux-2.0`
- **Security:** Configured `ABUSEIPDB_API_KEY`, `THREATFOX_API_KEY`, `TI_ENABLED=true`, and `TI_LOCAL_ONLY=false` in gitignored `.env` (`.gitignore:17`, verified untracked). Zero secrets printed, logged, or returned in any API response.
- **Files Added:**
  - `docs/REAL_THREAT_INTELLIGENCE_ACTIVATION.md` — Complete live API evidence, IOC sync breakdown, defect fixes, and remaining limitations (zero keys).
- **Files Modified:**
  - `.env` *(gitignored, local only)* — Configured both TI keys (swapped positions corrected after live `401`/`403` check) + `TI_ENABLED=true` + `TI_LOCAL_ONLY=false`.
  - `backend/config/settings.py` — Added whitespace-trimming `@field_validator` across all 5 TI API key fields.
  - `backend/services/threat_intelligence/base_provider.py` — Tracked `last_lookup_utc` separately from `last_sync_utc` and exposed `last_lookup` in `health_status()`.
  - `backend/services/threat_intelligence/abuseipdb_provider.py` — Populated both `last_lookup_utc` and `last_sync_utc` on successful responses.
  - `backend/services/threat_intelligence/threatfox_provider.py` — Added `fetch_recent_iocs(days, limit)` using official `get_iocs` query with normalization (`ip_port`, `ip`, `domain`, `url`, `sha256`, `md5`), provenance (`first_seen`/`last_seen`/`feed_lineage="abuse_ch"`), and `last_lookup_utc`.
  - `backend/services/threat_intelligence/local_ioc_provider.py` — Fixed `_normalize_local_ioc()` bug where `raw="ip:port"` combined with explicit `port` returned `None`; added genuine `first_seen`/`last_seen` timestamp parsing.
  - `backend/services/threat_intelligence/intelligence_manager.py` — Added `sync_threatfox_iocs()`, hydrated/persisted `last_sync` and `quota_remaining` across restarts, added bounded local token-bucket pacing (`<= 2.5s`) to prevent false `PARTIAL` status, added `actual_ioc_matches` to `get_statistics()`, and synced provider telemetry after `enrich_event()`.
  - `backend/api/routers/intelligence.py` — Added `POST /api/intelligence/providers/threatfox/sync` (RBAC `require_analyst_or_admin` + audit log).
  - `backend/websocket/connection_manager.py` — Added `"enrichment"` to `VALID_CHANNELS` so `/ws/enrichment` streams live enrichment updates.
  - `frontend/src/pages/security/ThreatIntelligenceTab.tsx` — Subscribed to `wsHub.subscribe('enrichment', ...)`, added **Sync ThreatFox IOCs** button, and displayed `Last Lookup`, `Last Sync`, `Quota Remaining`, `IOC / Rep Matches`, and cache hits/misses/hit rate.
  - `tests/test_threat_intelligence.py` — Added `test_settings_trim_threatfox_sync_and_ws_enrichment_channel` and Viewer `403` check for ThreatFox sync.
  - `.planning/STATE.md`, `.planning/VERIFICATION.md` — Updated with Entry 18 verification evidence.
- **Root Causes Fixed During Verification:**
  1. Supplied `ABUSEIPDB_API_KEY` (48-char) and `THREATFOX_API_KEY` (80-char) were swapped (`401`/`403`); corrected in `.env` → both returned `HTTP 200 OK`.
  2. `_normalize_local_ioc()` dropped `ip_port` lookups when both `"ip:port"` and explicit `port` were supplied; fixed and verified (`47.250.127.169:443` `True`, port `1` `False`, bare IP `False`).
  3. Back-to-back `ip` + `ip_port` ThreatFox lookups hit local 30 calls/min rate limit (`PARTIAL`); added bounded pacing (`<= 2.5s`) → Event `#11067` finished `COMPLETED` (`1,305.58 ms`).
- **Verification (Exact Observed Results):**
  - Live AbuseIPDB v2 (`1.1.1.1`): `HTTP 200 OK`, `score=0`, `totalReports=369`, `isWhitelisted=true`, `quota_remaining=996`, `758.27 ms` live / `0.0 ms` cached.
  - Live ThreatFox (`get_iocs`, `days=1`, `limit=250`): `HTTP 200 OK`, `1,960` available, Sync 1 `250 inserted / 0 updated / 0 rejected` (`3,164.05 ms`), Sync 2 dedup `0 inserted / 250 updated / 0 rejected` (`3,166.20 ms`); breakdown `ip_port=191, sha256=24, url=20, domain=12, md5=3`.
  - Live `ainids.db` Event `#11067` (`4.213.25.242` → `192.168.0.198`): `COMPLETED` (`1,305.58 ms`), original ML untouched, zero fabricated hits.
  - Live HTTP API check (`http://127.0.0.1:8000`): `200 OK` on `/providers`, `/statistics`, `/indicators?limit=3`; `secret_leaked_in_api: false`; `worker.running: true`; `providers_configured: 3`, `providers_available: 3`.
  - `python -m pytest -v --tb=short` — **132 passed, 0 failed, 61 warnings (`61.43s`)**.
  - Frontend `npm run typecheck` exit `0` | `npm run test` — **5/5 files, 27/27 passed (`10.87s`)** | `npm run build` — **2,577 modules (`9.42s`)**.
- **Preserved:** All prior `CHANGELOG.md` entries (1–17), `models/v3.0-cicids2017/`, `ainids.db`, Burgundy/Coral theme, official logo, PDF watermark & developer credit, IST/UTC timestamps, persistent filters.

## Entry 19 — 2026-12-25 20:59 IST (`2026-12-25T15:29:15Z`) — Suricata & Zeek Sensor Integration (Hybrid Network Intrusion Detection)
- **Branch:** `feat/ui-ux-2.0`
- **Summary:** Integrated passive Suricata (WSL2 Ubuntu `8.0.3 RELEASE` + Emerging Threats Open `69,785` rule lines / `53,800` enabled, `ips_mode=false`) and optional Zeek JSON adapter (`OPTIONAL_NOT_INSTALLED` — no Ubuntu 26.04 apt candidate; Kali WSL2 `libc6 < 2.38` conflict) with canonical bidirectional Community ID v1 hashing, strict 5-tuple + `NetworkFlow` duration-window correlation (never IP-only), bounded incremental tail worker (`500` lines/tick, `st_ino` + first-256-byte SHA-1 `head_hash` copytruncate rotation detection), REST APIs, Flow Investigation Group 5 panel, Threat Intelligence Center sensor management UI, reporting `sensor_alerts_summary`, offline lab PCAP evaluation, and 5 deliverables. Live physical NIC Suricata/Zeek monitoring is honestly marked unavailable without elevated native Windows `OISF.Suricata` installation (WSL2 NAT `eth0` cannot observe host physical NIC).
- **Files Added:**
  - `configs/suricata/suricata-intrusence.yaml` — Passive Suricata config (`community-id: true`, alert+stats only, no payload/file extraction, no IPS).
  - `configs/suricata/intrusence-lab-test.rules` — Controlled lab detection signatures (`SID 9900001–9900005`).
  - `configs/zeek/intrusence.zeek` — Metadata-only JSON/ISO8601/Community ID Zeek policy (`HTTP::default_capture_password = F`).
  - `backend/services/sensors/community_id.py` — IPv4/IPv6 bidirectional Community ID v1 hash generator.
  - `backend/services/sensors/sensor_worker.py` — Bounded background incremental tailer with `offset`, `st_ino`, and first-256-byte SHA-1 `head_hash` rotation detection + WS `"enrichment"` broadcast.
  - `backend/scripts/evaluate_sensors.py` — Authorized offline lab PCAP hybrid evaluation runner.
  - `reports/benchmarks/sensor_hybrid_evaluation.json` — Verified offline PCAP evaluation output.
  - `tests/test_sensors_integration.py` — 4 sensor integration tests (Community ID v4/v6, dedup/malformed/window/unmatched, incremental tail + rotation, API RBAC + flow journey fields).
  - `docs/SURICATA_INTEGRATION.md`, `docs/ZEEK_INTEGRATION.md`, `docs/SENSOR_CORRELATION_VALIDATION.md`, `docs/SENSOR_PERFORMANCE_REPORT.md`, `docs/HYBRID_DETECTION_EVALUATION.md`.
- **Files Modified:**
  - `backend/services/sensors/suricata_sensor.py` — Native/WSL2 probe (`25s` timeout, `120s` cache), `parse_eve_events()`, Community ID + duration-window correlation, strict dedup, `analyze_pcap_with_suricata()`.
  - `backend/services/sensors/zeek_sensor.py` — Native/WSL2 probe (`20s` timeout, `120s` cache), `parse_zeek_json_events()`, Community ID + duration-window correlation, strict dedup, `analyze_pcap_with_zeek()`.
  - `backend/main.py` — Optional lifespan start/stop for `SensorIngestionWorker` when `SURICATA_EVE_PATH` or `ZEEK_LOG_DIR` is configured.
  - `backend/api/routers/intelligence.py` — Added `GET /api/intelligence/sensors/status`, `GET /api/intelligence/sensors/alerts`, `POST /api/intelligence/sensors/worker/start|stop`, `POST /api/intelligence/sensors/pcap/analyze`.
  - `backend/api/routers/monitoring.py` — Extended `GET /api/flows/{flow_id}/journey` with `suricata_signatures`, `zeek_observations`, `threat_intelligence_evidence`, `enriched_classification`, and `recommended_steps`.
  - `backend/services/reporting/security_assessment_engine.py` — Added `sensor_alerts_summary`.
  - `frontend/src/pages/security/ThreatIntelligenceTab.tsx` — Upgraded **Network Security Sensors** panel with mode, scope, version, running state, interface, ruleset, correlated/unmatched/errors, RSS, latency, last event, admin Start/Stop tailer controls, and Recent Sensor Alerts table.
  - `frontend/src/pages/network/FlowInvestigationTab.tsx` — Added expandable **Group 5: Sensors, Threat Intelligence & Enriched Assessment**.
  - `.planning/STATE.md`, `.planning/VERIFICATION.md` — Updated with Suricata & Zeek integration verification evidence.
- **Root Causes Fixed During Verification:**
  1. NTFS in-place `copytruncate` rotation preserved `st_ino` and could increase file size; added first-256-byte SHA-1 `head_hash` check in `sensor_worker.py`.
  2. Cold WSL2 startup (~18–20s) exceeded original `8s` probe timeout; raised timeouts to `25s` (Suricata) / `20s` (Zeek) with `120s` cache TTL.
  3. Fixed `evaluate_sensors.py` `analyze_pcap_file(pcap, db, started_by="sensor_eval")` signature mismatch.
- **Verification (Exact Observed Results):**
  - Offline lab PCAP evaluation (`reports/benchmarks/sensor_hybrid_evaluation.json`):
    - `benign_lab.pcap` (`17` pkts, `3` flows): Intrusence `317.74 ms`, `0` ML alerts; Suricata `8.0.3` `3,024.08 ms`, `0` alerts (`0%` FP), `0` malformed, ingest `0.53 ms`.
    - `attack_lab.pcap` (`20` pkts, `13` flows): Intrusence `183.52 ms`, `0` ML alerts (short synthetic probes); Suricata `8.0.3` `1,331.56 ms`, `6` genuine EVE alerts, `6/6` (`100%`) correlated to events `[4, 5, 8, 9, 14, 16]`, `0` unmatched, `121.45 ms`; re-ingest & worker poll skipped `6/6` duplicates (`7.89 ms` / `8.15 ms`).
    - RSS `402.8 MB -> 341.9 MB`, temp DB `640.0 KB`.
  - `python -m pytest -v --tb=short` — **136 passed, 0 failed, 66 warnings in 80.68s (0:01:20)** (includes `tests/test_sensors_integration.py` `4/4 passed`).
  - Frontend `npm run typecheck` exit `0` | `npm run test` — **5/5 files, 27/27 passed (`8.00s`)** | `npm run build` — **2,577 modules (`3.51s`)**.
  - Live services verified: `GET http://127.0.0.1:8000/api/health` (`200`), `http://127.0.0.1:5173/` (`200`), `GET http://127.0.0.1:8000/api/intelligence/sensors/status` (`200`, `19,934.5 ms` cold WSL2 probe; `suricata.status="READY_OFFLINE_PCAP"`, `version="This is Suricata version 8.0.3 RELEASE"`, `rules_count=69785`, `zeek.status="OPTIONAL_NOT_INSTALLED"`, `process_rss_mb=313.3`).
- **Preserved:** All prior `CHANGELOG.md` entries (1–18), `models/v3.0-cicids2017/`, `ainids.db`, AbuseIPDB/ThreatFox live integration (zero secrets exposed), Burgundy/Coral theme, official logo, PDF watermark & developer credit, IST/UTC timestamps, and persistent filters.

## Entry 20 — 2026-12-25 21:20 IST (`2026-12-25T15:50:22Z`) — VirusTotal v3 Activation & Telemetry Timestamp Fix
- **Branch:** `feat/ui-ux-2.0`
- **Summary:** Activated the VirusTotal API v3 provider using the user-supplied `VIRUSTOTAL_API_KEY` stored solely in gitignored `.env`, fixed missing `last_lookup_utc` / `last_sync_utc` telemetry updates on HTTP `200` and `404` responses so `ThreatIntelligenceTab.tsx` displays genuine lookup timestamps, added unit assertions for telemetry and secret non-exposure, cleared stale backend PID `42716`, restarted FastAPI on `127.0.0.1:8000`, and verified live connectivity, enrichment, caching, and non-leak guarantees (`4/4` providers configured and `READY`).
- **Files Modified:**
  - `.env` *(gitignored, local only)* — Added `VIRUSTOTAL_API_KEY` (verified ignored via `git check-ignore -v .env`; raw key never printed or logged).
  - `backend/services/threat_intelligence/virustotal_provider.py` — Updated `VirusTotalProvider.lookup()` to set both `last_lookup_utc` and `last_sync_utc` on valid authenticated HTTP `200` and `404` responses (matching `AbuseIPDBProvider`).
  - `tests/test_threat_intelligence.py` — Extended `test_threatfox_exact_ip_port_and_other_providers_mocked()` with assertions verifying `last_lookup_utc` and `last_sync_utc` on both `200` and `404` responses and non-exposure of the API key in `health_status()` and `ProviderResult.to_dict()`.
  - `.planning/STATE.md`, `.planning/VERIFICATION.md` — Updated with live VirusTotal v3 activation and regression results.
- **Root Causes Fixed:**
  1. `VirusTotalProvider.lookup()` previously set only `last_sync_utc` on HTTP `200` and neither timestamp on HTTP `404`, leaving `Last Lookup` blank in the Threat Intelligence Center UI after valid lookups.
  2. Stale backend process (PID `42716`) remained bound to `127.0.0.1:8000` after canceling the parent uvicorn wrapper; terminated cleanly so the restarted server loaded the updated `.env` and provider code.
- **Verification (Exact Observed Results):**
  - `git check-ignore -v .env` -> `.gitignore:17:.env .env`.
  - Live services: `GET http://127.0.0.1:8000/api/health` (`200`), `GET http://127.0.0.1:5173/` (`200`).
  - Live connectivity (`POST /api/intelligence/providers/virustotal/test`, `1.1.1.1`): `HTTP 200`, `ok: true`, `status: "NOT_FOUND"`, `latency_ms: 1496.98`, `quota_remaining: null`, `secret_leaked: false`.
  - Providers & stats (`GET /api/intelligence/providers`, `GET /api/intelligence/statistics`): `HTTP 200`, `providers_configured: 4`, `providers_available: 4`, `virustotal.status: "READY"`, `circuit_breaker: "CLOSED"`, `last_error: null`, `last_lookup: "2026-12-25T15:49:39.686Z"`, `last_sync: "2026-12-25T15:49:39.686Z"`, `secret_leaked: false`.
  - Live enrichment (`POST /api/events/11067/enrich`, paced `16s` after test for VT `4 req/min` tier): Run 1 `1,550.24 ms` (`HTTP 200`, `COMPLETED`, `evidence_count: 0`, `signature_alert_count: 0`, `enriched_decision: "UNCLASSIFIED_ANOMALY"`, `secret_leaked: false`); Run 2 cached `184.09 ms` (`HTTP 200`, `COMPLETED`, `secret_leaked: false`); cache stats `entries: 5, hits: 7, misses: 1, hit_rate_pct: 87.5`; `virustotal.last_lookup` / `last_sync` updated to `"2026-12-25T15:50:13.167Z"`.
  - `python -m pytest -v --tb=short` — **136 passed, 0 failed, 66 warnings in 98.04s (0:01:38)**.
- **Preserved:** All prior `CHANGELOG.md` entries (1–19), `models/v3.0-cicids2017/`, `ainids.db`, AbuseIPDB & ThreatFox live integrations, Suricata `8.0.3` / Zeek adapter integration, Burgundy/Coral theme, official logo, PDF watermark & developer credit, IST/UTC timestamps, and persistent filters.

## Entry 21 — 2026-12-25 21:32 IST (`2026-12-25T16:02:39Z`) — Full 4-Key Live Reverification & URLhaus/ThreatFox Hardening
- **Branch:** `feat/ui-ux-2.0`
- **Summary:** Updated gitignored `.env` with all four user-supplied Threat Intelligence API keys (`ABUSEIPDB_API_KEY`, `THREATFOX_API_KEY`, `VIRUSTOTAL_API_KEY`, `URLHAUS_API_KEY`), hardened `URLhausProvider` and `ThreatFoxProvider` to treat unexpected JSON `query_status` values (such as `invalid_auth_key`) as `ERROR` rather than `NOT_FOUND` and populate both `last_lookup_utc` and `last_sync_utc`, added unit tests covering those paths, cleared stale backend PID `43236`, restarted FastAPI on `127.0.0.1:8000`, and reverified all four keys live with zero secrets leaked (`5/5` configured providers `READY`).
- **Files Modified:**
  - `.env` *(gitignored, local only)* — Updated `ABUSEIPDB_API_KEY` (len `80`), `THREATFOX_API_KEY` (len `48`), `VIRUSTOTAL_API_KEY` (len `64`), and added `URLHAUS_API_KEY` (len `48`). Verified ignored via `git check-ignore -v .env`; no raw key values logged or written.
  - `backend/services/threat_intelligence/urlhaus_provider.py` — Rejected `query_status not in ("ok", "no_results")` with `status="ERROR"` and `last_error="urlhaus_<status>"`, and populated both `last_lookup_utc` and `last_sync_utc` on valid responses.
  - `backend/services/threat_intelligence/threatfox_provider.py` — Rejected `query_status not in ("ok", "no_result")` with `status="ERROR"` and `last_error="threatfox_<status>"` before clearing `last_error` and recording timestamps.
  - `tests/test_threat_intelligence.py` — Extended `test_threatfox_exact_ip_port_and_other_providers_mocked()` with ThreatFox JSON auth-error check, URLhaus `ok`/`no_results` timestamp assertions, URLhaus JSON auth-error check, and secret non-exposure assertions.
  - `.planning/STATE.md`, `.planning/VERIFICATION.md` — Updated with `5/5` ready provider verification evidence.
- **Root Causes Fixed:**
  1. `URLhausProvider.lookup()` and `ThreatFoxProvider.lookup()` previously collapsed any non-`ok` JSON `query_status` (including `invalid_auth_key`) into `NOT_FOUND`, which could mask an invalid key as a successful connectivity test.
  2. `URLhausProvider.lookup()` previously did not set `last_lookup_utc`, leaving `Last Lookup` blank in the UI after valid lookups.
  3. Stale backend PID `43236` remained bound to `127.0.0.1:8000` after canceling the previous uvicorn wrapper; terminated cleanly so the restarted server reloaded `.env` and provider updates.
- **Verification (Exact Observed Results):**
  - `git check-ignore -v .env` -> `.gitignore:17:.env .env`.
  - Live services: `GET http://127.0.0.1:8000/api/health` (`200`), `GET http://127.0.0.1:5173/` (`200`).
  - Live connectivity checks (`1.1.1.1`, all `leaked: []`):
    - `abuseipdb`: `HTTP 200`, `ok: true`, `status: "NOT_FOUND"`, `1,191.97 ms`, `quota_remaining: 995`.
    - `threatfox`: `HTTP 200`, `ok: true`, `status: "NOT_FOUND"`, `1,048.44 ms`.
    - `virustotal`: `HTTP 200`, `ok: true`, `status: "NOT_FOUND"`, `1,062.15 ms`.
    - `urlhaus`: `HTTP 200`, `ok: true`, `status: "NOT_FOUND"`, `1,171.11 ms`.
  - Live ThreatFox sync (`days=1`, `limit=250`): `HTTP 200`, `ok: true`, `total_available: 1984`, `fetched: 250`, `inserted: 90`, `updated: 160`, `rejected: 0`, `3,386.54 ms`, `leaked: []`.
  - Providers & stats: `providers_configured: 5`, `providers_available: 5`, `active_iocs: 345`, `total_iocs: 345`, `leaked: []`; all 5 active providers `READY`/`CLOSED`/`last_error: null` with non-null `last_lookup` and `last_sync` on all 4 external providers; optional `greynoise` remains `UNCONFIGURED`.
  - Live enrichment (`POST /api/events/11067/enrich`): `HTTP 200`, `enrichment_status: "COMPLETED"`, `1,035.34 ms`, `evidence_count: 0`, `signature_alert_count: 0`, `enriched_decision: "UNCLASSIFIED_ANOMALY"`, `leaked: []`; cache `entries: 6, hits: 4, misses: 1, hit_rate_pct: 80.0`.
  - `python -m pytest -v --tb=short` — **136 passed, 0 failed, 66 warnings in 94.23s (0:01:34)**.
- **Preserved:** All prior `CHANGELOG.md` entries (1–20), `models/v3.0-cicids2017/`, `ainids.db`, Suricata `8.0.3` / Zeek adapter integration, Burgundy/Coral theme, official logo, PDF watermark & developer credit, IST/UTC timestamps, and persistent filters.

## Entry 22 — 2026-12-25 22:02 IST (`2026-12-25T16:32:07Z`) — Zeek WSL2 Integration Fix (`Zeek 8.0.12`, `LOG_TAILING`)
- **Branch:** `feat/ui-ux-2.0`
- **Summary:** Resolved the `OPTIONAL_NOT_INSTALLED` Zeek sensor defect by discovering and integrating the genuinely installed **`/opt/zeek/bin/zeek version 8.0.12`** inside WSL2 `Ubuntu` (`Ubuntu 26.04 LTS`, `x86_64`), adding configurable `ZEEK_*` environment settings, switching the WSL probe to raw UTF-8 LF bytes over `stdin` (`bash -s`), updating the PCAP runner to use the resolved binary path and `configs/zeek/intrusence.zeek` JSON/Community ID policy, introducing honest status/mode semantics (`INSTALLED`, `OFFLINE_PCAP`, `LOG_TAILING`, `UNAVAILABLE` — never falsely `LIVE_RUNNING`), verifying real offline PCAP generation, live WSL2 `eth0` NAT scope, and live `d:\intrusence-main\logs\zeek` incremental tailing.
- **Files Modified:**
  - `backend/config/settings.py` — Added `ZEEK_WSL_DISTRO`, `ZEEK_BIN_PATH`, `ZEEK_MODE`, `ZEEK_INTERFACE` and `strip_sensor_whitespace` validator.
  - `.env.example` — Documented the four new `ZEEK_*` configuration keys.
  - `.env` *(gitignored, local only)* — Configured `ZEEK_WSL_DISTRO=Ubuntu`, `ZEEK_BIN_PATH=/opt/zeek/bin/zeek`, `ZEEK_LOG_DIR=d:\intrusence-main\logs\zeek`, `ZEEK_MODE=auto`, `ZEEK_INTERFACE=eth0` (all API keys preserved untouched; zero secrets printed).
  - `.gitignore` — Added `logs/` so runtime Zeek logs remain untracked.
  - `backend/services/sensors/zeek_sensor.py` — Added `_list_wsl_distros()` (UTF-16LE NUL handling), `clear_zeek_env_cache()`, binary-LF `bash -s` `_probe_wsl_zeek()` with configurable distro/binary overrides and `ip -br addr` parsing, truthful `operating_mode`/`wsl_os`/`binary_path`/`visible_interfaces` fields in `check_zeek_environment()`, and resolved `binary_path` + `configs/zeek/intrusence.zeek` JSON/ISO8601 execution in `analyze_pcap_with_zeek()`.
  - `backend/api/routers/intelligence.py` — Upgraded `_build_sensor_status_payload()` with honest `operating_mode`, `status`, `running_label`, and `monitoring_scope` distinguishing `LOG_TAILING`, `OFFLINE_PCAP`, `INSTALLED`, and `UNAVAILABLE` (never `LIVE_RUNNING` without verified live capture).
  - `frontend/src/pages/security/ThreatIntelligenceTab.tsx` — Added `STATUS_BADGE` styles for `LOG_TAILING`, `OFFLINE_PCAP`, `INSTALLED`, `LIVE_RUNNING`, `UNAVAILABLE`, and displayed `Install`, `Mode`, `Scope`, `Runtime` (`WSL2 Ubuntu · /opt/zeek/bin/zeek`), and `Running` (`Yes (Log Tailing)` / `No`).
  - `backend/scripts/evaluate_sensors.py` — Added `zeek_ingest_2_dedup` and `zeek_worker_dedup_poll` verification passes.
  - `tests/test_sensors_integration.py` — Added `test_wsl_zeek_discovery_and_utf16_distro_list`, `test_zeek_log_tailer_rotation_dedup_and_timestamps`, and `test_sensors_status_modes_never_claim_live_running`.
  - `reports/benchmarks/sensor_hybrid_evaluation.json` — Updated with real Suricata `8.0.3` + Zeek `8.0.12` benchmark results.
  - `docs/ZEEK_INTEGRATION.md`, `docs/SENSOR_CORRELATION_VALIDATION.md`, `docs/SENSOR_PERFORMANCE_REPORT.md`, `docs/HYBRID_DETECTION_EVALUATION.md`, `.planning/STATE.md`, `.planning/VERIFICATION.md` — Updated with verified Zeek `8.0.12` evidence and honest WSL2 NAT visibility notes.
- **Root Causes Fixed:**
  1. `_probe_wsl_zeek()` ran `which zeek` inside non-login `bash -c`, omitting `/opt/zeek/bin` from `$PATH`.
  2. `wsl.exe -- bash -c "..."` expanded `$c` prematurely before inner `bash` ran, causing exit code `2`.
  3. `subprocess.run(..., input=str, text=True)` on Windows converted LF to CRLF (`\r\n`), breaking `bash -s`. Switched to `input=probe_script.encode("utf-8")` without `text=True`.
  4. Stale backend PID `33684` lingered on port `8000`; cleared before launching the refreshed server.
- **Verification (Exact Observed Results):**
  - Hybrid PCAP evaluation (`reports/benchmarks/sensor_hybrid_evaluation.json`):
    - `benign_lab.pcap` (`17` pkts, `3` flows): Suricata `8.0.3` `558.28 ms` (`0` alerts, `0%` FP); Zeek `8.0.12` `1,566.52 ms` (`conn: 3`, `dns: 1`, `ssl: 1`, `http: 2`, `weird: 1` = `8` records, `7` correlated, `1` unmatched synthetic weird, `0` malformed; `8/8` dupes skipped on re-ingest & worker poll `17.8 ms`).
    - `attack_lab.pcap` (`20` pkts, `13` flows): Suricata `8.0.3` `383.85 ms` (`6/6` correlated, `6/6` dupes skipped); Zeek `8.0.12` `884.05 ms` (`conn: 13`, `dns: 1`, `http: 1` = `15` records, `15/15` correlated, `0` unmatched, `0` malformed; `15/15` dupes skipped on re-ingest & worker poll `14.13 ms`).
    - Totals: Suricata `6/6` correlated, Zeek `22/23` correlated (`1` unmatched), temp DB `672.0 KB`, RSS `401.6 MB -> 343.2 MB`.
  - 5s live WSL2 `eth0` probe: `/opt/zeek/bin/zeek -i eth0` received `9` packets, `0 (0.00%)` dropped, `0 (0.00%)` not processed on Hyper-V NAT subnet `172.20.240.0/20` (does NOT see Windows physical NIC `192.168.0.198`).
  - Live backend & tailer (`http://127.0.0.1:8000`, `http://127.0.0.1:5173/`): `HEALTH: 200`, `FRONTEND: 200`, `SENSORS_STATUS: 200` (`leaked=[]`, `zeek.installed=true`, `zeek.status="LOG_TAILING"`, `zeek.running_label="Yes (Log Tailing)"`, `zeek.binary_path="/opt/zeek/bin/zeek"`, `zeek.version="/opt/zeek/bin/zeek version 8.0.12"`); live `SensorIngestionWorker` tailed `4/4` real Zeek JSON records (`conn: 2, dns: 1, http: 1`) from `d:\intrusence-main\logs\zeek` across `3` batches with `0` errors, `0` malformed, `process_rss_mb=269.2`; `TI_STATS`: `5/5` providers `READY`, `345` active IOCs, `leaked=[]`.
  - `python -m pytest -v --tb=short` — **139 passed, 0 failed, 66 warnings in 125.56s (0:02:05)**.
  - Frontend: `npm run typecheck` exit `0` | `npm run test` — **5/5 files, 27/27 passed (`12.79s`)** | `npm run build` — **2,577 modules (`3.51s`)**.
- **Preserved:** All prior `CHANGELOG.md` entries (1–21), `models/v3.0-cicids2017/`, `ainids.db`, Scapy/Npcap host capture, `5/5` live TI providers (`0` secrets exposed), Suricata `8.0.3` + ET Open, Burgundy/Coral theme, official logo, PDF watermark & developer credit, IST/UTC timestamps, and persistent filters.

## Entry 23 — 2026-12-25 22:53 IST (`2026-12-25T17:23:57Z`) — GreyNoise Anonymous Community API Activation (`6/6` Providers Ready)
- **Branch:** `feat/ui-ux-2.0`
- **Summary:** Fixed GreyNoise `UNCONFIGURED` status by enabling official key-less **Anonymous Community API** operation (`READY_ANONYMOUS`), omitting the auth header when `GREYNOISE_API_KEY` is empty, tracking `X-Ratelimit-*` headers and a configurable local daily request budget (`CACHE_ONLY` when exhausted), enforcing a cooldown pause on HTTP `429` (`RATE_LIMITED`), treating genuine HTTP `404` no-record responses as reachability verification (never as benign proof), updating `IntelligenceManager` and the frontend provider card, and verifying end-to-end live connectivity, caching, and regression tests (`6/6` TI providers configured and available).
- **Files Modified:**
  - `backend/config/settings.py` — Added `GREYNOISE_ENABLED` (`True`), `GREYNOISE_ALLOW_ANONYMOUS` (`True`), and `GREYNOISE_DAILY_BUDGET` (`25`).
  - `.env.example` — Documented the three new `GREYNOISE_*` keys.
  - `.env` *(gitignored, local only)* — Configured `GREYNOISE_ENABLED=true`, `GREYNOISE_ALLOW_ANONYMOUS=true`, `GREYNOISE_API_KEY=`, `GREYNOISE_DAILY_BUDGET=25` (all other API keys preserved untouched; zero secrets printed).
  - `backend/services/threat_intelligence/greynoise_provider.py` — Added `ANONYMOUS_COMMUNITY` / `AUTHENTICATED_API` modes, dynamic `is_configured()`, no `key` header in anonymous mode, `X-Ratelimit-Limit`/`Remaining`/`Reset` parsing, thread-safe daily UTC budget & `CACHE_ONLY` state, HTTP `429` pause window (`RATE_LIMITED`), `connectivity_verified` set only after genuine `200`/`404` response, `last_lookup_utc` / `last_sync_utc` tracking, explicit non-benign `404` disclaimer, and distinct `health_status()` states (`READY_ANONYMOUS`, `READY_AUTHENTICATED`, `RATE_LIMITED`, `CACHE_ONLY`, `UNAVAILABLE`, `DISABLED`).
  - `backend/services/threat_intelligence/intelligence_manager.py` — Passed GreyNoise settings into `GreyNoiseProvider`, updated `test_provider()` to probe `8.8.8.8` for GreyNoise, cache successful `200`/`404` responses, and return rich metadata (`access_mode`, `response_status`, `lookup_result`, `daily_budget_remaining`, `connectivity_verified`), and counted `READY_ANONYMOUS` and `READY_AUTHENTICATED` in `providers_available`.
  - `frontend/src/pages/security/ThreatIntelligenceTab.tsx` — Added `STATUS_BADGE` styles for `READY_ANONYMOUS`, `READY_AUTHENTICATED`, and `CACHE_ONLY`; displayed `Access Mode: Community API`, `API Key: Not required`, `Last Successful Lookup`, `Daily Budget`, `Cache`, and extended test-connectivity toast details.
  - `tests/test_threat_intelligence.py` — Added `test_greynoise_anonymous_community_404_429_budget_and_auth_modes` covering anonymous init, no-`key`-header `404` verification, non-benign disclaimer, `200` RIOT parsing, daily budget → `CACHE_ONLY`, `429` pause window, authenticated `key` header, and disabled anonymous mode.
  - `docs/THREAT_INTELLIGENCE_PROVIDER_GUIDE.md`, `.planning/STATE.md`, `.planning/VERIFICATION.md` — Updated with verified `6/6` provider status and GreyNoise anonymous mode details.
- **Root Causes Fixed:**
  1. `GreyNoiseProvider` hardcoded `requires_api_key = True` and always sent `"key": self._api_key`, blocking official key-less Community API requests.
  2. `GreyNoiseProvider` did not record `last_lookup_utc` or parse `X-Ratelimit-*` headers on `404`/`200`, nor enforce a local daily budget or `429` pause window.
  3. `IntelligenceManager.get_statistics()` only counted `status == "READY"` toward `providers_available`.
  4. `ThreatIntelligenceTab.tsx` lacked badges and conditional text for anonymous mode (`READY_ANONYMOUS` / `API Key: Not required` / `Daily Budget` / `Cache`).
- **Verification (Exact Observed Results):**
  - Live services (cleared stale PID `32212`, restarted on `http://127.0.0.1:8000`): `HEALTH: 200`, `FRONTEND: 200`.
  - Before live test: `status: "READY_ANONYMOUS"`, `connectivity_verified: false`, `last_lookup: null`, `daily_budget_remaining: 25/25`.
  - Live connectivity (`POST /api/intelligence/providers/greynoise/test`, `8.8.8.8`): `HTTP 200`, `ok: true`, `status: "NOT_FOUND"`, `response_status: 404`, `connectivity_verified: true`, `latency_ms: 2077.01`, `quota_remaining: 21`, `daily_budget_remaining: 24/25`, `last_lookup: "2026-12-25T17:22:20.787Z"`, `leaked: []`.
  - `GET /api/intelligence/statistics`: `HTTP 200`, `providers_configured: 6`, `providers_available: 6` (`local_ioc`, `abuseipdb`, `threatfox`, `virustotal`, `urlhaus` = `READY`; `greynoise` = `READY_ANONYMOUS`), `leaked: []`.
  - Live enrichment (`POST /api/events/11067/enrich`): Run 1 `COMPLETED` (`daily_requests_used: 2/25`, `quota_remaining: 20`, `http: 404`, `leaked: []`); Run 2 cached hit (`daily_requests_used` unchanged at `2/25`, `cache: 13 entries, 6 hits / 6 misses, 50.0%`).
  - `python -m pytest -v --tb=short` — **140 passed, 0 failed, 66 warnings in 133.35s (0:02:13)**.
  - Frontend: `npm run typecheck` exit `0` | `npm run test` — **5/5 files, 27/27 passed (`25.76s`)** | `npm run build` — **2,577 modules (`9.04s`)**.
- **Preserved:** All prior `CHANGELOG.md` entries (1–22), existing 5 TI providers (`local_ioc`, `abuseipdb`, `threatfox`, `virustotal`, `urlhaus`), `models/v3.0-cicids2017/`, `ainids.db`, Suricata `8.0.3` + ET Open, Zeek `8.0.12` (`LOG_TAILING`), Scapy/Npcap host capture, Burgundy/Coral theme, official logo, PDF watermark & developer credit, IST/UTC timestamps, and persistent filters.

## Entry 24 — 2026-12-25 23:13 IST (`2026-12-25T17:43:57Z`) — End-to-End Threat Intelligence Validation & Production Readiness
- **Branch:** `feat/ui-ux-2.0`
- **Summary:** Completed Phases 1–8 of the End-to-End Threat Intelligence Validation and Production Readiness audit. Fixed enrichment triggering gaps in live capture and PCAP analysis, added DB-backed observability metrics distinguishing connectivity tests from traffic-triggered enrichment plus structured skip-reason tracking, fixed report sensor status alignment for WSL2 `OFFLINE_PCAP` / `LOG_TAILING` sensors, added an **Intelligence Pipeline Observability** panel in `ThreatIntelligenceTab.tsx`, ran a 60s benign live capture soak on active `Wi-Fi` (`Session #39`, `0` drops, `0` false alerts), verified all `10/10` evidence invariants and `9/9` report consistency checks, ran full backend/frontend regression tests, and generated all 6 required documentation deliverables.
- **Files Added:**
  - `backend/scripts/validate_ti_e2e.py` — Repeatable E2E TI validation, DB audit, 10 evidence-invariant checks, live benign soak, and report consistency check runner.
  - `reports/benchmarks/ti_e2e_validation.json` — Measured output from the E2E validation run.
  - `docs/THREAT_INTELLIGENCE_AUDIT.md`, `docs/PROVIDER_VALIDATION.md`, `docs/EVIDENCE_CORRELATION_VALIDATION.md`, `docs/FALSE_POSITIVE_EVALUATION.md`, `docs/INTELLIGENCE_PERFORMANCE.md`.
- **Files Modified:**
  - `backend/services/threat_intelligence/enrichment_worker.py` — Added `ELIGIBLE_ENRICHMENT_DECISIONS`, `is_enrichment_eligible()`, and `enrichment_priority()` including `STRONG_SUSPECTED_ATTACK` and `SUSPECTED_KNOWN_ATTACK`.
  - `backend/capture/capture_manager.py` — Updated live flow enqueue to use `is_enrichment_eligible()` / `enrichment_priority()`, set `ev_obj.enrichment_status = "QUEUED"` before `db.commit()`, and replaced silent exception swallow with warning log.
  - `backend/services/pcap_service.py` — Enqueued eligible PCAP events after `db.commit()` when `enrichment_worker.running` is true and returned `enrichment_queued`.
  - `backend/services/threat_intelligence/base_provider.py` — Added per-provider lookup/test/skip/latency telemetry (`record_lookup_metrics()`, `record_skip()`, `_metrics_snapshot()`).
  - `backend/services/threat_intelligence/greynoise_provider.py` — Included `_metrics_snapshot()` fields in `health_status()`.
  - `backend/services/threat_intelligence/intelligence_manager.py` — Added thread-safe `skipped_reasons` `Counter`, `connectivity_tests_total`, DB-backed `jobs_db`/`eligible_observations`/`expired_iocs`/`pending_enrichment`/`conflicting_evidence`, and structured `observability` dict in `get_statistics()`.
  - `backend/services/reporting/security_assessment_engine.py` — Fixed sensor `enabled`/`configured` flags to recognize `READY_OFFLINE_PCAP`, `OFFLINE_PCAP`, `LOG_TAILING`, and `LIVE_RUNNING`.
  - `frontend/src/pages/security/ThreatIntelligenceTab.tsx` — Added **Intelligence Pipeline Observability** panel (8 KPI tiles + skip-reason chips) and separated `Last Traffic Lookup`, `Last Conn Test`, and traffic `OK/Fail/Skip` + latency on provider cards.
  - `tests/test_threat_intelligence.py` — Added `test_eligibility_observability_migrations_and_report_sensor_status`.
  - `docs/KNOWN_LIMITATIONS.md` — Preserved items 1–11 and added items 12–16 (WSL2 NAT scope, free-tier quotas/lineage, volatile vs persistent counters, benign soak vs lab PCAP scope, manual extension workflow note).
  - `.planning/STATE.md`, `.planning/VERIFICATION.md` — Updated with E2E validation evidence.
- **Root Causes Fixed:**
  1. `capture_manager.py` omitted `STRONG_SUSPECTED_ATTACK` and `SUSPECTED_KNOWN_ATTACK`, did not persist `QUEUED` state, and swallowed enqueue errors silently.
  2. `pcap_service.py` never enqueued eligible PCAP events for asynchronous TI enrichment.
  3. `EnrichmentWorker` / `IntelligenceManager` lacked persistent DB-backed job totals, skip-reason counters, and separation between connectivity tests and genuine traffic lookups.
  4. `security_assessment_engine.py` checked only `status == "READY"`, misreporting active WSL2 `OFFLINE_PCAP` / `LOG_TAILING` sensors as disabled/unconfigured in reports.
- **Verification (Exact Observed Results):**
  - `python -m backend.scripts.validate_ti_e2e` (`reports/benchmarks/ti_e2e_validation.json`):
    - Evidence invariants: **10/10 PASS**.
    - Live 60s benign soak (`Session #39`, `Wi-Fi`): `21,342` raw pkts, `20,761` processed, `563` dupes, `18` non-IP, `0` dropped, `0` unaccounted, `95` events (`85 NORMAL_TRAFFIC`, `6 BENIGN_ANOMALY`, `4 INSUFFICIENT_DATA`, `0` false alerts, `95/95 LOW`), extract `0.06 ms`, infer `41.215 ms`, DB write `50.178 ms`, RAM `346.6 MB -> 357.1 MB` (`+10.5 MB`), avg CPU `26.22%`, peak CPU `85.4%`.
    - Report consistency (`daily_summary`, `detailed`, `latest`): **9/9 checks PASS** (`issues: []`), all `8/8` sources accurately `enabled: true, configured: true`.
  - Live backend (`http://127.0.0.1:8000/api/intelligence/statistics`): `HTTP 200`, `configured=6`, `available=6`, `leaked=[]`, `eligible_observations=971`, `processed_jobs_total=106` (`avg_latency_ms=362.02`), `active_iocs=345`, `expired_iocs=0`; `SENSORS`: `suricata=READY_OFFLINE_PCAP`, `zeek=OFFLINE_PCAP`.
  - `python -m pytest -v --tb=short` — **141 passed, 0 failed, 66 warnings in 121.71s (0:02:01)**.
  - Frontend: `npm run typecheck` exit `0` | `npm run test` — **5/5 files, 27/27 passed (`37.82s`)** | `npm run build` — **2,577 modules (`7.44s`)**.
- **Preserved:** All prior `CHANGELOG.md` entries (1–23), `models/v3.0-cicids2017/`, `ainids.db`, `6/6` TI providers (`0` secrets exposed), Suricata `8.0.3` + ET Open, Zeek `8.0.12` (`LOG_TAILING`), Scapy/Npcap capture, Burgundy/Coral theme, official logo, PDF watermark & developer credit, IST/UTC timestamps, and persistent filters.


## Entry 25 — 2026-12-26 00:02 IST (`2026-12-25T18:32:00Z`) — Adaptive Asset Behaviour Intelligence Engine
- **Git Branch:** `feat/ui-ux-2.0`
- **Files Added:**
  - `backend/services/behaviour/__init__.py`
  - `backend/services/behaviour/asset_discovery.py`
  - `backend/services/behaviour/baseline_engine.py`
  - `backend/services/behaviour/deviation_analyzer.py`
  - `backend/api/routers/behaviour.py`
  - `backend/scripts/evaluate_asset_behaviour.py`
  - `tests/test_asset_behaviour_engine.py`
  - `reports/benchmarks/asset_behaviour_evaluation.json`
  - `docs/ASSET_BEHAVIOUR_ARCHITECTURE.md`
  - `docs/BASELINE_ENGINE.md`
  - `docs/BASELINE_POISONING_PROTECTION.md`
  - `docs/BEHAVIOUR_DETECTION_EVALUATION.md`
  - `docs/BEFORE_AFTER_DETECTION_COMPARISON.md`
- **Files Modified:**
  - `backend/flows/flow_record.py` — Optional `src_mac`/`dst_mac` fields on `PacketMeta`, `FlowRecord`, and `summary()`.
  - `backend/capture/packet_parser.py` — Extracts L2 `src_mac`/`dst_mac` strictly when `pkt.haslayer(Ether)` is present.
  - `backend/db/models.py` — Added `AssetProfile`, `AssetBaseline`, `BaselineVersionHistory`, `BehaviourDeviation`, and `BaselineQuarantine` ORM tables.
  - `backend/services/risk_engine.py` — Added optional `behaviour_context` metadata with `double_count_guarded: True` while preserving exact `0.30/0.25/0.20/0.15/0.10` weights.
  - `backend/services/inference_engine.py` — Wired non-fatal passive asset discovery, adaptive baseline/deviation evaluation, quarantine calls, and `conflicting_behaviour` surfacing while keeping original ML predictions immutable.
  - `backend/main.py` — Registered `behaviour_router`.
  - `backend/services/reporting/report_narrative_generator.py` — Added `_build_asset_behaviour_summary(db)` (`report["asset_behaviour_summary"]`).
  - `backend/services/report_service.py` — Added **Asset Behaviour & Baseline Intelligence** section to `detailed`/`technical` PDFs and removed 10 orphaned duplicate `rows.append` lines causing an `IndentationError`.
  - `frontend/src/pages/network/AssetsTab.tsx` — Added `Behaviour Intelligence` vs `Registered Inventory` sub-views, KPI tiles, filters, observed assets table, and full **Asset Investigation Drawer** (identity/DHCP/NAT notes, short vs long robust stats, deviations, version history, analyst approve/disable/enable/reset/rollback controls) inside the existing **Assets** tab.
  - `docs/KNOWN_LIMITATIONS.md` — Preserved items 1–16 and appended items 17–21 (cold-start window, bootstrap `bwd_bytes=0` asymmetry, unclamped ratio display bound, DHCP/NAT/IPv6 privacy uncertainty, benign live soak scope).
  - `.planning/STATE.md`, `.planning/VERIFICATION.md` — Recorded Adaptive Asset Behaviour verification metrics.
- **Summary & Root Causes Fixed:**
  1. Reconciled prior `971` eligible vs `106` jobs observation (`975` eligible vs `110` jobs at audit time: `855` pre-TI + `2` legacy `NULL`-session + `110/110` `COMPLETED` post-TI jobs + `8` offline script runs with worker stopped — 100% reconciled).
  2. Implemented passive L2-aware asset discovery (no OS/vendor inference, explicit `UNCERTAIN_DHCP`/`UNCERTAIN_NAT`/`UNCERTAIN_IPV6_PRIVACY` flags), robust multi-window rolling baselines (`24h`/`14d`, median/IQR/MAD/P95, 6 lifecycle states), anti-poisoning quarantine (`baseline_quarantine`), immutable version snapshots + analyst rollback, and 9 structured non-attack deviation types.
  3. Fixed `IndentationError` in `backend/services/report_service.py` (10 orphaned duplicate lines inside the Asset Behaviour table block).
  4. Fixed `min_scale` bug for bounded `[0.0, 1.0]` `outbound_ratio` (`1.0` -> `0.05`) in `deviation_analyzer.py` and `baseline_engine.py`, and froze `long_samples` updates while `DRIFT_DETECTED` so sustained regime shifts cannot overwrite the reference baseline before analyst review.
  5. Fixed `sqlite3.IntegrityError: UNIQUE constraint failed: asset_profiles.asset_key` in `asset_discovery.py` by calling `db.flush()` after `db.add(profile)` during batched `commit=False` bootstraps.
- **Verification (Exact Observed Results):**
  - `python -m backend.scripts.evaluate_asset_behaviour` (`reports/benchmarks/asset_behaviour_evaluation.json`):
    - Benign history bootstrap (`live`, `max_flows=3000`): `2,167` admitted, `833` quarantined, `49` profiled (`5 ESTABLISHED`, `11 LEARNING`, `25 INSUFFICIENT_HISTORY`).
    - Held-out CIC-IDS2017 (`50,000` rows, `v3.0-cicids2017`): `precision=0.79758`, `recall=0.99548`, `f1=0.88561`, `fpr=0.05112`, `fnr=0.00452`, `unclassified_rate=0.04202` (**identical before/after — 0 attack suppression**).
    - Controlled deviation ablation: **4/4 expected matches** (`CONFIRMS_NORMAL` on repeat HTTPS/DNS; `CONFIRMS_UNUSUAL` on exfil burst & port scan).
    - Isolated lab PCAPs: `benign_lab.pcap` (`3` flows, `0` deviations), `attack_lab.pcap` (`13` flows, `0` deviations).
    - Live 60s benign soak (`Session #43`, `Wi-Fi`): `2,611` raw pkts, `2,516` processed, `85` dupes, `10` non-IP, **`0` dropped**, **`0` unaccounted**, `65` events (`59 NORMAL_TRAFFIC`, `6 BENIGN_ANOMALY`, **`65/65 LOW`**, **`0` false alerts**), extract `0.116 ms`, infer `52.014 ms`, DB write `31.664 ms`, RAM `358.2 -> 364.0 MB` (`+5.8 MB`), avg CPU `6.67%`, peak CPU `49.5%`, DB delta `+2,648.0 KB`, `9` informational deviations (`8 TRAFFIC_DIRECTION_SHIFT`, `1 UNUSUAL_OUTBOUND_VOLUME` on `192.168.0.138`), detailed report **`9/9` PASS** (`451,413` B PDF).
  - Live restarted backend & frontend: `http://127.0.0.1:8000/api/health` (`200`), `http://127.0.0.1:5173/` (`200`), `GET /api/assets/behaviour` (`200`, `50` assets, `5 ESTABLISHED`, `11 LEARNING`, `34 INSUFFICIENT_HISTORY`, `855` quarantined, `9` deviations), `GET /api/assets/behaviour/192.168.0.198` (`200`, `ESTABLISHED`, `1,498` obs, `20` versions), `GET /api/intelligence/statistics` (`200`, `6/6` providers READY incl. `greynoise: READY_ANONYMOUS`, `leaked: []`), `GET /api/intelligence/sensors/status` (`200`, `suricata: OFFLINE_PCAP`, `zeek: LOG_TAILING`), `GET /api/reports/generate` (`200`, `has_ab: true`, `9/9 PASS`, `451,669` B valid PDF).
  - `python -m pytest -v --tb=short` — **149 passed, 0 failed, 73 warnings in 90.09s (0:01:30)** *(includes `tests/test_asset_behaviour_engine.py` `8/8 PASS`)*.
  - Frontend: `npm run typecheck` **exit 0** | `npm run test` — **5/5 files, 27/27 passed (`42.22s`)** | `npm run build` — **2,577 modules (`3.65s`)**.
- **Preserved:** All prior `CHANGELOG.md` entries (1–24), `models/v3.0-cicids2017/`, risk weights (`0.30/0.25/0.20/0.15/0.10`), `ainids.db` historical records, `6/6` TI providers (`0` secrets exposed), Suricata `8.0.3` + ET Open, Zeek `8.0.12` (`LOG_TAILING`), Scapy/Npcap capture, Burgundy/Coral theme, official logo, PDF watermark & developer credit, IST/UTC timestamps, and persistent filters.


## Entry 26 — 2026-12-26 22:57 IST (`2026-12-26T17:27:00Z`) — Advanced SOC Alert Management & Real-Time Severity-Based Notification System
- **Git Branch:** `feat/ui-ux-2.0`
- **Files Added:**
  - `backend/services/notification_service.py`
  - `backend/api/routers/notifications.py`
  - `frontend/src/context/NotificationContext.tsx`
  - `frontend/src/components/notifications/SeverityPopupStack.tsx`
  - `frontend/src/components/notifications/NotificationCenterDrawer.tsx`
  - `frontend/src/components/notifications/AlertInvestigationDrawer.tsx`
  - `frontend/src/components/notifications/NotificationSettingsSection.tsx`
  - `tests/test_alert_management_notifications.py`
  - `frontend/src/__tests__/alertNotifications.test.tsx`
  - `docs/ALERT_MANAGEMENT_ARCHITECTURE.md`
  - `docs/REALTIME_NOTIFICATION_SYSTEM.md`
  - `docs/ALERT_CORRELATION_AND_DEDUPLICATION.md`
  - `docs/ALERT_NOTIFICATION_TEST_RESULTS.md`
- **Files Modified:**
  - `backend/db/models.py` — Added 13 nullable columns to `Alert`, `actor`/`note` to `AlertAuditLog`, 3 new ORM tables (`AlertNotification`, `UserNotificationState`, `UserNotificationPreference`), and aligned composite indexes (`ix_alerts_status_sev_ts`, `ix_alert_notif_created`, `ix_alert_notif_alert_type`).
  - `backend/db/migrations.py` — Added additive, idempotent column and index migrations for `alerts`, `alert_audit_log`, and `alert_notifications`.
  - `backend/schemas/events.py` — Added `ACKNOWLEDGED` to `AlertStatus`, optional `note` to `AlertStatusUpdate`, and `AlertNoteCreate`.
  - `backend/websocket/connection_manager.py` & `backend/api/routers/ws.py` — Tracked per-socket user/role metadata, added optional `allowed_roles` filtering, and checked `is_active`.
  - `backend/services/correlation_engine.py` — Deduplicated open alerts across `NEW`/`ACKNOWLEDGED`/`INVESTIGATING`, preserved `first_seen`, populated port/provenance/decision/enrichment fields, and flagged `_notify_action`/`_previous_severity` on escalations.
  - `backend/capture/capture_manager.py`, `backend/services/pcap_service.py`, `backend/services/threat_intelligence/enrichment_worker.py` — Wired post-commit notification persistence and `/ws/alerts` broadcasts (including TI/sensor severity escalations).
  - `backend/api/routers/events.py` — Added `GET /api/alerts/summary`, backward-compatible paginated/sortable/searchable `GET /api/alerts`, 16-section `GET /api/alerts/{id}/detail` (with explicit unavailable markers & beginner 5-question summary), updated `PATCH /api/alerts/{id}/status` (`ACKNOWLEDGED`/`RESOLVED` timestamps, notes, WS broadcast), and added `POST /api/alerts/{id}/notes`.
  - `backend/main.py` — Registered `notifications_router`.
  - `backend/services/reporting/report_evidence_builder.py`, `backend/services/reporting/report_narrative_generator.py`, `backend/services/report_service.py` — Added report-scoped `alert_management_summary` (severity/status distributions, unresolved critical alerts, avg ack/resolution times, repeated patterns, most affected assets, recommendations) while preserving cover, typographic diagonal watermark, and developer credits.
  - `frontend/src/services/wsHub.ts` — Added optional `{ skipReplay, onReconnect }` subscription options.
  - `frontend/src/store/useAppStore.ts` — Added persisted `sortBy` and `sortDir` to `AlertsFilters`.
  - `frontend/src/components/Layout.tsx` — Mounted `NotificationProvider`, interactive header Bell with live unread count badge, `SeverityPopupStack`, `NotificationCenterDrawer`, and global `AlertInvestigationDrawer`.
  - `frontend/src/pages/security/AlertsTab.tsx` — Added 8 compact summary cards, 6 status tabs, full columns, sorting, pagination, quick `Ack`, and `Investigate` opening `AlertInvestigationDrawer` (preserving filter persistence and test `aria-label`s).
  - `frontend/src/pages/system/SettingsTab.tsx` — Mounted `NotificationSettingsSection` (9 settings + strictly local `Preview — Not Real` controls).
  - `.planning/STATE.md`, `.planning/VERIFICATION.md` — Recorded Phase 12 verification evidence.
- **Defects Identified & Fixed:**
  1. Missing `ACKNOWLEDGED` state, `first_seen`, port/provenance/decision/enrichment metadata, and `acknowledged_at/resolved_at` fields on `Alert` / `AlertAuditLog`.
  2. `correlate_event()` previously ignored `ACKNOWLEDGED` alerts during deduplication and overwrote `timestamp` without retaining `first_seen`.
  3. `/ws/alerts` broadcasts were missing from `pcap_service.py`, `enrichment_worker.py` escalations, and `PATCH /api/alerts/{id}/status`; `wsHub.ts` replayed stale `lastData` to new subscribers.
  4. `get_alert_detail()` initially referenced non-existent `EventEvidence.created_at`/`verdict`/`indicator`/`summary`; updated to actual ORM columns (`retrieved_at`, `indicator_value`, `proposed_category`, `provider_confidence`, `feed_lineage`).
  5. `SeverityPopupStack.tsx` / `NotificationCenterDrawer.tsx` imported `RelativeTime` instead of exported `RelativeTimestamp`.
  6. New composite indexes in `INDEX_MIGRATIONS` were missing from ORM `__table_args__`, causing `run_migrations()` on a fresh schema to return `3` instead of `0`.
  7. Port `8000` was occupied by lingering PID `5636` (`Errno 10048`); cleared cleanly and restarted fresh uvicorn.
- **Verification (Exact Observed Results):**
  - `tests/test_alert_management_notifications.py` — **4 passed, 0 failed (`82.12s`)**.
  - `python -m pytest -v --tb=short` — **152 passed, 1 failed (`154.06s`)**; fixed index declaration in `models.py` and re-ran `test_eligibility_observability_migrations_and_report_sensor_status` — **1 passed (`27.94s`; 153/153 passing)**.
  - Frontend: `npm run typecheck` **exit 0** | `npm run test` — **6/6 files, 29/29 passed (`27.10s`)** | `npm run build` — **2,582 modules (`5.12s`)**.
  - Live APIs (`http://127.0.0.1:8000`, `17` additive migrations applied, `508` alerts preserved) & Frontend (`http://127.0.0.1:5173/`): `/api/health` (`200`), `/` (`200`), `/api/alerts/summary` (`200`, `critical=40, high=456, medium=12, low=0, new=488, investigating=13, resolved=3, false_positive=4`), `/api/alerts?paginated=true` (`200`, `total=508`), `/api/alerts/508/detail` (`200`, `has_beginner=True`), `/api/notifications` (`200`, `unread=0`), `/api/notifications/preferences` (`200`), `/api/intelligence/statistics` (`200`, `6/6` providers `READY`/`READY_ANONYMOUS`, `leaked=[]`), `GET /api/reports/generate` (`200`, `has_am=True`, `9/9 PASS`, `455,679` B valid PDF).
  - Isolated offline PCAP check: `benign_lab.pcap` (`3` flows, `0` alerts, `0` notifications), `attack_lab.pcap` (`13` flows, `0` alerts, `0` notifications).
- **Preserved:** All prior `CHANGELOG.md` entries (1–25), `models/v3.0-cicids2017/`, risk weights (`0.30/0.25/0.20/0.15/0.10`), `ainids.db` historical records (`508` alerts), `6/6` TI providers (`0` secrets exposed), Suricata/Zeek adapters, Adaptive Asset Behaviour engine, Burgundy/Coral palette, official logo, PDF watermark & developer credits, IST/UTC timestamps, and persistent filters.


## Entry 27 — 2026-12-26 23:07 IST (`2026-12-26T17:37:34Z`) — Archive Non-Runtime Files to Make Application Lighter
- **Git Branch:** `feat/ui-ux-2.0`
- **Archive Created:** `D:\intrusence-archive` (with `D:\intrusence-archive\ARCHIVE_MANIFEST.txt` listing every moved item and restore commands)
- **Disk Size Reduction:**
  - `D:\intrusence-main` before: **`1,996.10 MB`**
  - `D:\intrusence-main` after: **`382.07 MB`** (**80.9% smaller**)
  - `D:\intrusence-archive`: **`1,614.03 MB`**
- **Files & Folders Moved to `D:\intrusence-archive` (Verified Non-Runtime):**
  - `datasets/` (raw/processed/split/demo offline CSV & NumPy training files)
  - `tests/`, `pytest.ini`, `.pytest_cache/`, `test_ainids.db`
  - `docs/`, `.planning/`
  - Dev/training/test batch scripts: `run_all_tests.bat`, `run_benchmark.bat`, `system_diagnostics.bat`, `validate_official_models.bat`, `train_official_models.bat`, `inspect_dataset.bat`, `generate_research_reports.bat`
  - Non-runtime reports: `reports/FINAL_ENGINEERING_REPORT.md`, `reports/UI_UX_2_COMPLETION_REPORT.md`, `reports/audit/`, and all files in `reports/benchmarks/` **except** runtime-served `reports/benchmarks/benchmark_results.json`
- **Preserved Untouched in `D:\intrusence-main`:**
  - `README.md`, `CHANGELOG.md`, `AGENTS.md`, `requirements.txt`, `.env`, `.env.example`, `.gitignore`, `.git/`
  - `start_intrusence.bat`, `stop_intrusence.bat`, `setup_windows.bat`
  - `backend/`, `frontend/`, `models/`, `ainids.db` (+ `-wal`/`-shm`), `configs/`, `logs/`, `backups/`
  - `reports/dataset/`, `reports/features/`, `reports/research/`, `reports/benchmarks/benchmark_results.json`, `reports/.gitkeep`
- **Verification (Cold Restart After Archive — Exact Observed Results):**
  - Stopped previous daemons (`PID 28584` cleared, ports `8000` & `5173` free) and cold-started fresh FastAPI (`task-3069`) and Vite (`task-3070`).
  - `http://127.0.0.1:8000/api/health` → **`200`**
  - `http://127.0.0.1:5173/` → **`200`**
  - `/api/alerts/summary` → **`200` (`total=508`)**
  - `/api/assets/behaviour` → **`200` (`profiled=53`)**
  - `/api/intelligence/statistics` → **`200` (`providers=6/6`, `leaked=[]`)**
  - `/api/datasets/inventory` → **`200` (`available=True`)**
  - `/api/datasets/compatibility` → **`200` (`available=True`)**
  - `/api/research/summary` → **`200` (`available=True`)**
  - `/api/reports/generate?report_type=daily_summary&report_style=detailed&format=json&session_id=latest` → **`200` (`9/9 PASS`, `issues: []`)**
  - `/api/reports/generate?report_type=daily_summary&report_style=detailed&format=pdf&session_id=latest` → **`200` (`455,683` B valid PDF)**
- **Note:** All prior `CHANGELOG.md` entries (1–26) preserved untouched. Re-running `pytest`, ML training, or offline evaluation scripts requires moving `tests/`/`pytest.ini` or `datasets/` back from `D:\intrusence-archive`.


## Entry 28 — 2026-12-26 23:46 IST (`2026-12-26T18:16:12Z`) — Complete Application Audit, Real-Chrome E2E Testing, Defect Fixes (`DEF-001`–`DEF-010`) & Deployment Readiness
- **Git Branch:** `feat/ui-ux-2.0`
- **Overall Verdict:** `READY_WITH_DOCUMENTED_LIMITATIONS`
- **Files Modified (Defect Fixes):**
  - `backend/main.py` — Added `add_security_headers` HTTP middleware emitting `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy: geolocation=(), microphone=(), camera=()`, and `Cache-Control: no-store` on `/api/*` (`DEF-002`).
  - `frontend/src/components/ui/InfoTooltip.tsx` — Replaced nested `<button>` with accessible `<span role="button" tabIndex={0}>` (`DEF-001`).
  - `frontend/src/components/notifications/AlertInvestigationDrawer.tsx`, `frontend/src/components/notifications/NotificationCenterDrawer.tsx`, `frontend/src/components/notifications/SeverityPopupStack.tsx`, `frontend/src/components/ui/DetailDrawer.tsx` — Portalled all 4 overlays to `document.body` (`DEF-003`) and enforced strict z-index ordering `z-[100] < z-[115] < z-[120]` (`DEF-009`).
  - `frontend/src/pages/security/ThreatIntelligenceTab.tsx` — Switched to `Promise.allSettled` with `timeout: 35000` on `/intelligence/statistics` & `/intelligence/sensors/status` (`DEF-004`).
  - `frontend/src/index.css` — Moved `.form-input`, `.form-input-sm`, `.form-input-with-icon` (`DEF-005`), `.badge`, and `.btn` (`DEF-008`) into `@layer components` so Tailwind v4 utility classes (`w-auto`, `hidden md:inline-flex`) take proper precedence.
  - `frontend/src/components/Layout.tsx` — Added `intelligence: 'Threat Intelligence'` to `TAB_LABELS` (`DEF-006`).
  - `frontend/src/components/ui/DateTimeComponents.tsx` — Added `whitespace-nowrap flex-shrink-0` to `LiveClock` (`DEF-007`) and skipped forced `inline-flex` when `className` includes `hidden` (`DEF-008`).
  - `frontend/src/pages/system/AuditLogsTab.tsx` — Imported `Fragment` and keyed row wrapper `<Fragment key={l.id}>` to eliminate the React missing-key console error (`DEF-010`).
- **Files Added / Updated (Audit Deliverables, Logs & Screenshots):**
  - `docs/COMPLETE_APPLICATION_AUDIT.md`, `docs/BROWSER_E2E_TEST_RESULTS.md`, `docs/FEATURE_COVERAGE_MATRIX.csv`, `docs/DEFECT_REGISTER.csv`, `docs/UI_UX_AUDIT.md`, `docs/SECURITY_AUDIT.md`, `docs/DATA_INTEGRITY_AUDIT.md`, `docs/PERFORMANCE_STABILITY_REPORT.md`, `docs/REPORT_GENERATION_VALIDATION.md`, `docs/DEPLOYMENT_READINESS_REPORT.md`
  - `docs/KNOWN_LIMITATIONS.md` (items 1–21 preserved, items 22–28 appended)
  - `docs/browser-audit/logs/`: `backend_audit_runner.py`, `backend_audit_report.json`, `chrome_e2e_audit.py`, `chrome_e2e_results_after.json`, `chrome_e2e_results_final.json`, `check_two_routes.py`, `soak_5m.py`, `soak_5m_results.json`
  - `docs/browser-audit/screenshots/`: `33` sanitized Google Chrome PNG captures (before/after/final/6-viewport responsive)
  - `.planning/STATE.md`, `.planning/VERIFICATION.md`
- **Verification (Exact Observed Results):**
  - **Live Security Headers (`curl.exe -sI http://127.0.0.1:8000/api/health`):** All 5 headers present (`nosniff`, `DENY`, `strict-origin-when-cross-origin`, `Permissions-Policy`, `no-store`).
  - **Backend Security & Reconciliation (`backend_audit_report.json`):** `11/11` unauth endpoints `401`; traversal `404`/`400`; SQLi/XSS `0` rows; `leaked_secrets: []`; DB-to-API exact match (`13,789` events, `508` alerts / `501` open, `53` assets, `345` active IOCs, `6/6` TI providers READY, Suricata `8.0.3` `OFFLINE_PCAP`, Zeek `8.0.12` `LOG_TAILING`, `ready: true`).
  - **Reports (`5 types × JSON/CSV/PDF`):** `15/15` `200 OK`, `9/9` self-validation checks each, exact developer credits & valid PDFs (~`455 KB`).
  - **Real-Chrome E2E (`chrome_e2e_results_final.json` + `check_two_routes.py`):** `23/23` routes verified (`22/23` batch + `/network-monitor/live-traffic` re-verified `1,158` chars), `0` error boundaries, `0` JS page errors, `0` unexpected console errors (only intentional `/login` 401), `0/18` horizontal overflow across all 6 viewports, `223` WS events, `filter_persisted_reload: true`, `investigation_drawer_opened: true`, all 5 notification checks `true`.
  - **Controlled 5-Minute Live `Wi-Fi` Soak (`Session #45`):** `304.93s`, `61,465` raw pkts, `58` non-IP, `0` malformed, `60,302` processed, `1,105` dupes (`1.80%`), **`0` dropped**, **`0` unaccounted**, peak `1,456.33 pkt/s`, max queue `1,009`, `367` flows (`346` normal, `21` suspicious), `3` alerts (`#509–#511` on Google `172.217.x.4:443` uploads; live TI enrichment `COMPLETED` on `#509/#511`), extract `0.099 ms`, infer `114.448 ms`, DB write `212.621 ms`, DB `+2.4017 MB`, `uvicorn` worker PID `35940` RSS `309.09 MB` post-soak, **`zero_rate_after_stop: true`**. Extended `15m`/`30m`/`60m` soaks marked `NOT_TESTED`.
  - **Frontend Regression:** `npm run typecheck` **exit 0** | `npm run test` — **6/6 files, 29/29 passed (`32.04s`)** | `npm run build` — **2,582 modules (`13.56s`, exit 0)**.
  - **Backend Pytest (`D:\intrusence-archive\tests` with `pytest.ini`):** **150 passed, 1 failed, 2 skipped, 91 warnings (`100.93s`)** — sole failure (`test_centralized_branding_sync_backend_and_frontend`) & 2 skips (`test_live_mode_strictly_refuses_synthetic_model`, `test_test_9_existing_sqlite_db_records_are_valid_utc`) are archive-path relative lookups (`0` code regressions).
  - **Services Running:** `API_HEALTH=200` (`http://127.0.0.1:8000`), `FRONTEND=200` (`http://127.0.0.1:5173`).
- **Preserved:** All prior `CHANGELOG.md` entries (1–27), `D:\intrusence-archive` untouched, `models/v3.0-cicids2017/`, risk weights (`0.30/0.25/0.20/0.15/0.10`), historical `ainids.db` records, `6/6` TI providers (`0` secrets exposed), Suricata/Zeek adapters, Burgundy/Coral design system, official logo, PDF watermark & developer credit, and IST/UTC timestamps.
