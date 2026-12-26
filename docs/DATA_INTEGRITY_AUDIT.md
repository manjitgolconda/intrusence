# Intrusence — Data Integrity & Timestamp Consistency Audit

**Date:** 26 Dec 2026 (`Asia/Kolkata`)  
**Branch:** `feat/ui-ux-2.0`  
**Database:** `d:\intrusence-main\ainids.db` (SQLite WAL mode)  
**Evidence Source:** [backend_audit_report.json](file:///d:/intrusence-main/docs/browser-audit/logs/backend_audit_report.json)

## 1. Live Database vs REST API Reconciliation

| Entity / Metric | SQLite DB Count | API Value | Match |
|---|---:|---:|:---:|
| `traffic_events` (total) | `13,789` | `13,789` (`classification-overview`) | PASS |
| `network_flows` | `13,547` | — | RECORDED |
| `alerts` (total) | `508` | `508` | PASS |
| `alerts` — `NEW` | `488` | `488` | PASS |
| `alerts` — `INVESTIGATING` | `13` | `13` | PASS |
| `alerts` — `RESOLVED` | `3` | `3` | PASS |
| `alerts` — `FALSE_POSITIVE` | `4` | `4` | PASS |
| `alerts` — `CRITICAL` | `40` | `40` | PASS |
| `alerts` — `HIGH` | `456` | `456` | PASS |
| `alerts` — `MEDIUM` | `12` | `12` | PASS |
| `incidents` | `456` | — | RECORDED |
| `asset_profiles` | `53` | `53` | PASS |
| `asset_baselines` | `45` | — | RECORDED |
| `behaviour_deviations` | `13` | — | RECORDED |
| `baseline_quarantine` | `867` | — | RECORDED |
| `threat_indicators` (active / expired) | `345` / `0` | `345` active | PASS |
| `enrichment_jobs` (completed) | `112` | — | RECORDED |
| `monitoring_sessions` | `44` | — | RECORDED |
| Threat Intelligence providers | `6` configured | `6` available (`READY`/`READY_ANONYMOUS`) | PASS |

### Cross-Check: Dashboard "Open Security Alerts"
- Dashboard displays **`501`** Open Security Alerts (`resp_final_768x1024.png`).
- Exact derivation: `488 (NEW) + 13 (INVESTIGATING) = 501` (`508 - 3 RESOLVED - 4 FALSE_POSITIVE = 501`). **Exact match.**

## 2. Data Provenance Breakdown (`traffic_events`)

| `data_source` | Row Count | Notes |
|---|---:|---|
| `live` | `13,552` | Captured from authorized local interfaces (`Ethernet` / `Wi-Fi`) |
| `demo` | `124` | Isolated demonstration mode events (suppressed from live alert popups) |
| `dataset` | `112` | Historical benchmark/evaluation records |
| `pcap` | `1` | Offline PCAP import |
| **Total** | **`13,789`** | Exact match with API overview |

## 3. Timestamp & Timezone Integrity (`UTC` Storage / `IST` Display)

- **Server UTC:** `2026-12-26T17:47:08.859Z` (`GET /api/system/time`)
- **Server Epoch (ms):** `1798307228859`
- **Default Display Timezone:** `Asia/Kolkata` (`UTC+05:30`)
- **Server Local Timezone:** `India Standard Time`
- **Startup UTC:** `2026-12-26T17:36:50.587Z`
- **Latest DB Event UTC:** `2026-12-26 17:19:30.523547` (rendered cleanly in IST on Reports & Dashboard views, e.g., `26 Dec 2026, 11:17:14 PM IST` in [after_10_reports.png](file:///d:/intrusence-main/docs/browser-audit/screenshots/after_10_reports.png)).
- **Header Clock:** Single-line live IST clock (`LiveClock`, fixed via `DEF-007`).

## 4. ML & Sensor Readiness Consistency

- **Active Model:** `v3.0-cicids2017` (`CIC-IDS2017 (MachineLearningCSV)`), feature schema `3.0.0` (`65` active features), `schema_compatible: true`, `live_eligible: true`.
- **System Readiness (`GET /api/system/readiness`):** `ready: true`, `Npcap detected (Scapy=yes)`, `8` capture-capable interfaces detected.
- **Sensors (`GET /api/intelligence/sensors/status`):**
  - Suricata `8.0.3 RELEASE` (`OFFLINE_PCAP`, `WSL2_UBUNTU`, ET Open `69,785` lines, `ips_mode: false`).
  - Zeek `8.0.12` (`LOG_TAILING`, `Ubuntu 26.04 LTS`, `/opt/zeek/bin/zeek`, `4` unmatched / `4` duplicates skipped, `0` malformed, `0` errors).
