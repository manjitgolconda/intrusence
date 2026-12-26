# Intrusence — Performance & Stability Report

**Date:** 26 Dec 2026 (`Asia/Kolkata`)  
**Branch:** `feat/ui-ux-2.0`  
**Evidence Sources:** [soak_5m_results.json](file:///d:/intrusence-main/docs/browser-audit/logs/soak_5m_results.json), [backend_audit_report.json](file:///d:/intrusence-main/docs/browser-audit/logs/backend_audit_report.json)

## 1. Controlled 5-Minute Live Capture Soak (`Session #45` — `Wi-Fi`)

| Metric | Observed Value |
|---|---:|
| Interface | `Wi-Fi` (`192.168.0.138`) |
| Started / Stopped (UTC) | `2026-12-26T18:08:37Z` → `2026-12-26T18:13:43Z` |
| Executed Duration | **`304.93 s`** (`20` samples @ `15s` interval) |
| Raw Packets Captured | **`61,465`** |
| Non-IP Skipped / Malformed | `58` / `0` |
| Enqueued / Processed | `61,407` / **`60,302`** |
| Duplicate Filtered | `1,105` (`1.80%`) |
| **Dropped Packets** | **`0` (`0.00%`)** |
| **Unaccounted (Capture / Filter)** | **`0` / `0`** (`100.00%` reconciled) |
| Peak Observed Burst Rate | **`1,456.33 pkt/s`** (`1,297,369.94 B/s` at `t=45s`) |
| Max Queue Depth | `1,009` |
| Completed Flows Persisted | **`367`** (`367` `traffic_events` + `367` `network_flows`) |
| Flow Outcomes | `346` normal, `21` suspicious, `0` unavailable |
| New Alerts / Incidents | `3` / `3` (`#509 HIGH 55`, `#510 MEDIUM 40`, `#511 HIGH 55` — Google `172.217.x.4:443` outbound uploads; **Stage 4 TI enrichment `COMPLETED` automatically on `#509` & `#511`**) |
| New Behaviour Deviations / Quarantine | `18` / `101` |
| Avg Extraction Latency | **`0.099 ms`** |
| Avg Inference Latency | **`114.448 ms`** |
| Avg DB Write Latency | **`212.621 ms`** |
| SQLite DB + WAL Growth | `56.5583 MB` → `58.9600 MB` (**`+2.4017 MB`**) |
| Post-Stop Verification | **`STOPPED`**, `packets_per_sec = 0.0`, `bytes_per_sec = 0.0`, `active_mode = IDLE` (`zero_rate_after_stop: true`) |

> **Measurement Caveat (Process RSS):** `soak_5m.py` attached to the WindowsApps Python launcher wrapper PID `24480` (`48.83 → 48.85 MB`, `0.0%` CPU). Post-soak direct inspection of the actual `uvicorn` worker PID **`35940`** showed a healthy RSS of **`309.09 MB`** (compared to `261.6 MB` pre-soak baseline reported by `/api/intelligence/sensors/status`). No runaway memory growth was observed during the 5-minute soak.

## 2. Historical Baseline Reference (Entry 2 / Entry 6)

- **30s Stored Benchmark (`Ethernet 3`, `v3.0-cicids2017`):** `4,088` packets, `0` dropped, `26` flows, P50 inference `23.357 ms`, P95 `42.575 ms`, RAM `336.7 MB` avg / `338.0 MB` peak (`-16.4 MB` growth).
- **60s Soak (`Session #43`, `Wi-Fi`):** `2,611` raw packets, `0` dropped, `0` unaccounted, `65` flows, RAM `358.2 → 364.0 MB`.

## 3. Extended Soak Status (Strict Honesty)

| Duration | Status |
|---|:---:|
| `5 minutes` (`300s`) | **PASS (`304.93s` executed, `Session #45`)** |
| `15 minutes` (`900s`) | **`NOT_TESTED`** |
| `30 minutes` (`1,800s`) | **`NOT_TESTED`** |
| `60 minutes` (`3,600s`) | **`NOT_TESTED`** |
| `24 hours` | **`NOT_TESTED`** |
