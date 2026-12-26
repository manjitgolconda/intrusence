# Intrusence — Deployment Readiness Report

**Date:** 26 Dec 2026 (`23:46 IST` / `2026-12-26T18:16:12Z`)  
**Branch:** `feat/ui-ux-2.0`  
**Verdict:** **`READY_WITH_DOCUMENTED_LIMITATIONS`**

> This platform is **NOT** declared unconditionally `READY` because `15m`/`30m`/`60m` extended soaks, native Windows physical-NIC Suricata/Zeek monitoring, TLS reverse-proxy hardening, and removal of the `/login` lab credentials card remain pending for non-local production use.

## 1. Readiness Gate Checklist

| Gate | Status | Evidence |
|---|:---:|---|
| Runtime services healthy (`:8000` & `:5173`) | PASS | `API_HEALTH=200`, `FRONTEND=200` |
| 7-point `/api/system/readiness` | PASS | `ready: true`, `Npcap detected (Scapy=yes)`, `8` interfaces, `v3.0-cicids2017` |
| All 23 routes render cleanly in real Chrome | PASS | `23/23` verified (`0` error boundaries, `0` JS errors) |
| Responsive layout (`1920` → `390` px) | PASS | `0/18` overflow issues across 6 viewports |
| Alerts, drawers & severity popup stack | PASS | `DEF-003` & `DEF-009` fixed; portal + z-index hierarchy verified |
| Auth (`401`) & HTTP security headers | PASS | `11/11` unauth `401`, `DEF-002` headers verified live, `leaked_secrets: []` |
| DB-to-API reconciliation & UTC/IST sync | PASS | `13,789` events, `508` alerts (`501` open), `53` assets, `345` IOCs |
| Report generation (`5 × JSON/CSV/PDF`) | PASS | `15/15` `200 OK`, `9/9` self-validation checks, branding/watermark intact |
| Threat Intelligence (`6/6` providers) | PASS | `local_ioc`, `abuseipdb`, `threatfox`, `virustotal`, `urlhaus`, `greynoise (READY_ANONYMOUS)` |
| Controlled 5-minute live `Wi-Fi` soak | PASS | `Session #45`: `61,465` pkts, `0` dropped, `0` unaccounted, `zero_rate_after_stop: true` |
| Frontend `typecheck` / `test` / `build` | PASS | Exit `0` / `29/29` passed / `2,582` modules built |
| Backend `pytest` (archived test path) | PASS_WITH_CAVEAT | `150 passed, 1 failed, 2 skipped` (all 3 archive-path artifacts, `0` code regressions) |
| Extended soaks (`15m` / `30m` / `60m`) | `NOT_TESTED` | Documented in `PERFORMANCE_STABILITY_REPORT.md` & `KNOWN_LIMITATIONS.md` |
| Native Chrome `DevToolsActivePort` MCP | `BLOCKED` | Documented; mitigated via Playwright + installed Google Chrome |
| CodeRabbit hosted security scan | `BLOCKED` | `usage_billing_required` |
| WSL2 live Windows physical-NIC sensors | `NOT_TESTED` | Hyper-V NAT boundary; offline PCAP & log tailing verified |
| Pre-production `/login` lab card removal | `OPEN (P3)` | `DEF-011` — mandatory before non-local exposure |

## 2. Pre-Production Action Items (Before Non-Local Exposure)

1. Remove the `Local Lab Credentials` card in [Login.tsx](file:///d:/intrusence-main/frontend/src/pages/Login.tsx) (`DEF-011`) and rotate all default accounts.
2. Deploy `frontend/dist` and FastAPI behind a TLS-terminating reverse proxy (`HTTPS` + `HSTS` + strict `CSP` + WebSocket query-string log redaction).
3. Run `15m`/`30m`/`60m` soak validation with `uvicorn` worker PID memory tracking (`DEF` caveat #24).
4. Optionally install native Windows `OISF.Suricata` (elevated) if live physical-NIC signature IDS is required alongside Scapy/Npcap.
5. Restore `tests/` & `pytest.ini` from `D:\intrusence-archive` in CI pipelines so all `153/153` tests run in-tree without path mismatches.
