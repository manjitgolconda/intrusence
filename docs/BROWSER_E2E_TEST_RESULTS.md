# Intrusence — Browser End-to-End Test Results

**Date:** 26 Dec 2026 (`Asia/Kolkata`)  
**Branch:** `feat/ui-ux-2.0`  
**Browser:** Installed Google Chrome (`C:\Program Files\Google\Chrome\Application\chrome.exe`) driven via Playwright (`executable_path`, headless)  
**Blocker Note:** The Antigravity `browser` subagent returned `BLOCKED` because `C:\Users\Lenovo\AppData\Local\Google\Chrome\User Data\DevToolsActivePort` was missing (remote debugging not enabled). Real Google Chrome E2E execution proceeded cleanly via Playwright against live `http://127.0.0.1:5173` and `http://127.0.0.1:8000`.  
**Evidence:** [chrome_e2e_results_after.json](file:///d:/intrusence-main/docs/browser-audit/logs/chrome_e2e_results_after.json), [chrome_e2e_results_final.json](file:///d:/intrusence-main/docs/browser-audit/logs/chrome_e2e_results_final.json), and `33` PNG screenshots under `docs/browser-audit/screenshots/`.

## 1. Summary Metrics (Final Verification Run + Targeted Follow-Up)

| Check Category | Result | Details |
|---|:---:|---|
| Auth Redirect (`/dashboard` unauth → `/login`) | PASS | `unauth_redirected_to_login: true` |
| Invalid Login Handling | PASS | `invalid_login_shows_error: true` (expected HTTP `401`) |
| Session Restore & Reload Persistence | PASS | `session_restored_dashboard: true`, `session_survives_reload: true` |
| Routes Visited (`23` total) | **`23/23 PASS`** | `22/23` in batch run (`live-traffic` hit brief `0`-char hydration timing during parallel `tsc` build); re-verified immediately in `check_two_routes.py` (`1,158` chars, `Backend Online`, `0` error boundaries, `0` overflow) |
| Error Boundaries Triggered | **`0`** | Zero `"failed to render"` across all 23 routes |
| Research Gallery Images | **`2/2 OK` (`0` broken)** | `20/20` publication charts index visible (`after_11_research_gallery.png`) |
| Alerts Filter Persistence (Nav + Reload) | PASS | `CRITICAL` filter survived route change + full reload (`filter_persisted_reload: true`) |
| Alert Investigation Drawer | PASS | `investigation_drawer_opened: true`; Close button unobstructed (`after_07_alert_drawer.png`) |
| Notification Popups (`MEDIUM`/`HIGH`/`CRITICAL`) | PASS | All 3 rendered (`after_12_notifications_popups.png`); `CRITICAL` persisted across navigation |
| Notification Center Drawer | PASS | Opened cleanly above popups (`after_13_notification_center.png`) |
| Responsive 6-Viewport Overflow (`6 × 3 = 18`) | **`0` issues** | All 18 viewport/route combinations matched `scrollWidth == clientWidth` |
| Unexpected Console Errors | **`0`** | `1` total (`HTTP 401` from intentional invalid-login test); `0` React key warnings, `0` nested `<button>` warnings |
| Uncaught Page Errors | **`0`** | `page_errors: []` |
| WebSocket Activity | PASS | `223` open/close lifecycle events observed (`/ws/alerts`, `/ws/statistics`) |

## 2. Interactive Route Timing (Final Run, `1920x1080`)

| Route | Load (ms) | Body Chars | Overflow-X | Error Boundary |
|---|---:|---:|:---:|:---:|
| `/dashboard` | `2,366.2` | `1,642` | `false` | `false` |
| `/network-monitor/capture` | `2,270.8` | `710` (settled `2,276`) | `false` | `false` |
| `/network-monitor/live-traffic` | `3,390.7` | `0` batch / **`1,158` re-verified** | `false` | `false` |
| `/network-monitor/flows` | `1,900.1` | `989` | `false` | `false` |
| `/network-monitor/investigation` | `2,106.0` | `11,057` | `false` | `false` |
| `/network-monitor/map` | `2,096.4` | `1,176` | `false` | `false` |
| `/network-monitor/assets` | `1,983.4` | `7,895` | `false` | `false` |
| `/security-center/detections` | `2,375.6` | `1,662` | `false` | `false` |
| `/security-center/alerts` | `2,024.4` | `1,229` | `false` | `false` |
| `/security-center/incidents` | `4,553.7` | `1,040` | `false` | `false` |
| `/security-center/history` | `2,099.7` | `2,512` | `false` | `false` |
| `/security-center/intelligence` | `4,820.9` | `684` (prior settled `14,463`) | `false` | `false` |
| `/analytics-reports/risk` | `2,062.3` | `2,444` | `false` | `false` |
| `/analytics-reports/traffic` | `2,051.7` | `1,407` | `false` | `false` |
| `/analytics-reports/reports` | `2,013.4` | `4,292` | `false` | `false` |
| `/ai-research/overview` | `1,979.3` | `1,432` | `false` | `false` |
| `/ai-research/evaluation` | `1,956.5` | `1,385` | `false` | `false` |
| `/ai-research/datasets` | `1,971.7` | `12,114` | `false` | `false` |
| `/ai-research/research` | `2,059.3` | `2,112` | `false` | `false` |
| `/ai-research/management` | `2,091.4` | `847` | `false` | `false` |
| `/system/health` | `2,101.7` | `635` | `false` | `false` |
| `/system/audit-logs` | `6,877.2` | `7,867` | `false` | `false` |
| `/system/settings` | `3,082.4` | `2,924` | `false` | `false` |

## 3. Frontend Automated Regression Results

- `npm run typecheck` (`tsc --noEmit`): **exit `0`**
- `npm run test` (`vitest run`): **`6/6` test files, `29/29` tests passed** (`32.04s`)
- `npm run build` (`tsc && vite build`): **`2,582` modules transformed, built in `13.56s`, exit `0`**
