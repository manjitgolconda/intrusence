# Intrusence — Security & Privacy Audit

**Date:** 26 Dec 2026 (`Asia/Kolkata`)  
**Branch:** `feat/ui-ux-2.0`  
**Target:** Local FastAPI (`http://127.0.0.1:8000`) & React/Vite (`http://127.0.0.1:5173`)  
**Evidence Sources:** [backend_audit_report.json](file:///d:/intrusence-main/docs/browser-audit/logs/backend_audit_report.json), [chrome_e2e_results_final.json](file:///d:/intrusence-main/docs/browser-audit/logs/chrome_e2e_results_final.json), live `curl.exe -sI` header verification.

> No API keys, JWT tokens, passwords, or private credentials are printed or logged in this document.

## 1. Authentication & Access Control

- **Unauthenticated Route Protection (`11/11 PASS`):**
  Every tested protected endpoint returned **`HTTP 401 Unauthorized`** without a Bearer token:
  - `/api/dashboard/stats` → `401`
  - `/api/alerts` → `401`
  - `/api/alerts/summary` → `401`
  - `/api/notifications` → `401`
  - `/api/notifications/preferences` → `401`
  - `/api/assets/behaviour` → `401`
  - `/api/intelligence/statistics` → `401`
  - `/api/system/info` → `401`
  - `/api/users` → `401`
  - `/api/audit-logs` → `401`
  - `/api/reports/generate?report_type=daily_summary&format=json` → `401`
- **Browser Redirect & Invalid Login (`PASS`):**
  Unauthenticated navigation to `/dashboard` redirected cleanly to `/login`. Submitting invalid credentials returned `HTTP 401` and rendered an error message without establishing a session.

## 2. Injection & Path Traversal Checks

- **Path Traversal (`PASS`):**
  - Slash traversal probe → **`404 Not Found`**
  - Backslash traversal probe → **`400 Bad Request`**
- **SQL Injection & XSS Query Probes (`PASS`):**
  - SQLi probe → `HTTP 200`, **`0` rows returned** (SQLAlchemy ORM parameterized queries).
  - XSS probe → `HTTP 200`, **`0` rows returned** (React automatic text escaping on render).

## 3. Secret Exposure & Privacy Audit

- **API Payload Scan (`PASS`):** Scanned `12` JSON endpoints for raw API keys, auth headers, `SECRET_KEY`, or JWT leakage → **`leaked_secrets: []`**.
- **Packet Capture Privacy (`PASS`):** Live Traffic metadata feed stores header/flow metadata only (`src_ip`, `dst_ip`, ports, protocol, length, direction, flags, timestamp); **no packet payloads** are persisted or displayed.
- **External Threat Intelligence Privacy (`PASS`):** Private/loopback/RFC1918/multicast IPs are gated by `privacy.py` and never sent to external Threat Intelligence providers.
- **Log & Artifact Sanitization:** `chrome_e2e_audit.py` strips JWTs and `token=` query params before writing audit logs.

## 4. HTTP Security Response Headers (`DEF-002` — FIXED & VERIFIED)

- **Before Fix:** `backend_audit_report.json` flagged all security headers `null` on `http://127.0.0.1:8000`.
- **Fix Applied:** Added `add_security_headers` HTTP middleware in [main.py](file:///d:/intrusence-main/backend/main.py) and restarted the live backend (`task-3160`).
- **Live Verification (`curl.exe -sI http://127.0.0.1:8000/api/health`):**
  - `x-content-type-options: nosniff`
  - `x-frame-options: DENY`
  - `referrer-policy: strict-origin-when-cross-origin`
  - `permissions-policy: geolocation=(), microphone=(), camera=()`
  - `cache-control: no-store` (applied on `/api/*` paths)

## 5. Open Security Findings / Pre-Production Recommendations

1. **`DEF-011` (`P3`, OPEN_DOCUMENTED) — Local Lab Credentials Card on `/login`:**  
   Visual audit of [01_login.png](file:///d:/intrusence-main/docs/browser-audit/screenshots/01_login.png) confirmed a helper card displaying default local lab credentials. Remove this card and rotate all default accounts before exposing Intrusence outside an isolated lab host.
2. **Transport Security (`HTTPS` / `HSTS`):**  
   Local development serves plain HTTP on `127.0.0.1`. Place behind a TLS-terminating reverse proxy (e.g., Nginx/Caddy) with `Strict-Transport-Security` before any networked deployment.
3. **WebSocket Token Query Parameter:**  
   Browser WebSockets pass `?token=...` because browser `WebSocket` APIs omit custom `Authorization` headers. Terminate TLS in production and suppress query strings in reverse-proxy access logs.
4. **Content Security Policy (`CSP`):**  
   Not enforced on the backend API because the frontend is served separately by Vite in dev. Configure a strict `CSP` header on the static production host serving `frontend/dist`.
5. **External Security Scan Blocker:**  
   Hosted CodeRabbit `start_security_scans` remains blocked by billing (`usage_billing_required`).
