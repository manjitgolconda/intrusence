# Intrusence — Report Generation Validation

**Date:** 26 Dec 2026 (`Asia/Kolkata`)  
**Branch:** `feat/ui-ux-2.0`  
**Evidence Source:** [backend_audit_report.json](file:///d:/intrusence-main/docs/browser-audit/logs/backend_audit_report.json), [after_10_reports.png](file:///d:/intrusence-main/docs/browser-audit/screenshots/after_10_reports.png)

## 1. End-to-End Matrix (5 Report Types × 3 Formats = `15/15 PASS`)

| Report Type | JSON (`200`) | Self-Validation | `alert_management_summary` | `asset_behaviour_summary` | CSV (`200`) | PDF (`200`) | PDF Pages |
|---|:---:|:---:|:---:|:---:|---:|---:|:---:|
| `daily_summary` | PASS | `9/9 PASS` (`[]`) | `true` | `true` | `5,187 B` | `455,688 B` | ~5 |
| `weekly_summary` | PASS | `9/9 PASS` (`[]`) | `true` | `true` | `4,910 B` | `455,846 B` | ~5 |
| `incident_report` | PASS | `9/9 PASS` (`[]`) | `true` | `true` | `4,912 B` | `455,659 B` | ~5 |
| `threat_intelligence` | PASS | `9/9 PASS` (`[]`) | `true` | `true` | `4,920 B` | `455,686 B` | ~5 |
| `ml_evaluation` | PASS | `9/9 PASS` (`[]`) | `true` | `true` | `4,908 B` | `455,683 B` | ~5 |

## 2. Branding, Developer Credit & Watermark Checks

- **JSON `powered_by` (exact on all 5/5):**  
  `Powered by Manjit Golconda · G. Andrew · T. Vinod Kumar · E. Manikanth Reddy`
- **CSV / HTTP `X-Intrusence-Powered-By` (ASCII-safe header, exact on all 5/5):**  
  `Powered by Manjit Golconda | G. Andrew | T. Vinod Kumar | E. Manikanth Reddy`
- **PDF Format Header:** All `5/5` exports verified valid PDFs (`is_pdf: true`, ~`455 KB` each with embedded logo, cover page, typographic diagonal `30°` watermark, and every-page footer).

## 3. UI Verification (`/analytics-reports/reports`)

- Confirmed Generated Report History renders all generated reports (`#39–#50+`) with accurate **IST** timestamps (`26 Dec 2026, 11:17:14 PM IST`), format badges (`PDF`, `CSV`, `JSON`), and actor (`admin`).
- Unauthenticated `GET /api/reports/generate?report_type=daily_summary&format=json` properly returns **`401 Unauthorized`**.
