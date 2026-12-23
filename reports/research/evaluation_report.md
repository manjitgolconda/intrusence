# Intrusence Research Evaluation Report (Phase 15)

**Title**: Intrusence: Intelligent Network Security Monitoring and Intrusion Detection Platform  
**Generated**: 2026-12-23T10:49:38.188862+00:00  
**Model Version**: `v3.0-cicids2017`  
**Evaluation Split**: Untouched deduplicated test split (`N = 374,715` flows; zero exact-duplicate overlap across train/val/test).

## Summary of 7 Experiments
| Experiment | Metric | Measured Result | Binary FPR |
|---|---|---|---:|
| Exp 1 — Isolation Forest Only | F1 / ROC-AUC | `0.62522 / 0.81566` | 0.05545 |
| Exp 2 — Random Forest Only (Binary) | F1 / ROC-AUC | `0.99728 / 0.99997` | 0.00088 |
| Exp 2 — Random Forest Only (15-Class) | Acc / Macro-F1 / Wt-F1 | `0.99871 / 0.82969 / 0.99877` | 0.00088 |
| Exp 3 — Hybrid (IF OR RF) | Recall / F1 | `0.9989 / 0.87874` | 0.05632 |
| Exp 4 — Risk Prioritisation (Top 5%) | Crit Recall / Mal Recall | `0.41525 / 0.29379` | 0.05632 |
| Exp 5 — Correlation Aggregation | Alert Reduction % | `97.27% (1247 -> 34)` | — |
| Exp 6 — Unseen Attack Classes | Avg Hybrid Catch % | `31.56%` | — |
| Exp 7 — Throughput (Batch 32) | Flows/sec | `812.2` | — |

## Experiment 6 — Unseen Attack-Class (Leave-One-Class-Out)
| Held-Out Class | Test Samples | Blind RF Malicious % | Stage 1 IF Anomaly % | Hybrid Catch % | Top Blind RF Prediction |
|---|---:|---:|---:|---:|---|
| `Bot` | 293 | 0.0% | 2.05% | 2.05% | `BENIGN` |
| `PortScan` | 13,538 | 0.16% | 0.32% | 0.36% | `BENIGN` |
| `Web Attack-Brute Force` | 220 | 86.82% | 5.45% | 92.27% | `Web Attack-XSS` |

## Honest Assessment of Hybrid Architecture
- Random Forest alone achieves **99.87% multiclass accuracy**, **0.9988 weighted F1**, **0.8297 macro F1**, and **0.088% binary FPR** (`ROC-AUC = 0.99997`).
- Stage 1 Isolation Forest alone achieves **0.8157 ROC-AUC**, **0.6252 F1**, and **5.55% FPR** (trained strictly on benign flows without attack labels).
- Combining IF OR RF increases binary recall slightly from `0.99884` to **`0.99890`** (`fn=70` vs `fn=74`) and provides an **unclassified anomaly triage layer** (`17,242` flows), at the cost of a higher raw FPR (`5.63%`). Risk scoring (`>=25`/`>=50`) and alert correlation (`97.27%` alert reduction) are therefore critical to keep analyst fatigue low.

## Visualisations Generated (20 × PNG/SVG/PDF)
All 20 charts are stored inside `reports/research/graphs/` in `.png`, `.svg`, and `.pdf` formats.
