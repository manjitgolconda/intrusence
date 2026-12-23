# CIC-IDS2017 Data Quality Report (Phase 10)

**Generated**: 2026-12-23T10:24:39.894070+00:00  
**Primary Source**: `MachineLearningCSV` (8 files, 843.66 MB)  
**All 8 Expected Capture Periods Present**: `True`

## 1. High-Level Metrics
| Metric | Raw | Cleaned (Post-Dedup) |
|---|---|---|
| Total rows | 2,830,743 | 2,498,105 |
| Benign rows | 2,273,097 (80.30%) | 2,072,961 (82.98%) |
| Malicious rows | 557,646 (19.70%) | 425,144 (17.02%) |
| Feature columns | 78 | 78 |
| Attack + Benign classes | 15 | 15 |
| Missing/empty label rows | 0 | 0 |
| Total NaN cells | 1,358 | Kept as `float32 NaN` for train-only imputation |
| Total ±Inf cells | 4,376 | Converted to `float32 NaN` for train-only imputation |
| Exact duplicate rows | 326,340 | 0 |
| Conflicting-label feature groups | 719 | 719 removed (rare classes protected) |

## 2. Duplicate Header Disambiguation
Renamed during ingestion: `['Fwd Header Length -> Fwd Header Length.1']`

## 3. Constant (Zero-Variance) Columns (8)
- `Bwd PSH Flags` (unique=[0.0])
- `Bwd URG Flags` (unique=[0.0])
- `Fwd Avg Bytes/Bulk` (unique=[0.0])
- `Fwd Avg Packets/Bulk` (unique=[0.0])
- `Fwd Avg Bulk Rate` (unique=[0.0])
- `Bwd Avg Bytes/Bulk` (unique=[0.0])
- `Bwd Avg Packets/Bulk` (unique=[0.0])
- `Bwd Avg Bulk Rate` (unique=[0.0])

## 4. Strictly Binary `{0, 1}` Columns (10)
- `Fwd PSH Flags`
- `Fwd URG Flags`
- `FIN Flag Count`
- `SYN Flag Count`
- `RST Flag Count`
- `PSH Flag Count`
- `ACK Flag Count`
- `URG Flag Count`
- `CWE Flag Count`
- `ECE Flag Count`

## 5. Missing, Infinite, and Non-Numeric Values
| Column | Raw NaN | +Inf | -Inf | Non-Numeric Coerced |
|---|---:|---:|---:|---:|
| `Flow Bytes/s` | 1,358 | 1,509 | 0 | 0 |
| `Flow Packets/s` | 0 | 2,867 | 0 | 0 |

## 6. Unexpected Negative Values in Non-Negative Columns
| Column | Negative Count | Minimum |
|---|---:|---:|
| `Flow Duration` | 115 | -13.0 |
| `Flow Bytes/s` | 85 | -261000000.0 |
| `Flow Packets/s` | 115 | -2000000.0 |
| `Flow IAT Mean` | 115 | -13.0 |
| `Flow IAT Max` | 115 | -13.0 |
| `Flow IAT Min` | 2,891 | -14.0 |
| `Fwd IAT Min` | 17 | -12.0 |
| `Fwd Header Length` | 35 | -32212234632.0 |
| `Bwd Header Length` | 22 | -1073741320.0 |
| `Fwd Header Length.1` | 35 | -32212234632.0 |
| `min_seg_size_forward` | 35 | -536870661.0 |

## 7. Memory Requirements
- Raw CSV size on disk: **843.66 MB**
- Cleaned `float32` feature matrix (`cicids2017_X.npy`): **779.41 MB** (memory-mappable, vs ~1559 MB in `float64`)
- Processing completed in **81.8 s**
