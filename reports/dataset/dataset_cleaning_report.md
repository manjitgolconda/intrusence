# CIC-IDS2017 Dataset Cleaning & Audit Trail (Phase 10)

**Generated**: 2026-12-23T10:24:39.894070+00:00  
**Raw Files Modified**: **NO** (original files in `datasets/raw/` preserved untouched; SHA-256 checksums recorded in `dataset_inventory.json` and `dataset_manifest.json`).

## Cleaning Steps Applied
1. **Encoding & Header Normalisation**: Loaded CSVs with `latin1` encoding (`errors="replace"`), stripped UTF-8 BOM and leading/trailing whitespace, applied column aliases (`Minimum/Maximum Packet Length`), and disambiguated duplicate `Fwd Header Length` to `Fwd Header Length.1`.
2. **Label Normalisation**: Normalised Windows-1252 `\x96` en-dash, Unicode dashes, and whitespace variations into canonical labels without merging distinct attack classes.
3. **Infinity & Missing Handling**: Converted `4,376` `±Inf` cells to `NaN` and kept `5,734` `NaN` cells in `float32` `cicids2017_X.npy` so median imputation is fit strictly on `X_train` in Phase 12 (zero leakage).
4. **Invalid Row Removal**: Removed `0` empty-label rows and `0` all-NaN rows.
5. **Exact Duplicate Removal**: Used 16-byte `blake2b` digests over canonicalised `float32` feature vectors to keep the first occurrence of every exact feature vector, removing `326,340` exact duplicate rows so duplicates cannot leak across train/val/test splits.
6. **Conflicting-Label Analysis**: Found `719` unique feature vectors associated with multiple labels; removed `719` ambiguous conflicting rows from well-populated classes while protecting ultra-rare classes (≤ 50 raw samples).

## Class Distribution Before & After Cleaning
| Class | Raw Count | Raw % | Cleaned Count | Cleaned % | Exact Dups Removed | Conflict Hits |
|---|---:|---:|---:|---:|---:|---:|
| BENIGN | 2,273,097 | 80.3004% | 2,072,961 | 82.9813% | 199,396 | 631 |
| DoS Hulk | 231,073 | 8.1630% | 172,699 | 6.9132% | 53,877 | 87 |
| PortScan | 158,930 | 5.6144% | 90,255 | 3.6129% | 67,622 | 0 |
| DDoS | 128,027 | 4.5227% | 128,013 | 5.1244% | 8 | 0 |
| DoS GoldenEye | 10,293 | 0.3636% | 10,282 | 0.4116% | 11 | 0 |
| FTP-Patator | 7,938 | 0.2804% | 5,933 | 0.2375% | 2,005 | 0 |
| SSH-Patator | 5,897 | 0.2083% | 3,219 | 0.1289% | 2,678 | 0 |
| DoS Slowloris | 5,796 | 0.2047% | 5,372 | 0.2150% | 422 | 1 |
| DoS SlowHTTPTest | 5,499 | 0.1943% | 5,228 | 0.2093% | 271 | 0 |
| Bot | 1,966 | 0.0694% | 1,953 | 0.0782% | 13 | 0 |
| Web Attack-Brute Force | 1,507 | 0.0532% | 1,470 | 0.0588% | 37 | 0 |
| Web Attack-XSS | 652 | 0.0230% | 652 | 0.0261% | 0 | 0 |
| Infiltration | 36 | 0.0013% | 36 | 0.0014% | 0 | 0 |
| Web Attack-SQL Injection | 21 | 0.0007% | 21 | 0.0008% | 0 | 0 |
| Heartbleed | 11 | 0.0004% | 11 | 0.0004% | 0 | 0 |

## Rare-Class Preservation Verification
- `Heartbleed`: raw=11, cleaned=11
- `Web Attack-SQL Injection`: raw=21, cleaned=21
- `Infiltration`: raw=36, cleaned=36
- `Web Attack-XSS`: raw=652, cleaned=652
