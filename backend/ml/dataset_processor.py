"""
Official CIC-IDS2017 Dataset Processor (Phase 10).

Memory-efficient, chunked ingestion, inspection, cleaning, duplicate/conflict
analysis, SHA-256 fingerprinting, and plotting designed for 16 GB RAM.

Key guarantees:
  - Never modifies files in datasets/raw/.
  - Safely extracts any .zip archives into datasets/staging/ (zip-slip guarded).
  - Never blindly concatenates MachineLearningCSV and GeneratedLabelledFlows.
  - Handles Windows-1252 / Latin-1 encoding quirks (e.g., Web Attack \x96 dashes).
  - Keeps NaNs (incl. converted ±Inf) as float32 NaN in processed arrays so
    imputation is fit strictly on X_train in Phase 12 (zero data leakage).
  - Computes 16-byte blake2b row hashes for memory-efficient exact duplicate
    and conflicting-label group detection across all ~2.83M rows.
  - Preserves rare attack classes (Heartbleed, Web Attack-SQL Injection, Infiltration).

Usage:
    python -m backend.ml.dataset_processor
"""

from __future__ import annotations

import csv
import gc
import hashlib
import json
import logging
import os
import re
import sys
import time
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import psutil

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

RAW_DIR = ROOT_DIR / "datasets" / "raw"
STAGING_DIR = ROOT_DIR / "datasets" / "staging"
PROCESSED_DIR = ROOT_DIR / "datasets" / "processed"
SPLITS_DIR = ROOT_DIR / "datasets" / "splits"
REPORTS_DIR = ROOT_DIR / "reports" / "dataset"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
)
logger = logging.getLogger("intrusence.dataset")

EXPECTED_PERIODS = [
    ("monday", "Monday Working Hours"),
    ("tuesday", "Tuesday Working Hours"),
    ("wednesday", "Wednesday Working Hours"),
    ("thursday-workinghours-morning-webattacks", "Thursday Morning Web Attacks"),
    ("thursday-workinghours-afternoon-infilteration", "Thursday Afternoon Infiltration"),
    ("friday-workinghours-morning", "Friday Morning"),
    ("friday-workinghours-afternoon-portscan", "Friday Afternoon Port Scan"),
    ("friday-workinghours-afternoon-ddos", "Friday Afternoon DDoS"),
]

# Columns where negative values are physically invalid (note: Init_Win_bytes_* can be -1 in CICFlowMeter)
NON_NEGATIVE_PREFIXES = (
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of",
    "Fwd Packet Length",
    "Bwd Packet Length",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT",
    "Fwd IAT",
    "Bwd IAT",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Active ",
    "Idle ",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
)

COLUMN_ALIASES = {
    "Minimum Packet Length": "Min Packet Length",
    "Maximum Packet Length": "Max Packet Length",
}

CHUNK_SIZE = 100_000


def sha256_file(path: Path, buf_size: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(buf_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def safe_extract_zip(zip_path: Path, dest_dir: Path) -> list[Path]:
    """Extract ZIP archive into dest_dir with zip-slip path traversal protection."""
    extracted: list[Path] = []
    dest_resolved = dest_dir.resolve()
    target_sub = dest_resolved / zip_path.stem
    target_sub.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.infolist():
            member_path = (target_sub / member.filename).resolve()
            if not str(member_path).startswith(str(dest_resolved)):
                raise ValueError(f"Unsafe ZIP path detected in {zip_path.name}: {member.filename}")
        zf.extractall(target_sub)
        for member in zf.infolist():
            if not member.is_dir():
                extracted.append(target_sub / member.filename)
    logger.info("Extracted %d files from %s -> %s", len(extracted), zip_path.name, target_sub)
    return extracted


def normalize_columns(raw_cols: list[str]) -> tuple[list[str], list[str]]:
    """Strip whitespace, apply aliases, and disambiguate duplicate header names."""
    seen: dict[str, int] = {}
    out: list[str] = []
    duplicates_renamed: list[str] = []
    for raw in raw_cols:
        name = str(raw).replace("\ufeff", "").strip()
        name = COLUMN_ALIASES.get(name, name)
        if name in seen:
            count = seen[name]
            new_name = f"{name}.{count}"
            seen[name] = count + 1
            duplicates_renamed.append(f"{name} -> {new_name}")
            out.append(new_name)
        else:
            seen[name] = 1
            out.append(name)
    return out, duplicates_renamed


def normalize_label(raw: Any) -> str:
    """Normalise encoding/dash variations cleanly without merging distinct classes."""
    if raw is None or (isinstance(raw, float) and np.isnan(raw)):
        return ""
    s = str(raw).strip()
    if not s:
        return ""
    # Replace Windows-1252 en-dash, unicode dashes, replacement chars inside Web Attack labels
    s = s.replace("\x96", "-").replace("\u2013", "-").replace("\u2014", "-").replace("\ufffd", "-")
    s = re.sub(r"\s*-\s*", "-", s)
    s = re.sub(r"\s+", " ", s)
    low = s.lower()

    mapping = {
        "benign": "BENIGN",
        "ftp-patator": "FTP-Patator",
        "ssh-patator": "SSH-Patator",
        "dos hulk": "DoS Hulk",
        "dos goldeneye": "DoS GoldenEye",
        "dos slowloris": "DoS Slowloris",
        "dos slowhttptest": "DoS SlowHTTPTest",
        "heartbleed": "Heartbleed",
        "web attack-brute force": "Web Attack-Brute Force",
        "web attack brute force": "Web Attack-Brute Force",
        "web attack-xss": "Web Attack-XSS",
        "web attack xss": "Web Attack-XSS",
        "web attack-sql injection": "Web Attack-SQL Injection",
        "web attack sql injection": "Web Attack-SQL Injection",
        "infiltration": "Infiltration",
        "bot": "Bot",
        "portscan": "PortScan",
        "ddos": "DDoS",
    }
    if low in mapping:
        return mapping[low]
    # Handle subtle double-space / hyphen variants like "Web Attack  Brute Force"
    if "web attack" in low:
        if "brute" in low:
            return "Web Attack-Brute Force"
        if "xss" in low:
            return "Web Attack-XSS"
        if "sql" in low:
            return "Web Attack-SQL Injection"
    return s


def discover_dataset_files() -> tuple[list[Path], list[str], dict[str, Any]]:
    """Discover CSV/ZIP files in datasets/raw/, choosing MachineLearningCSV as primary."""
    STAGING_DIR.mkdir(parents=True, exist_ok=True)
    all_zips = sorted(RAW_DIR.rglob("*.zip"))
    extracted_notes: list[str] = []
    for z in all_zips:
        extracted_notes.append(f"Found archive: {z.relative_to(ROOT_DIR)}")
        safe_extract_zip(z, STAGING_DIR)

    raw_csvs = sorted(p for p in RAW_DIR.rglob("*.csv") if p.is_file())
    staged_csvs = sorted(p for p in STAGING_DIR.rglob("*.csv") if p.is_file())
    candidates = raw_csvs + staged_csvs

    ml_csvs = [p for p in candidates if "machinelearning" in str(p).lower() or "iscx.csv" in p.name.lower()]
    glf_csvs = [p for p in candidates if "generatedlabelled" in str(p).lower()]

    selection_info = {
        "raw_csv_count": len(raw_csvs),
        "staged_csv_count": len(staged_csvs),
        "zip_archive_count": len(all_zips),
        "has_machine_learning_csv": len(ml_csvs) > 0,
        "has_generated_labelled_flows": len(glf_csvs) > 0,
        "primary_source": "MachineLearningCSV" if ml_csvs else "all_csvs",
        "supplementary_glf_files": [str(p.relative_to(ROOT_DIR)) for p in glf_csvs],
        "notes": extracted_notes,
    }

    if ml_csvs:
        primary = sorted({p.resolve(): p for p in ml_csvs}.values(), key=lambda p: p.name.lower())
    else:
        primary = sorted({p.resolve(): p for p in candidates}.values(), key=lambda p: p.name.lower())

    if not primary:
        raise FileNotFoundError(f"No CSV files found in {RAW_DIR} (or extracted to {STAGING_DIR}).")

    # Sort deterministically in weekday chronological order
    order_keys = [k for k, _ in EXPECTED_PERIODS]

    def sort_key(p: Path) -> tuple[int, str]:
        low = p.name.lower()
        for idx, k in enumerate(order_keys):
            if k in low:
                return (idx, low)
        return (99, low)

    primary = sorted(primary, key=sort_key)
    return primary, [str(p.relative_to(ROOT_DIR)) for p in primary], selection_info


def verify_capture_periods(csv_files: list[Path]) -> list[dict[str, Any]]:
    checks = []
    lower_names = [p.name.lower() for p in csv_files]
    for key, label in EXPECTED_PERIODS:
        matched = [csv_files[i].name for i, nm in enumerate(lower_names) if key in nm]
        checks.append({"period": label, "expected_key": key, "present": len(matched) > 0, "matched_files": matched})
    return checks


def hash_feature_rows_fast(arr_f32: np.ndarray) -> list[bytes]:
    """Compute 16-byte blake2b digest of each float32 row (normalising -0.0 -> +0.0 and NaN -> fixed bit pattern)."""
    # Replace -0.0 with +0.0 and NaN with a unique sentinel so identical rows hash identically
    buf = np.array(arr_f32, dtype=np.float32, copy=True)
    buf[buf == 0.0] = 0.0
    nan_mask = np.isnan(buf)
    if np.any(nan_mask):
        # View as uint32 to canonicalize all NaN payloads to a single quiet NaN
        u32 = buf.view(np.uint32)
        u32[nan_mask] = np.uint32(0x7FC00000)
    mv = memoryview(np.ascontiguousarray(buf)).cast("B")
    stride = buf.shape[1] * 4
    hashes = []
    for i in range(buf.shape[0]):
        start = i * stride
        hashes.append(hashlib.blake2b(mv[start : start + stride], digest_size=16).digest())
    return hashes


def make_plots(
    class_rows: list[dict[str, Any]],
    col_stats: dict[str, dict[str, Any]],
    out_dir: Path,
) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update({
        "figure.facecolor": "#0B0F17",
        "axes.facecolor": "#111827",
        "axes.edgecolor": "#374151",
        "axes.labelcolor": "#E5E7EB",
        "text.color": "#F3F4F6",
        "xtick.color": "#9CA3AF",
        "ytick.color": "#9CA3AF",
        "grid.color": "#1F2937",
        "font.size": 9,
    })

    # 1. Class distribution (raw vs cleaned, log scale)
    sorted_rows = sorted(class_rows, key=lambda r: r["raw_count"])
    labels = [r["label"] for r in sorted_rows]
    raw_counts = [r["raw_count"] for r in sorted_rows]
    clean_counts = [r["cleaned_count"] for r in sorted_rows]
    y = np.arange(len(labels))
    h = 0.38

    fig, ax = plt.subplots(figsize=(11, 7.2), dpi=180)
    b1 = ax.barh(y + h / 2, raw_counts, height=h, color="#E50914", alpha=0.88, label="Raw records")
    b2 = ax.barh(y - h / 2, clean_counts, height=h, color="#3B82F6", alpha=0.9, label="Cleaned (deduplicated)")
    ax.set_xscale("log")
    ax.set_yticks(y)
    ax.set_yticklabels(labels)
    ax.set_xlabel("Record Count (log scale)")
    ax.set_title("CIC-IDS2017 Class Distribution — Raw vs Cleaned", fontsize=13, fontweight="bold", pad=12)
    ax.grid(axis="x", linestyle="--", alpha=0.5)
    ax.legend(loc="lower right", frameon=True, facecolor="#1F2937", edgecolor="#374151")
    for bar, val in zip(b1, raw_counts):
        ax.text(val * 1.12, bar.get_y() + bar.get_height() / 2, f"{val:,}", va="center", fontsize=7.5, color="#FCA5A5")
    for bar, val in zip(b2, clean_counts):
        ax.text(val * 1.12, bar.get_y() + bar.get_height() / 2, f"{val:,}", va="center", fontsize=7.5, color="#93C5FD")
    ax.set_xlim(left=0.8, right=max(raw_counts) * 5.0)
    fig.tight_layout()
    fig.savefig(out_dir / "class_distribution.png", dpi=180)
    plt.close(fig)

    # 2. Missing / Infinite / Negative values chart
    issue_cols = []
    for col, st in col_stats.items():
        nan_c = st["raw_nan"]
        inf_c = st["raw_pos_inf"] + st["raw_neg_inf"]
        neg_c = st["negative_count"] if col.startswith(NON_NEGATIVE_PREFIXES) else 0
        if nan_c > 0 or inf_c > 0 or neg_c > 0:
            issue_cols.append((col, nan_c, inf_c, neg_c, nan_c + inf_c + neg_c))
    issue_cols.sort(key=lambda x: x[4], reverse=True)
    issue_cols = issue_cols[:25]

    fig, ax = plt.subplots(figsize=(11, max(4.5, 0.35 * max(len(issue_cols), 4) + 1.5)), dpi=180)
    if issue_cols:
        cnames = [x[0] for x in reversed(issue_cols)]
        nans = np.array([x[1] for x in reversed(issue_cols)], dtype=float)
        infs = np.array([x[2] for x in reversed(issue_cols)], dtype=float)
        negs = np.array([x[3] for x in reversed(issue_cols)], dtype=float)
        yy = np.arange(len(cnames))
        ax.barh(yy, nans, color="#F59E0B", label="NaN / Missing")
        ax.barh(yy, infs, left=nans, color="#EF4444", label="Infinite (±Inf)")
        ax.barh(yy, negs, left=nans + infs, color="#8B5CF6", label="Unexpected Negative")
        ax.set_yticks(yy)
        ax.set_yticklabels(cnames)
        ax.set_xscale("symlog", linthresh=10)
        ax.set_xlabel("Affected Row Count (symlog scale)")
        ax.set_title("CIC-IDS2017 Data Quality Issues by Column (Top 25)", fontsize=13, fontweight="bold", pad=12)
        ax.grid(axis="x", linestyle="--", alpha=0.5)
        ax.legend(loc="lower right", frameon=True, facecolor="#1F2937", edgecolor="#374151")
    else:
        ax.text(0.5, 0.5, "No NaN, Infinite, or unexpected negative values detected.", ha="center", va="center", fontsize=12)
        ax.set_axis_off()
    fig.tight_layout()
    fig.savefig(out_dir / "missing_values.png", dpi=180)
    plt.close(fig)


def main() -> int:
    t_start = time.perf_counter()
    for d in (STAGING_DIR, PROCESSED_DIR, SPLITS_DIR, REPORTS_DIR):
        d.mkdir(parents=True, exist_ok=True)

    csv_files, rel_files, selection_info = discover_dataset_files()
    period_checks = verify_capture_periods(csv_files)
    logger.info("Discovered %d primary CIC-IDS2017 CSV file(s).", len(csv_files))

    # ── Pass 0: Inventory + SHA-256 + Header verification ──
    inventory_files: list[dict[str, Any]] = []
    total_bytes = 0
    canonical_features: list[str] | None = None
    header_duplicates_notes: list[str] = []

    for idx, fpath in enumerate(csv_files):
        sz = fpath.stat().st_size
        total_bytes += sz
        logger.info("Hashing [%d/%d] %s (%.2f MB)...", idx + 1, len(csv_files), fpath.name, sz / (1024 * 1024))
        digest = sha256_file(fpath)
        with open(fpath, "r", encoding="latin1", errors="replace", newline="") as fh:
            first_line = fh.readline()
        raw_cols = next(csv.reader([first_line]))
        norm_cols, dup_notes = normalize_columns(raw_cols)
        if dup_notes and not header_duplicates_notes:
            header_duplicates_notes = dup_notes
        if "Label" not in norm_cols:
            raise ValueError(f"{fpath.name} missing 'Label' column after normalisation!")
        feat_cols = [c for c in norm_cols if c != "Label"]
        if canonical_features is None:
            canonical_features = feat_cols
        elif feat_cols != canonical_features:
            raise ValueError(f"Column mismatch in {fpath.name}: expected {len(canonical_features)} features, got {len(feat_cols)}")

        inventory_files.append({
            "day_index": idx,
            "filename": fpath.name,
            "relative_path": str(fpath.relative_to(ROOT_DIR)),
            "size_bytes": sz,
            "size_mb": round(sz / (1024 * 1024), 2),
            "sha256": digest,
            "raw_column_count": len(raw_cols),
            "feature_count": len(feat_cols),
            "duplicate_headers_renamed": dup_notes,
        })

    assert canonical_features is not None
    n_features = len(canonical_features)
    logger.info("All %d files share %d normalized feature columns (renamed duplicates: %s).",
                len(csv_files), n_features, header_duplicates_notes)

    # ── Pass 1: Full chunked scan — stats, hashing, dedup & conflict detection ──
    col_stats: dict[str, dict[str, Any]] = {
        c: {
            "raw_nan": 0,
            "raw_pos_inf": 0,
            "raw_neg_inf": 0,
            "non_numeric_coerced": 0,
            "negative_count": 0,
            "min": float("inf"),
            "max": float("-inf"),
            "zero_count": 0,
            "finite_count": 0,
            "non_int_count": 0,
            "outside_01_count": 0,
            "sum": 0.0,
            "sum_sq": 0.0,
            "distinct_sample": set(),  # track up to 10 unique values to identify binary/constant cols
            "more_than_10_unique": False,
        }
        for c in canonical_features
    }

    raw_class_counts: Counter[str] = Counter()
    class_files: dict[str, set[str]] = defaultdict(set)
    file_summaries: list[dict[str, Any]] = []
    missing_label_rows = 0
    all_nan_rows = 0
    total_raw_rows = 0

    # Hash -> label_id (or -1 if conflicting across 2+ labels!)
    seen_hash_label: dict[bytes, str] = {}
    conflicting_hashes: set[bytes] = set()
    exact_duplicate_rows = 0
    exact_dup_by_class: Counter[str] = Counter()

    # Pass 1 counts raw stats and records unique non-conflicting hash->label;
    # Pass 1 writes cleaned chunks directly to a temporary binary file to avoid holding 2.83M rows in RAM!
    tmp_X_path = PROCESSED_DIR / "_tmp_X.bin"
    tmp_y_path = PROCESSED_DIR / "_tmp_y.jsonl"
    tmp_day_path = PROCESSED_DIR / "_tmp_day.bin"
    tmp_hash_list: list[bytes] = []  # only for kept-first unique rows (~40 MB total for ~2.5M rows)
    kept_pass1 = 0
    kept_labels_pass1: list[str] = []

    if tmp_X_path.exists():
        tmp_X_path.unlink()
    if tmp_day_path.exists():
        tmp_day_path.unlink()
    if tmp_y_path.exists():
        tmp_y_path.unlink()

    with open(tmp_X_path, "wb") as fx, open(tmp_day_path, "wb") as fd:
        for day_idx, fpath in enumerate(csv_files):
            f_rows = 0
            f_benign = 0
            f_malicious = 0
            f_nan = 0
            f_inf = 0
            f_dup = 0
            f_bad_label = 0
            f_t0 = time.perf_counter()
            logger.info("Pass 1 [%d/%d] Processing %s...", day_idx + 1, len(csv_files), fpath.name)

            # Read with header=None after skipping first row so duplicate column names are handled cleanly
            with open(fpath, "r", encoding="latin1", errors="replace", newline="") as fh:
                hdr = next(csv.reader([fh.readline()]))
            norm_cols, _ = normalize_columns(hdr)
            label_col_idx = norm_cols.index("Label")
            feat_names = [c for c in norm_cols if c != "Label"]

            reader = pd.read_csv(
                fpath,
                chunksize=CHUNK_SIZE,
                header=0,
                names=norm_cols,
                encoding="latin1",
                encoding_errors="replace",
                low_memory=False,
            )

            for chunk_idx, chunk in enumerate(reader):
                nrows = len(chunk)
                if nrows == 0:
                    continue
                total_raw_rows += nrows
                f_rows += nrows

                labels_raw = chunk["Label"].to_numpy()
                norm_labels = [normalize_label(v) for v in labels_raw]

                # Convert features to numeric float64 matrix for exact quality counting
                X_df = chunk[canonical_features]
                X_mat = np.empty((nrows, n_features), dtype=np.float64)
                for j, col in enumerate(canonical_features):
                    s = X_df[col]
                    pre_na = int(s.isna().sum())
                    if s.dtype == object or str(s.dtype) == "string" or str(s.dtype) == "str":
                        num = pd.to_numeric(s, errors="coerce")
                        coerced_na = int(num.isna().sum()) - pre_na
                        col_stats[col]["non_numeric_coerced"] += max(0, coerced_na)
                        arr = num.to_numpy(dtype=np.float64, na_value=np.nan, copy=True)
                    else:
                        arr = s.to_numpy(dtype=np.float64, na_value=np.nan, copy=True)

                    is_pos_inf = np.isposinf(arr)
                    is_neg_inf = np.isneginf(arr)
                    n_pinf = int(is_pos_inf.sum())
                    n_ninf = int(is_neg_inf.sum())
                    col_stats[col]["raw_nan"] += pre_na
                    col_stats[col]["raw_pos_inf"] += n_pinf
                    col_stats[col]["raw_neg_inf"] += n_ninf
                    f_nan += pre_na
                    f_inf += n_pinf + n_ninf

                    arr[is_pos_inf | is_neg_inf] = np.nan
                    fin_mask = np.isfinite(arr)
                    fin_vals = arr[fin_mask]
                    if fin_vals.size > 0:
                        st = col_stats[col]
                        st["finite_count"] += int(fin_vals.size)
                        st["negative_count"] += int((fin_vals < 0).sum())
                        st["zero_count"] += int((fin_vals == 0).sum())
                        st["non_int_count"] += int((np.floor(fin_vals) != fin_vals).sum())
                        st["outside_01_count"] += int(((fin_vals != 0) & (fin_vals != 1)).sum())
                        vmin = float(fin_vals.min())
                        vmax = float(fin_vals.max())
                        if vmin < st["min"]:
                            st["min"] = vmin
                        if vmax > st["max"]:
                            st["max"] = vmax
                        st["sum"] += float(fin_vals.sum())
                        st["sum_sq"] += float(np.square(np.clip(fin_vals, -1e15, 1e15)).sum())
                        if not st["more_than_10_unique"]:
                            u = np.unique(fin_vals)
                            if len(u) > 10:
                                st["more_than_10_unique"] = True
                            else:
                                for uv in u:
                                    st["distinct_sample"].add(float(uv))
                                if len(st["distinct_sample"]) > 10:
                                    st["more_than_10_unique"] = True
                    X_mat[:, j] = arr

                # Track class stats and filter empty-label / all-NaN rows
                X_f32 = X_mat.astype(np.float32)
                del X_mat
                all_nan_mask = np.isnan(X_f32).all(axis=1)

                row_hashes = hash_feature_rows_fast(X_f32)
                keep_indices: list[int] = []

                for i in range(nrows):
                    lbl = norm_labels[i]
                    if not lbl:
                        missing_label_rows += 1
                        f_bad_label += 1
                        continue
                    if all_nan_mask[i]:
                        all_nan_rows += 1
                        continue

                    raw_class_counts[lbl] += 1
                    class_files[lbl].add(fpath.name)
                    if lbl == "BENIGN":
                        f_benign += 1
                    else:
                        f_malicious += 1

                    h = row_hashes[i]
                    prev = seen_hash_label.get(h)
                    if prev is None:
                        seen_hash_label[h] = lbl
                        keep_indices.append(i)
                        tmp_hash_list.append(h)
                        kept_labels_pass1.append(lbl)
                    elif prev == lbl:
                        exact_duplicate_rows += 1
                        exact_dup_by_class[lbl] += 1
                        f_dup += 1
                    else:
                        # Conflicting label for identical feature vector!
                        conflicting_hashes.add(h)

                if keep_indices:
                    idx_arr = np.asarray(keep_indices, dtype=np.int64)
                    fx.write(X_f32[idx_arr].tobytes())
                    fd.write(np.full(len(keep_indices), day_idx, dtype=np.int8).tobytes())
                    kept_pass1 += len(keep_indices)

                del chunk, X_df, X_f32, row_hashes

            gc.collect()
            dt = round(time.perf_counter() - f_t0, 1)
            vm = psutil.virtual_memory()
            logger.info(
                "  Done %s: rows=%d, benign=%d, mal=%d, dup=%d, nan=%d, inf=%d (%.1fs | RAM avail %.2f GB)",
                fpath.name, f_rows, f_benign, f_malicious, f_dup, f_nan, f_inf, dt, vm.available / 1e9,
            )
            file_summaries.append({
                "day_index": day_idx,
                "filename": fpath.name,
                "total_rows": f_rows,
                "benign_rows": f_benign,
                "malicious_rows": f_malicious,
                "missing_label_rows": f_bad_label,
                "raw_nan_cells": f_nan,
                "raw_inf_cells": f_inf,
                "exact_duplicates_removed": f_dup,
                "processing_seconds": dt,
            })

    # ── Pass 2: Handle conflicting-label hashes cleanly (preserve ultra-rare classes!) ──
    conflict_rows_total = len(conflicting_hashes)
    conflict_by_class: Counter[str] = Counter()
    kept_mask = np.ones(kept_pass1, dtype=bool)

    if conflicting_hashes:
        # Count how many rows of each class would be affected
        for i, h in enumerate(tmp_hash_list):
            if h in conflicting_hashes:
                conflict_by_class[kept_labels_pass1[i]] += 1
        logger.info("Conflicting-label unique feature groups found: %d | first-kept class breakdown: %s",
                    conflict_rows_total, dict(conflict_by_class))
        # Drop ambiguous conflicting-label rows ONLY for classes with ample support (>50 rows)
        # Preserve ultra-rare classes with audit documentation.
        protected_rare = {lbl for lbl, cnt in raw_class_counts.items() if cnt <= 50}
        dropped_conflicts = 0
        for i, h in enumerate(tmp_hash_list):
            if h in conflicting_hashes and kept_labels_pass1[i] not in protected_rare:
                kept_mask[i] = False
                dropped_conflicts += 1
        logger.info("Removed %d ambiguous conflicting-label rows (protected rare classes: %s).",
                    dropped_conflicts, sorted(protected_rare))
    else:
        dropped_conflicts = 0

    n_clean = int(kept_mask.sum())
    del tmp_hash_list, seen_hash_label
    gc.collect()

    # Build label encoder mapping sorted deterministically
    unique_labels = sorted({kept_labels_pass1[i] for i in range(kept_pass1) if kept_mask[i]})
    label_to_id = {lbl: i for i, lbl in enumerate(unique_labels)}

    # Stream tmp_X.bin -> final cicids2017_X.npy, cicids2017_y.npy, cicids2017_day.npy
    logger.info("Writing final cleaned numpy arrays (%d rows x %d float32 features)...", n_clean, n_features)
    final_X_path = PROCESSED_DIR / "cicids2017_X.npy"
    final_y_path = PROCESSED_DIR / "cicids2017_y.npy"
    final_day_path = PROCESSED_DIR / "cicids2017_day.npy"

    mm_src = np.memmap(tmp_X_path, dtype=np.float32, mode="r", shape=(kept_pass1, n_features))
    mm_day = np.memmap(tmp_day_path, dtype=np.int8, mode="r", shape=(kept_pass1,))
    X_out = np.lib.format.open_memmap(final_X_path, mode="w+", dtype=np.float32, shape=(n_clean, n_features))
    y_out = np.empty(n_clean, dtype=np.int16)
    day_out = np.empty(n_clean, dtype=np.int8)

    write_pos = 0
    step = 100_000
    for start in range(0, kept_pass1, step):
        end = min(start + step, kept_pass1)
        mask_slice = kept_mask[start:end]
        cnt = int(mask_slice.sum())
        if cnt > 0:
            X_out[write_pos : write_pos + cnt] = mm_src[start:end][mask_slice]
            day_out[write_pos : write_pos + cnt] = mm_day[start:end][mask_slice]
            for offset, rel_i in enumerate(np.flatnonzero(mask_slice)):
                y_out[write_pos + offset] = label_to_id[kept_labels_pass1[start + int(rel_i)]]
            write_pos += cnt

    X_out.flush()
    del X_out, mm_src, mm_day
    gc.collect()
    np.save(final_y_path, y_out)
    np.save(final_day_path, day_out)

    # Remove temp files
    tmp_X_path.unlink(missing_ok=True)
    tmp_day_path.unlink(missing_ok=True)

    cleaned_class_counts = Counter(unique_labels[int(v)] for v in y_out)

    # Finalise column statistics JSON
    final_col_stats: dict[str, dict[str, Any]] = {}
    constant_cols: list[str] = []
    binary_cols: list[str] = []
    negative_cols: list[dict[str, Any]] = []
    for col in canonical_features:
        st = col_stats[col]
        fc = max(st["finite_count"], 1)
        mean = st["sum"] / fc
        var = max(0.0, (st["sum_sq"] / fc) - (mean * mean))
        std = float(np.sqrt(var))
        is_const = (not st["more_than_10_unique"]) and len(st["distinct_sample"]) <= 1
        is_binary = (not st["more_than_10_unique"]) and st["outside_01_count"] == 0 and len(st["distinct_sample"]) == 2
        if is_const:
            constant_cols.append(col)
        if is_binary:
            binary_cols.append(col)
        if st["negative_count"] > 0 and col.startswith(NON_NEGATIVE_PREFIXES):
            negative_cols.append({"column": col, "negative_count": st["negative_count"], "min": st["min"]})
        final_col_stats[col] = {
            "raw_nan": st["raw_nan"],
            "raw_pos_inf": st["raw_pos_inf"],
            "raw_neg_inf": st["raw_neg_inf"],
            "non_numeric_coerced": st["non_numeric_coerced"],
            "negative_count": st["negative_count"],
            "zero_count": st["zero_count"],
            "finite_count": st["finite_count"],
            "min": None if st["finite_count"] == 0 else round(st["min"], 6),
            "max": None if st["finite_count"] == 0 else round(st["max"], 6),
            "mean": None if st["finite_count"] == 0 else round(mean, 6),
            "std": None if st["finite_count"] == 0 else round(std, 6),
            "is_integer": st["non_int_count"] == 0,
            "is_binary_01": is_binary,
            "is_constant": is_const,
            "unique_values_if_small": sorted(st["distinct_sample"]) if not st["more_than_10_unique"] else None,
        }

    (PROCESSED_DIR / "cicids2017_feature_cols.json").write_text(
        json.dumps({"features": canonical_features, "column_stats": final_col_stats}, indent=2),
        encoding="utf-8",
    )
    (PROCESSED_DIR / "label_names.json").write_text(
        json.dumps({"labels": unique_labels, "label_to_id": label_to_id}, indent=2),
        encoding="utf-8",
    )

    # ── Compute class distribution table ──
    raw_valid_total = sum(raw_class_counts.values())
    class_rows: list[dict[str, Any]] = []
    for lbl in sorted(raw_class_counts.keys(), key=lambda k: raw_class_counts[k], reverse=True):
        rc = raw_class_counts[lbl]
        cc = cleaned_class_counts.get(lbl, 0)
        class_rows.append({
            "label": lbl,
            "raw_count": rc,
            "raw_pct": round(100.0 * rc / max(raw_valid_total, 1), 5),
            "cleaned_count": cc,
            "cleaned_pct": round(100.0 * cc / max(n_clean, 1), 5),
            "exact_duplicates_removed": exact_dup_by_class.get(lbl, 0),
            "conflict_group_hits": conflict_by_class.get(lbl, 0),
            "capture_files": "; ".join(sorted(class_files[lbl])),
        })

    # ── Save ALL Phase 10 reports ──
    # 1. dataset_inventory.json
    inventory = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "selection_info": selection_info,
        "file_count": len(inventory_files),
        "total_size_bytes": total_bytes,
        "total_size_mb": round(total_bytes / (1024 * 1024), 2),
        "capture_periods": period_checks,
        "all_expected_periods_present": all(c["present"] for c in period_checks),
        "files": inventory_files,
    }
    (REPORTS_DIR / "dataset_inventory.json").write_text(json.dumps(inventory, indent=2), encoding="utf-8")

    # 2. dataset_summary.csv
    pd.DataFrame(file_summaries + [{
        "day_index": -1,
        "filename": "TOTAL",
        "total_rows": total_raw_rows,
        "benign_rows": raw_class_counts.get("BENIGN", 0),
        "malicious_rows": raw_valid_total - raw_class_counts.get("BENIGN", 0),
        "missing_label_rows": missing_label_rows,
        "raw_nan_cells": sum(s["raw_nan"] for s in final_col_stats.values()),
        "raw_inf_cells": sum(s["raw_pos_inf"] + s["raw_neg_inf"] for s in final_col_stats.values()),
        "exact_duplicates_removed": exact_duplicate_rows,
        "processing_seconds": round(time.perf_counter() - t_start, 1),
    }]).to_csv(REPORTS_DIR / "dataset_summary.csv", index=False)

    # 3. class_distribution.csv
    pd.DataFrame(class_rows).to_csv(REPORTS_DIR / "class_distribution.csv", index=False)

    # 4. dataset_manifest.json
    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset_name": "CIC-IDS2017",
        "primary_source": selection_info["primary_source"],
        "raw_files_sha256": {f["filename"]: f["sha256"] for f in inventory_files},
        "total_raw_rows": total_raw_rows,
        "total_valid_labelled_rows": raw_valid_total,
        "total_cleaned_rows": n_clean,
        "n_features": n_features,
        "n_classes": len(unique_labels),
        "classes": unique_labels,
        "exact_duplicates_removed": exact_duplicate_rows,
        "conflicting_hash_groups": conflict_rows_total,
        "conflicting_rows_removed": dropped_conflicts,
        "missing_label_rows_removed": missing_label_rows,
        "all_nan_rows_removed": all_nan_rows,
        "processed_artifacts": {
            "cicids2017_X.npy": {"path": "datasets/processed/cicids2017_X.npy", "sha256": sha256_file(final_X_path), "size_mb": round(final_X_path.stat().st_size / 1e6, 2)},
            "cicids2017_y.npy": {"path": "datasets/processed/cicids2017_y.npy", "sha256": sha256_file(final_y_path), "size_mb": round(final_y_path.stat().st_size / 1e6, 2)},
            "cicids2017_day.npy": {"path": "datasets/processed/cicids2017_day.npy", "sha256": sha256_file(final_day_path), "size_mb": round(final_day_path.stat().st_size / 1e6, 2)},
        },
    }
    (REPORTS_DIR / "dataset_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    # 5. data_quality_report.md
    benign_raw = raw_class_counts.get("BENIGN", 0)
    mal_raw = raw_valid_total - benign_raw
    benign_cln = cleaned_class_counts.get("BENIGN", 0)
    mal_cln = n_clean - benign_cln
    total_nan_cells = sum(s["raw_nan"] for s in final_col_stats.values())
    total_inf_cells = sum(s["raw_pos_inf"] + s["raw_neg_inf"] for s in final_col_stats.values())

    nan_inf_lines = [
        f"| `{c}` | {s['raw_nan']:,} | {s['raw_pos_inf']:,} | {s['raw_neg_inf']:,} | {s['non_numeric_coerced']:,} |"
        for c, s in final_col_stats.items()
        if s["raw_nan"] or s["raw_pos_inf"] or s["raw_neg_inf"] or s["non_numeric_coerced"]
    ]
    neg_lines = [
        f"| `{x['column']}` | {x['negative_count']:,} | {x['min']} |"
        for x in negative_cols
    ]

    dq_md = f"""# CIC-IDS2017 Data Quality Report (Phase 10)

**Generated**: {manifest['generated_at']}  
**Primary Source**: `{selection_info['primary_source']}` ({len(inventory_files)} files, {inventory['total_size_mb']} MB)  
**All 8 Expected Capture Periods Present**: `{inventory['all_expected_periods_present']}`

## 1. High-Level Metrics
| Metric | Raw | Cleaned (Post-Dedup) |
|---|---|---|
| Total rows | {total_raw_rows:,} | {n_clean:,} |
| Benign rows | {benign_raw:,} ({100*benign_raw/max(raw_valid_total,1):.2f}%) | {benign_cln:,} ({100*benign_cln/max(n_clean,1):.2f}%) |
| Malicious rows | {mal_raw:,} ({100*mal_raw/max(raw_valid_total,1):.2f}%) | {mal_cln:,} ({100*mal_cln/max(n_clean,1):.2f}%) |
| Feature columns | {n_features} | {n_features} |
| Attack + Benign classes | {len(raw_class_counts)} | {len(unique_labels)} |
| Missing/empty label rows | {missing_label_rows:,} | 0 |
| Total NaN cells | {total_nan_cells:,} | Kept as `float32 NaN` for train-only imputation |
| Total ±Inf cells | {total_inf_cells:,} | Converted to `float32 NaN` for train-only imputation |
| Exact duplicate rows | {exact_duplicate_rows:,} | 0 |
| Conflicting-label feature groups | {conflict_rows_total:,} | {dropped_conflicts:,} removed (rare classes protected) |

## 2. Duplicate Header Disambiguation
Renamed during ingestion: `{header_duplicates_notes}`

## 3. Constant (Zero-Variance) Columns ({len(constant_cols)})
{chr(10).join(f"- `{c}` (unique={final_col_stats[c]['unique_values_if_small']})" for c in constant_cols) or "- None"}

## 4. Strictly Binary `{{0, 1}}` Columns ({len(binary_cols)})
{chr(10).join(f"- `{c}`" for c in binary_cols) or "- None"}

## 5. Missing, Infinite, and Non-Numeric Values
| Column | Raw NaN | +Inf | -Inf | Non-Numeric Coerced |
|---|---:|---:|---:|---:|
{chr(10).join(nan_inf_lines) if nan_inf_lines else "| None | 0 | 0 | 0 | 0 |"}

## 6. Unexpected Negative Values in Non-Negative Columns
| Column | Negative Count | Minimum |
|---|---:|---:|
{chr(10).join(neg_lines) if neg_lines else "| None | 0 | — |"}

## 7. Memory Requirements
- Raw CSV size on disk: **{inventory['total_size_mb']} MB**
- Cleaned `float32` feature matrix (`cicids2017_X.npy`): **{manifest['processed_artifacts']['cicids2017_X.npy']['size_mb']} MB** (memory-mappable, vs ~{manifest['processed_artifacts']['cicids2017_X.npy']['size_mb']*2:.0f} MB in `float64`)
- Processing completed in **{round(time.perf_counter() - t_start, 1)} s**
"""
    (REPORTS_DIR / "data_quality_report.md").write_text(dq_md, encoding="utf-8")

    # 6. dataset_cleaning_report.md
    cls_md_rows = [
        f"| {r['label']} | {r['raw_count']:,} | {r['raw_pct']:.4f}% | {r['cleaned_count']:,} | {r['cleaned_pct']:.4f}% | {r['exact_duplicates_removed']:,} | {r['conflict_group_hits']:,} |"
        for r in class_rows
    ]
    cl_md = f"""# CIC-IDS2017 Dataset Cleaning & Audit Trail (Phase 10)

**Generated**: {manifest['generated_at']}  
**Raw Files Modified**: **NO** (original files in `datasets/raw/` preserved untouched; SHA-256 checksums recorded in `dataset_inventory.json` and `dataset_manifest.json`).

## Cleaning Steps Applied
1. **Encoding & Header Normalisation**: Loaded CSVs with `latin1` encoding (`errors="replace"`), stripped UTF-8 BOM and leading/trailing whitespace, applied column aliases (`Minimum/Maximum Packet Length`), and disambiguated duplicate `Fwd Header Length` to `Fwd Header Length.1`.
2. **Label Normalisation**: Normalised Windows-1252 `\\x96` en-dash, Unicode dashes, and whitespace variations into canonical labels without merging distinct attack classes.
3. **Infinity & Missing Handling**: Converted `{total_inf_cells:,}` `±Inf` cells to `NaN` and kept `{total_nan_cells + total_inf_cells:,}` `NaN` cells in `float32` `cicids2017_X.npy` so median imputation is fit strictly on `X_train` in Phase 12 (zero leakage).
4. **Invalid Row Removal**: Removed `{missing_label_rows:,}` empty-label rows and `{all_nan_rows:,}` all-NaN rows.
5. **Exact Duplicate Removal**: Used 16-byte `blake2b` digests over canonicalised `float32` feature vectors to keep the first occurrence of every exact feature vector, removing `{exact_duplicate_rows:,}` exact duplicate rows so duplicates cannot leak across train/val/test splits.
6. **Conflicting-Label Analysis**: Found `{conflict_rows_total:,}` unique feature vectors associated with multiple labels; removed `{dropped_conflicts:,}` ambiguous conflicting rows from well-populated classes while protecting ultra-rare classes (≤ 50 raw samples).

## Class Distribution Before & After Cleaning
| Class | Raw Count | Raw % | Cleaned Count | Cleaned % | Exact Dups Removed | Conflict Hits |
|---|---:|---:|---:|---:|---:|---:|
{chr(10).join(cls_md_rows)}

## Rare-Class Preservation Verification
- `Heartbleed`: raw={raw_class_counts.get('Heartbleed', 0)}, cleaned={cleaned_class_counts.get('Heartbleed', 0)}
- `Web Attack-SQL Injection`: raw={raw_class_counts.get('Web Attack-SQL Injection', 0)}, cleaned={cleaned_class_counts.get('Web Attack-SQL Injection', 0)}
- `Infiltration`: raw={raw_class_counts.get('Infiltration', 0)}, cleaned={cleaned_class_counts.get('Infiltration', 0)}
- `Web Attack-XSS`: raw={raw_class_counts.get('Web Attack-XSS', 0)}, cleaned={cleaned_class_counts.get('Web Attack-XSS', 0)}
"""
    (REPORTS_DIR / "dataset_cleaning_report.md").write_text(cl_md, encoding="utf-8")

    # 7. Plots
    logger.info("Generating dataset quality plots...")
    make_plots(class_rows, final_col_stats, REPORTS_DIR)

    logger.info(
        "Phase 10 COMPLETE in %.1fs | raw=%d | cleaned=%d | dups=%d | conflicts=%d | classes=%d | constant_cols=%d | binary_cols=%d",
        time.perf_counter() - t_start, total_raw_rows, n_clean, exact_duplicate_rows,
        conflict_rows_total, len(unique_labels), len(constant_cols), len(binary_cols),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
