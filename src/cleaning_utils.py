"""
Reusable helper utilities for NetGuard AI dataset cleaning, profiling,
memory-efficient statistical analysis, and feature governance.
"""

from __future__ import annotations

import gc
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

import numpy as np
import pandas as pd


EXPECTED_RAW_FILES: Tuple[str, ...] = (
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
)

# Exact 17 feature groups required by the NetGuard AI feature-analysis taxonomy
FEATURE_GROUP_MAP: Dict[str, str] = {
    # 1. Flow identification and basic statistics
    "Destination Port": "Flow identification and basic statistics",
    "Flow Duration": "Flow identification and basic statistics",
    # 2. Forward and backward packet statistics
    "Total Fwd Packets": "Forward and backward packet statistics",
    "Total Backward Packets": "Forward and backward packet statistics",
    "Total Length of Fwd Packets": "Forward and backward packet statistics",
    "Total Length of Bwd Packets": "Forward and backward packet statistics",
    # 3. Forward packet-length statistics
    "Fwd Packet Length Max": "Forward packet-length statistics",
    "Fwd Packet Length Min": "Forward packet-length statistics",
    "Fwd Packet Length Mean": "Forward packet-length statistics",
    "Fwd Packet Length Std": "Forward packet-length statistics",
    # 4. Backward packet-length statistics
    "Bwd Packet Length Max": "Backward packet-length statistics",
    "Bwd Packet Length Min": "Backward packet-length statistics",
    "Bwd Packet Length Mean": "Backward packet-length statistics",
    "Bwd Packet Length Std": "Backward packet-length statistics",
    # 5. Flow rates
    "Flow Bytes/s": "Flow rates",
    "Flow Packets/s": "Flow rates",
    "Fwd Packets/s": "Flow rates",
    "Bwd Packets/s": "Flow rates",
    # 6. Flow inter-arrival time
    "Flow IAT Mean": "Flow inter-arrival time",
    "Flow IAT Std": "Flow inter-arrival time",
    "Flow IAT Max": "Flow inter-arrival time",
    "Flow IAT Min": "Flow inter-arrival time",
    # 7. Forward inter-arrival time
    "Fwd IAT Total": "Forward inter-arrival time",
    "Fwd IAT Mean": "Forward inter-arrival time",
    "Fwd IAT Std": "Forward inter-arrival time",
    "Fwd IAT Max": "Forward inter-arrival time",
    "Fwd IAT Min": "Forward inter-arrival time",
    # 8. Backward inter-arrival time
    "Bwd IAT Total": "Backward inter-arrival time",
    "Bwd IAT Mean": "Backward inter-arrival time",
    "Bwd IAT Std": "Backward inter-arrival time",
    "Bwd IAT Max": "Backward inter-arrival time",
    "Bwd IAT Min": "Backward inter-arrival time",
    # 9. Header and directional packet behavior
    "Fwd PSH Flags": "Header and directional packet behavior",
    "Bwd PSH Flags": "Header and directional packet behavior",
    "Fwd URG Flags": "Header and directional packet behavior",
    "Bwd URG Flags": "Header and directional packet behavior",
    "Fwd Header Length": "Header and directional packet behavior",
    "Fwd Header Length.1": "Header and directional packet behavior",
    "Bwd Header Length": "Header and directional packet behavior",
    # 10. Packet-length statistics
    "Min Packet Length": "Packet-length statistics",
    "Max Packet Length": "Packet-length statistics",
    "Packet Length Mean": "Packet-length statistics",
    "Packet Length Std": "Packet-length statistics",
    "Packet Length Variance": "Packet-length statistics",
    # 11. TCP flag counts
    "FIN Flag Count": "TCP flag counts",
    "SYN Flag Count": "TCP flag counts",
    "RST Flag Count": "TCP flag counts",
    "PSH Flag Count": "TCP flag counts",
    "ACK Flag Count": "TCP flag counts",
    "URG Flag Count": "TCP flag counts",
    "CWE Flag Count": "TCP flag counts",
    "ECE Flag Count": "TCP flag counts",
    # 12. Ratios and average sizes
    "Down/Up Ratio": "Ratios and average sizes",
    "Average Packet Size": "Ratios and average sizes",
    "Avg Fwd Segment Size": "Ratios and average sizes",
    "Avg Bwd Segment Size": "Ratios and average sizes",
    # 13. Bulk statistics
    "Fwd Avg Bytes/Bulk": "Bulk statistics",
    "Fwd Avg Packets/Bulk": "Bulk statistics",
    "Fwd Avg Bulk Rate": "Bulk statistics",
    "Bwd Avg Bytes/Bulk": "Bulk statistics",
    "Bwd Avg Packets/Bulk": "Bulk statistics",
    "Bwd Avg Bulk Rate": "Bulk statistics",
    # 14. Subflow statistics
    "Subflow Fwd Packets": "Subflow statistics",
    "Subflow Fwd Bytes": "Subflow statistics",
    "Subflow Bwd Packets": "Subflow statistics",
    "Subflow Bwd Bytes": "Subflow statistics",
    # 15. TCP window information
    "Init_Win_bytes_forward": "TCP window information",
    "Init_Win_bytes_backward": "TCP window information",
    # 16. Additional flow statistics
    "act_data_pkt_fwd": "Additional flow statistics",
    "min_seg_size_forward": "Additional flow statistics",
    # 17. Active and idle behavior
    "Active Mean": "Active and idle behavior",
    "Active Std": "Active and idle behavior",
    "Active Max": "Active and idle behavior",
    "Active Min": "Active and idle behavior",
    "Idle Mean": "Active and idle behavior",
    "Idle Std": "Active and idle behavior",
    "Idle Max": "Active and idle behavior",
    "Idle Min": "Active and idle behavior",
}


def resolve_project_root(start_path: Optional[Path] = None) -> Path:
    """Resolve the NetGuard-AI root directory from cwd or a notebook path."""
    current = (start_path or Path.cwd()).resolve()
    for candidate in [current, *current.parents]:
        if (candidate / "dataset" / "raw").exists() or (candidate / "data" / "raw").exists():
            return candidate
    raise FileNotFoundError(
        f"Could not locate project root containing 'dataset/raw' starting from {current}"
    )


def downcast_integers_lossless(df: pd.DataFrame) -> pd.DataFrame:
    """Losslessly downcast integer columns to the smallest signed int dtype."""
    int_cols = df.select_dtypes(include=["int64", "int32", "int16"]).columns
    for col in int_cols:
        col_min = df[col].min()
        col_max = df[col].max()
        if col_min >= np.iinfo(np.int8).min and col_max <= np.iinfo(np.int8).max:
            df[col] = df[col].astype(np.int8)
        elif col_min >= np.iinfo(np.int16).min and col_max <= np.iinfo(np.int16).max:
            df[col] = df[col].astype(np.int16)
        elif col_min >= np.iinfo(np.int32).min and col_max <= np.iinfo(np.int32).max:
            df[col] = df[col].astype(np.int32)
    return df


def read_csv_safely(file_path: Path) -> Tuple[pd.DataFrame, str]:
    """Read a CSV with low_memory=False and fallback encoding if UTF-8 fails."""
    for enc in ("utf-8", "latin1", "cp1252"):
        try:
            df = pd.read_csv(file_path, low_memory=False, encoding=enc)
            return df, enc
        except UnicodeDecodeError:
            continue
    raise UnicodeDecodeError(
        "utf-8/latin1/cp1252", b"", 0, 1, f"Unable to decode {file_path.name}"
    )


def load_and_merge_raw_csvs(
    raw_dir: Path,
    expected_files: Iterable[str] = EXPECTED_RAW_FILES,
) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """
    Detect all CSVs in raw_dir, validate expected files, compare schemas,
    downcast integers losslessly per file, and merge with Source_File provenance.
    """
    csv_files = sorted(raw_dir.glob("*.csv"))
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found in {raw_dir}")

    detected_names = {p.name for p in csv_files}
    expected_set = set(expected_files)
    missing_expected = sorted(expected_set - detected_names)
    extra_files = sorted(detected_names - expected_set)
    if missing_expected:
        print(f"WARNING: Missing expected files: {missing_expected}")
    if extra_files:
        print(f"INFO: Additional CSV files detected (included safely): {extra_files}")

    # First pass: inspect headers across all files before merging
    file_records: List[Dict[str, object]] = []
    frames: List[pd.DataFrame] = []

    reference_raw_cols: Optional[List[str]] = None
    reference_trimmed_cols: Optional[List[str]] = None

    for idx, csv_path in enumerate(csv_files):
        df_part, encoding_used = read_csv_safely(csv_path)
        raw_cols = list(df_part.columns)
        trimmed_cols = [c.strip() for c in raw_cols]

        if idx == 0:
            reference_raw_cols = raw_cols
            reference_trimmed_cols = trimmed_cols

        missing_vs_ref = sorted(set(reference_trimmed_cols) - set(trimmed_cols))
        extra_vs_ref = sorted(set(trimmed_cols) - set(reference_trimmed_cols))
        exact_raw_match = raw_cols == reference_raw_cols
        exact_trimmed_match = trimmed_cols == reference_trimmed_cols

        # Losslessly downcast integers per chunk to keep merged RAM under ~850 MB
        df_part = downcast_integers_lossless(df_part)
        df_part["Source_File"] = csv_path.name

        mem_mb = df_part.memory_usage(deep=True).sum() / (1024 ** 2)
        file_records.append(
            {
                "file_name": csv_path.name,
                "file_size_mb": round(csv_path.stat().st_size / (1024 ** 2), 2),
                "encoding_used": encoding_used,
                "row_count": len(df_part),
                "raw_column_count": len(raw_cols),
                "trimmed_column_count": len(trimmed_cols),
                "raw_schema_matches_first": exact_raw_match,
                "trimmed_schema_matches_first": exact_trimmed_match,
                "missing_columns_vs_first": ", ".join(missing_vs_ref) if missing_vs_ref else "None",
                "extra_columns_vs_first": ", ".join(extra_vs_ref) if extra_vs_ref else "None",
                "in_memory_mb": round(mem_mb, 2),
            }
        )
        frames.append(df_part)

    # Align columns cleanly (pd.concat handles union safely if an extra CSV has differing columns)
    combined_df = pd.concat(frames, ignore_index=True)
    del frames
    gc.collect()

    # Re-run lossless integer downcasting across combined frame (in case chunk ranges differed)
    combined_df = downcast_integers_lossless(combined_df)
    combined_df["Source_File"] = combined_df["Source_File"].astype("category")

    file_summary_df = pd.DataFrame(file_records)
    return combined_df, file_summary_df


def normalize_column_names(df: pd.DataFrame) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """
    Strip leading/trailing whitespace from column names, detect and safely
    disambiguate any post-trim duplicate names, and return an audit DataFrame.
    """
    raw_cols = list(df.columns)
    seen: Dict[str, int] = {}
    new_cols: List[str] = []
    audit_rows: List[Dict[str, object]] = []

    for orig in raw_cols:
        stripped = orig.strip()
        had_ws = orig != stripped
        conflict = stripped in seen
        if conflict:
            seen[stripped] += 1
            final_name = f"{stripped}_dup{seen[stripped]}"
            action = f"Trimmed whitespace and renamed duplicate to '{final_name}'"
        else:
            seen[stripped] = 0
            final_name = stripped
            action = "Trimmed leading/trailing whitespace" if had_ws else "Kept unchanged"

        new_cols.append(final_name)
        audit_rows.append(
            {
                "original_name": orig,
                "original_repr": repr(orig),
                "normalized_name": final_name,
                "had_leading_or_trailing_whitespace": had_ws,
                "name_conflict_after_trim": conflict,
                "action_taken": action,
            }
        )

    df.columns = new_cols
    audit_df = pd.DataFrame(audit_rows)
    return df, audit_df


def stratified_representative_sample(
    df: pd.DataFrame,
    label_col: str = "Label",
    target_n: int = 100_000,
    min_per_class: int = 50,
    random_state: int = 42,
) -> pd.DataFrame:
    """
    Draw a stratified representative sample across all classes without dropping
    rare attack categories (classes with <= min_per_class rows are kept in full).
    """
    if len(df) <= target_n:
        return df.copy()

    rng = np.random.default_rng(random_state)
    counts = df[label_col].value_counts(dropna=False)
    sampled_indices: List[np.ndarray] = []

    # Keep all rows of rare classes first, then allocate remaining budget proportionally
    rare_classes = counts[counts <= min_per_class].index
    major_classes = counts[counts > min_per_class].index

    for cls in rare_classes:
        mask = df[label_col].isna() if pd.isna(cls) else (df[label_col] == cls)
        idx = df.index[mask].to_numpy()
        sampled_indices.append(idx)

    used = sum(len(x) for x in sampled_indices)
    remaining_budget = max(target_n - used, len(major_classes) * min_per_class)
    major_total = int(counts.loc[major_classes].sum())

    for cls in major_classes:
        mask = df[label_col].isna() if pd.isna(cls) else (df[label_col] == cls)
        idx = df.index[mask].to_numpy()
        prop_n = int(round(remaining_budget * (len(idx) / major_total)))
        take_n = min(len(idx), max(min_per_class, prop_n))
        chosen = rng.choice(idx, size=take_n, replace=False)
        sampled_indices.append(chosen)

    all_idx = np.sort(np.concatenate(sampled_indices))
    return df.loc[all_idx].copy()


def compute_exact_pairwise_corr(
    df: pd.DataFrame, numeric_cols: List[str], chunk_size: int = 250_000
) -> pd.DataFrame:
    """
    Compute exact pairwise Pearson correlation across numeric columns without
    materializing a full dense float64 copy of the entire DataFrame in RAM.
    """
    n_cols = len(numeric_cols)
    sum_x = np.zeros(n_cols, dtype=np.float64)
    sum_xx = np.zeros(n_cols, dtype=np.float64)
    count_valid = np.zeros(n_cols, dtype=np.int64)

    # Track columns that contain any NaN/inf so pairwise complete observations match pandas .corr()
    has_missing = np.array(
        [not np.isfinite(df[c].to_numpy()).all() for c in numeric_cols], dtype=bool
    )

    n_rows = len(df)
    complete_idx = np.where(~has_missing)[0]
    incomplete_idx = np.where(has_missing)[0]

    # Fast exact vectorized accumulation for complete columns
    c_len = len(complete_idx)
    comp_sum = np.zeros(c_len, dtype=np.float64)
    comp_xtx = np.zeros((c_len, c_len), dtype=np.float64)
    complete_cols = [numeric_cols[i] for i in complete_idx]

    for start in range(0, n_rows, chunk_size):
        end = min(start + chunk_size, n_rows)
        block = df[complete_cols].iloc[start:end].to_numpy(dtype=np.float64)
        comp_sum += block.sum(axis=0)
        comp_xtx += block.T @ block

    # Convert sums to correlation for complete-complete block
    n_f = float(n_rows)
    comp_mean = comp_sum / n_f
    comp_cov = comp_xtx - n_f * np.outer(comp_mean, comp_mean)
    comp_var = np.diag(comp_cov).copy()
    comp_std = np.sqrt(np.maximum(comp_var, 0.0))

    corr_mat = np.full((n_cols, n_cols), np.nan, dtype=np.float64)
    with np.errstate(divide="ignore", invalid="ignore"):
        denom = np.outer(comp_std, comp_std)
        comp_corr = np.where(denom > 0, comp_cov / denom, np.nan)
    np.fill_diagonal(comp_corr, np.where(comp_std > 0, 1.0, np.nan))
    corr_mat[np.ix_(complete_idx, complete_idx)] = comp_corr

    # Exact pairwise complete-case correlation involving columns with NaNs
    for i in incomplete_idx:
        xi_raw = df[numeric_cols[i]].to_numpy(dtype=np.float64)
        valid_i = np.isfinite(xi_raw)
        for j in range(n_cols):
            if i == j:
                xi = xi_raw[valid_i]
                corr_mat[i, i] = 1.0 if len(xi) > 1 and np.std(xi) > 0 else np.nan
                continue
            if not np.isnan(corr_mat[i, j]):
                continue
            xj_raw = df[numeric_cols[j]].to_numpy(dtype=np.float64)
            mask = valid_i & np.isfinite(xj_raw)
            if mask.sum() < 2:
                val = np.nan
            else:
                xi = xi_raw[mask]
                xj = xj_raw[mask]
                xi_c = xi - xi.mean()
                xj_c = xj - xj.mean()
                denom_ij = np.sqrt(np.sum(xi_c ** 2) * np.sum(xj_c ** 2))
                val = float(np.sum(xi_c * xj_c) / denom_ij) if denom_ij > 0 else np.nan
            corr_mat[i, j] = val
            corr_mat[j, i] = val

    return pd.DataFrame(corr_mat, index=numeric_cols, columns=numeric_cols)


def clean_label_string(value: object) -> str:
    """
    Normalize label whitespace and repair CIC-IDS2017 UTF-8 replacement
    character corruption (U+FFFD) without merging distinct attack classes.
    """
    if pd.isna(value):
        return value
    text = str(value).strip()
    # Replace U+FFFD replacement char (often surrounded by spaces in Web Attack labels)
    if "\ufffd" in text:
        text = text.replace("\ufffd", "-")
    # Collapse repeated spaces around separator cleanly
    while "  " in text:
        text = text.replace("  ", " ")
    return text.strip()


def write_csv_chunked(
    df: pd.DataFrame, output_path: Path, chunk_size: int = 250_000
) -> None:
    """Write a large DataFrame to CSV in chunks to keep memory usage low."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    n_rows = len(df)
    if n_rows == 0:
        df.to_csv(output_path, index=False)
        return
    for start in range(0, n_rows, chunk_size):
        end = min(start + chunk_size, n_rows)
        mode = "w" if start == 0 else "a"
        header = start == 0
        df.iloc[start:end].to_csv(output_path, index=False, mode=mode, header=header)
