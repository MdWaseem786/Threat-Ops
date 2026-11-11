import os
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pandas as pd
from src.config import load_config
from src.load_data import load_cic_raw_to_interim, load_unsw_raw_to_interim
from src.clean import clean_cic_dataset, clean_unsw_dataset

def generate_cic_data_report(stats: dict, output_path: str):
    rare_threshold = 50
    lines = [
        "# ThreatOps Data Cleaning & Preparation Report",
        "",
        "## 1. CIC-IDS2017 Dataset",
        f"- **Initial Raw Shape:** {stats['initial_shape'][0]:,d} rows, {stats['initial_shape'][1]} columns",
        f"- **Final Cleaned Shape:** {stats['final_shape'][0]:,d} rows, {stats['final_shape'][1]} columns",
        f"- **NaN / Inf Rows Dropped:** {stats['nan_rows_dropped']:,d}",
        f"- **Duplicate Rows Dropped:** {stats['duplicate_rows_dropped']:,d}",
        f"- **Constant Columns Dropped:** {stats['constant_cols_dropped']}",
        f"- **Duplicate/Redundant Columns Dropped:** {stats['explicit_cols_dropped']}",
        f"- **Identifier Columns Separated to Side Table:** {stats['identifier_cols']}",
        "",
        "### Class Distribution Before vs. After Cleaning & Grouping",
        "| Label | Raw Count | Cleaned Count | % of Cleaned | Evaluation Status |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    
    cleaned_counts = stats["cleaned_class_counts"]
    raw_counts = stats["initial_class_counts"]
    total_cleaned = stats["final_shape"][0]
    
    all_keys = set(cleaned_counts.keys()).union(set(raw_counts.keys()))
    for label in sorted(cleaned_counts.keys(), key=lambda k: cleaned_counts[k], reverse=True):
        count = cleaned_counts[label]
        pct = (count / total_cleaned) * 100
        raw_c = raw_counts.get(label, "-")
        status = "Too few to evaluate (<50)" if count < rare_threshold else "Evaluated"
        lines.append(f"| {label} | {raw_c if isinstance(raw_c, str) else f'{raw_c:,d}'} | {count:,d} | {pct:.2f}% | {status} |")
        
    lines.extend([
        "",
        "> [!NOTE]",
        "> Web Attack variants (Brute Force, XSS, Sql Injection) were normalized and merged into 'Web Attack'.",
        "> Infiltration and Heartbleed contain under 50 samples after deduplication and are marked as 'too few to evaluate' to avoid unrepresentative metrics.",
        "",
    ])
    
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"Data report written to {output_path}")

def main():
    cfg = load_config()
    
    # 1. CIC-IDS2017
    print("--- Cleaning CIC-IDS2017 ---")
    df_raw = load_cic_raw_to_interim(cfg)
    df_cleaned, side_table, stats = clean_cic_dataset(df_raw, cfg)
    
    processed_dir = Path(cfg["paths"]["processed_dir"])
    processed_dir.mkdir(parents=True, exist_ok=True)
    
    cleaned_parquet = cfg["datasets"]["cic_ids2017"]["processed_parquet"]
    side_parquet = cfg["datasets"]["cic_ids2017"]["side_table_parquet"]
    
    print(f"Saving cleaned CIC dataset to {cleaned_parquet}...")
    df_cleaned.to_parquet(cleaned_parquet, index=False)
    print(f"Saving CIC side table to {side_parquet}...")
    side_table.to_parquet(side_parquet, index=False)
    
    report_path = os.path.join(cfg["paths"]["reports_dir"], "data_report.md")
    generate_cic_data_report(stats, report_path)
    
    # Print concise summary
    print("\nCIC-IDS2017 Cleaning Summary:")
    print(f"  Raw: {stats['initial_shape'][0]:,d} rows -> Cleaned: {stats['final_shape'][0]:,d} rows")
    print(f"  Dropped: {stats['nan_rows_dropped']:,d} NaN/Inf rows, {stats['duplicate_rows_dropped']:,d} duplicates, {len(stats['constant_cols_dropped'])} constant cols")
    print(f"  Cleaned Class Counts:")
    for k, v in sorted(stats['cleaned_class_counts'].items(), key=lambda x: x[1], reverse=True):
        note = " [Too few to evaluate (<50)]" if v < 50 else ""
        print(f"    - {k:<25}: {v:>9,d} ({v/stats['final_shape'][0]*100:>5.2f}%){note}")

    # 2. UNSW-NB15
    print("\n--- Cleaning UNSW-NB15 (Interim Conversion) ---")
    df_unsw_tr, df_unsw_te = load_unsw_raw_to_interim(cfg)
    df_tr_clean, df_te_clean, unsw_side, unsw_stats = clean_unsw_dataset(df_unsw_tr, df_unsw_te, cfg)
    
    unsw_tr_out = cfg["datasets"]["unsw_nb15"]["processed_train_parquet"]
    unsw_te_out = cfg["datasets"]["unsw_nb15"]["processed_test_parquet"]
    df_tr_clean.to_parquet(unsw_tr_out, index=False)
    df_te_clean.to_parquet(unsw_te_out, index=False)
    print(f"Saved cleaned UNSW train ({df_tr_clean.shape}) & test ({df_te_clean.shape}) to {processed_dir}")

if __name__ == "__main__":
    main()

