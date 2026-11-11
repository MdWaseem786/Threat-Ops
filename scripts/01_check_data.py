import os
import sys
import glob
from pathlib import Path

# Ensure project root is in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pandas as pd
from src.config import load_config

def check_cic_data(raw_glob: str, encoding: str = "latin-1"):
    print("=" * 60)
    print("1. CIC-IDS2017 RAW DATA CHECK")
    print("=" * 60)
    files = sorted(glob.glob(raw_glob))
    print(f"Found {len(files)} CSV files in {raw_glob}:")
    
    total_rows = 0
    common_cols = None
    all_labels = {}
    
    for f in files:
        fname = Path(f).name
        df = pd.read_csv(f, encoding=encoding, low_memory=False)
        cols = [c.strip() for c in df.columns]
        df.columns = cols
        label_col = "Label" if "Label" in df.columns else None
        
        counts = df[label_col].value_counts().to_dict() if label_col else {}
        for k, v in counts.items():
            all_labels[k] = all_labels.get(k, 0) + v
            
        print(f"  - {fname}: {df.shape[0]:,d} rows, {df.shape[1]} cols")
        total_rows += df.shape[0]
        
        if common_cols is None:
            common_cols = set(cols)
        else:
            common_cols = common_cols.intersection(set(cols))
            
    print(f"\nTotal CIC-IDS2017 Raw Rows: {total_rows:,d}")
    print(f"Consistent Column Count Across Files: {len(common_cols)}")
    
    # Check for identifier columns
    has_ips = any("ip" in c.lower() for c in common_cols)
    has_timestamps = any("time" in c.lower() or "date" in c.lower() for c in common_cols)
    has_ports = any("port" in c.lower() for c in common_cols)
    print(f"Identifier Columns Check:")
    print(f"  - IP Addresses Present: {has_ips}")
    print(f"  - Timestamps Present: {has_timestamps}")
    print(f"  - Ports Present: {has_ports} (columns: {[c for c in common_cols if 'port' in c.lower()]})")
    
    print("\nCIC-IDS2017 Class Distribution:")
    for label, count in sorted(all_labels.items(), key=lambda x: x[1], reverse=True):
        print(f"  - {label!r:<35}: {count:>10,d} ({count / total_rows * 100:>6.2f}%)")

def check_unsw_data(train_file: str, test_file: str):
    print("\n" + "=" * 60)
    print("2. UNSW-NB15 RAW DATA CHECK & SPLIT VERIFICATION")
    print("=" * 60)
    
    df_train = pd.read_csv(train_file)
    df_test = pd.read_csv(test_file)
    
    print(f"User raw files found on disk:")
    print(f"  - '{train_file}': {df_train.shape[0]:,d} rows, {df_train.shape[1]} cols")
    print(f"  - '{test_file}':  {df_test.shape[0]:,d} rows, {df_test.shape[1]} cols")
    
    print("\nOfficial UNSW-NB15 Benchmark Spec:")
    print("  - Official Training Set: 175,341 rows")
    print("  - Official Testing Set:   82,332 rows")
    
    print("\nDiscrepancy Analysis:")
    if df_train.shape[0] == 82332 and df_test.shape[0] == 175341:
        print("  NOTICE: The file named 'unsw_train.csv' has 82,332 rows (matches official TEST set size).")
        print("          The file named 'unsw_test.csv' has 175,341 rows (matches official TRAIN set size).")
        print("  Per strict protocol: We report this without assuming or silently swapping.")
    else:
        print(f"  Row counts: train={df_train.shape[0]:,d}, test={df_test.shape[0]:,d}")
        
    print("\n'unsw_train.csv' (82,332 rows) attack_cat distribution:")
    for cat, count in df_train["attack_cat"].fillna("Normal").value_counts().items():
        print(f"  - {cat:<20}: {count:>8,d} ({count / len(df_train) * 100:>5.2f}%)")
    print(f"  Binary label: 0 (Normal) = {(df_train['label'] == 0).sum():,d}, 1 (Attack) = {(df_train['label'] == 1).sum():,d}")
    
    print("\n'unsw_test.csv' (175,341 rows) attack_cat distribution:")
    for cat, count in df_test["attack_cat"].fillna("Normal").value_counts().items():
        print(f"  - {cat:<20}: {count:>8,d} ({count / len(df_test) * 100:>5.2f}%)")
    print(f"  Binary label: 0 (Normal) = {(df_test['label'] == 0).sum():,d}, 1 (Attack) = {(df_test['label'] == 1).sum():,d}")

if __name__ == "__main__":
    cfg = load_config()
    check_cic_data(cfg["datasets"]["cic_ids2017"]["raw_glob"], cfg["datasets"]["cic_ids2017"]["encoding"])
    check_unsw_data(cfg["datasets"]["unsw_nb15"]["raw_train_file"], cfg["datasets"]["unsw_nb15"]["raw_test_file"])
