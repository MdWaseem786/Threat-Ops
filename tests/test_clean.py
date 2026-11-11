import pytest
import numpy as np
import pandas as pd
from src.clean import fix_cic_labels, clean_cic_dataset

def test_fix_cic_labels():
    groupings = {
        "Web Attack - Brute Force": "Web Attack",
        "Web Attack - XSS": "Web Attack",
        "Web Attack - Sql Injection": "Web Attack"
    }
    series = pd.Series([
        "BENIGN",
        "Web Attack ï¿½ Brute Force",
        "Web Attack \ufffd XSS",
        "Web Attack - Sql Injection",
        "DoS Hulk",
        "  PortScan  "
    ])
    cleaned = fix_cic_labels(series, groupings)
    assert cleaned.iloc[0] == "BENIGN"
    assert cleaned.iloc[1] == "Web Attack"
    assert cleaned.iloc[2] == "Web Attack"
    assert cleaned.iloc[3] == "Web Attack"
    assert cleaned.iloc[4] == "DoS Hulk"
    assert cleaned.iloc[5] == "PortScan"

def test_clean_cic_dataset():
    df_raw = pd.DataFrame({
        " Destination Port ": [80, 80, 443, 80, 8080],
        " Flow Duration ": [100.0, np.inf, 250.0, 100.0, -np.inf],
        " Total Packets ": [10, 5, 20, 10, 12],
        " Constant_Col ": [1, 1, 1, 1, 1],
        " Fwd Header Length.1 ": [20, 20, 20, 20, 20],
        " Label ": ["BENIGN", "BENIGN", "DoS Hulk", "BENIGN", "PortScan"]
    })
    
    cfg = {
        "datasets": {
            "cic_ids2017": {
                "label_column": "Label",
                "binary_label_column": "is_attack",
                "identifier_columns": ["Destination Port"],
                "columns_to_drop": ["Fwd Header Length.1"],
                "label_groupings": {},
                "benign_label": "BENIGN"
            }
        }
    }
    
    cleaned_df, side_table, stats = clean_cic_dataset(df_raw, cfg)
    
    # Assertions
    # 1. Whitespace stripped from column names
    assert "Destination Port" in side_table.columns
    assert "Flow Duration" in cleaned_df.columns
    # 2. Inf/NaN rows dropped (rows 1 and 4 have inf/-inf)
    # 3. Duplicate dropped (row 3 is duplicate of row 0)
    # Remaining valid rows: row 0 and row 2
    assert len(cleaned_df) == 2
    # 4. Constant column dropped
    assert "Constant_Col" not in cleaned_df.columns
    # 5. Explicit redundant column dropped
    assert "Fwd Header Length.1" not in cleaned_df.columns
    # 6. row_id present
    assert "row_id" in cleaned_df.columns
    assert "row_id" in side_table.columns
    # 7. is_attack binary target correct
    assert cleaned_df.loc[cleaned_df["Label"] == "BENIGN", "is_attack"].values[0] == 0
    assert cleaned_df.loc[cleaned_df["Label"] == "DoS Hulk", "is_attack"].values[0] == 1

