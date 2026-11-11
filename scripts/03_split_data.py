import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pandas as pd
from src.config import load_config
from src.split import split_cic_dataset, split_unsw_train_val

def main():
    cfg = load_config()
    processed_dir = Path(cfg["paths"]["processed_dir"])
    
    # 1. CIC-IDS2017
    print("--- Splitting CIC-IDS2017 (70/15/15 Stratified, Seed 42) ---")
    cic_cleaned_path = cfg["datasets"]["cic_ids2017"]["processed_parquet"]
    df_cic = pd.read_parquet(cic_cleaned_path)
    
    label_col = cfg["datasets"]["cic_ids2017"]["label_column"]
    train_df, val_df, test_df = split_cic_dataset(
        df_cic,
        target_col=label_col,
        train_ratio=0.70,
        val_ratio=0.15,
        test_ratio=0.15,
        seed=cfg.get("seed", 42)
    )
    
    train_path = processed_dir / "cic_train.parquet"
    val_path = processed_dir / "cic_val.parquet"
    test_path = processed_dir / "cic_test.parquet"
    
    train_df.to_parquet(train_path, index=False)
    val_df.to_parquet(val_path, index=False)
    test_df.to_parquet(test_path, index=False)
    
    print(f"CIC Splits saved:")
    print(f"  Train: {train_df.shape[0]:,d} rows ({train_df.shape[0]/len(df_cic)*100:.1f}%) -> {train_path}")
    print(f"  Val:   {val_df.shape[0]:,d} rows ({val_df.shape[0]/len(df_cic)*100:.1f}%) -> {val_path}")
    print(f"  Test:  {test_df.shape[0]:,d} rows ({test_df.shape[0]/len(df_cic)*100:.1f}%) -> {test_path}")
    
    print("\nClass distribution verification across splits (top 5 classes):")
    for cls in df_cic[label_col].value_counts().head(5).index:
        tr_c = (train_df[label_col] == cls).sum()
        val_c = (val_df[label_col] == cls).sum()
        te_c = (test_df[label_col] == cls).sum()
        print(f"  - {cls:<15}: Train={tr_c:>8,d} ({tr_c/len(train_df)*100:>5.2f}%), Val={val_c:>7,d} ({val_c/len(val_df)*100:>5.2f}%), Test={te_c:>7,d} ({te_c/len(test_df)*100:>5.2f}%)")

    # 2. UNSW-NB15 Train/Val Split (from official train file)
    print("\n--- Splitting UNSW-NB15 (Train/Val from official train file, Seed 42) ---")
    unsw_tr_clean_path = cfg["datasets"]["unsw_nb15"]["processed_train_parquet"]
    df_unsw_tr = pd.read_parquet(unsw_tr_clean_path)
    
    unsw_train_split, unsw_val_split = split_unsw_train_val(
        df_unsw_tr,
        target_col="attack_cat",
        val_ratio=0.15,
        seed=cfg.get("seed", 42)
    )
    
    unsw_train_out = processed_dir / "unsw_train_split.parquet"
    unsw_val_out = processed_dir / "unsw_val_split.parquet"
    unsw_train_split.to_parquet(unsw_train_out, index=False)
    unsw_val_split.to_parquet(unsw_val_out, index=False)
    print(f"UNSW Splits saved:")
    print(f"  Train: {unsw_train_split.shape[0]:,d} rows -> {unsw_train_out}")
    print(f"  Val:   {unsw_val_split.shape[0]:,d} rows -> {unsw_val_out}")

if __name__ == "__main__":
    main()

