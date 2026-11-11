import glob
from pathlib import Path
from typing import Dict, Any, Tuple
import pandas as pd
import numpy as np

def load_cic_raw_to_interim(cfg: Dict[str, Any], force_reload: bool = False) -> pd.DataFrame:
    """Reads raw CIC-IDS2017 CSVs, converts to float32 interim Parquet, and reuses it."""
    cic_cfg = cfg["datasets"]["cic_ids2017"]
    interim_path = Path(cic_cfg["interim_parquet"])
    
    if interim_path.is_file() and not force_reload:
        print(f"Loading interim CIC-IDS2017 from {interim_path}...")
        return pd.read_parquet(interim_path)
    
    print("Reading raw CIC-IDS2017 CSV files and converting to interim Parquet...")
    files = sorted(glob.glob(cic_cfg["raw_glob"]))
    if not files:
        raise FileNotFoundError(f"No CSV files found matching {cic_cfg['raw_glob']}")
    
    dfs = []
    for f in files:
        df_chunk = pd.read_csv(f, encoding=cic_cfg.get("encoding", "latin-1"), low_memory=False)
        # Strip whitespace from column names immediately
        df_chunk.columns = [c.strip() for c in df_chunk.columns]
        dfs.append(df_chunk)
        
    df = pd.concat(dfs, ignore_index=True)
    
    # Cast float64 columns to float32 to conserve memory and disk
    for col in df.select_dtypes(include=["float64"]).columns:
        df[col] = df[col].astype(np.float32)
    for col in df.select_dtypes(include=["int64"]).columns:
        # Check if values fit in int32
        if df[col].min() >= np.iinfo(np.int32).min and df[col].max() <= np.iinfo(np.int32).max:
            df[col] = df[col].astype(np.int32)

    interim_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(interim_path, index=False)
    print(f"Saved interim CIC-IDS2017 parquet to {interim_path} (shape: {df.shape})")
    return df

def load_unsw_raw_to_interim(cfg: Dict[str, Any], force_reload: bool = False) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """Reads raw UNSW-NB15 train/test CSVs, converts to interim Parquet, and reuses them."""
    unsw_cfg = cfg["datasets"]["unsw_nb15"]
    train_interim = Path(unsw_cfg["interim_train_parquet"])
    test_interim = Path(unsw_cfg["interim_test_parquet"])
    
    if train_interim.is_file() and test_interim.is_file() and not force_reload:
        print(f"Loading interim UNSW-NB15 from {train_interim} and {test_interim}...")
        return pd.read_parquet(train_interim), pd.read_parquet(test_interim)
    
    print("Reading raw UNSW-NB15 CSV files and converting to interim Parquet...")
    df_train = pd.read_csv(unsw_cfg["raw_train_file"], encoding=unsw_cfg.get("encoding", "utf-8"))
    df_test = pd.read_csv(unsw_cfg["raw_test_file"], encoding=unsw_cfg.get("encoding", "utf-8"))
    
    for df in [df_train, df_test]:
        df.columns = [c.strip() for c in df.columns]
        for col in df.select_dtypes(include=["float64"]).columns:
            df[col] = df[col].astype(np.float32)
            
    train_interim.parent.mkdir(parents=True, exist_ok=True)
    df_train.to_parquet(train_interim, index=False)
    df_test.to_parquet(test_interim, index=False)
    print(f"Saved interim UNSW-NB15 to {train_interim} and {test_interim}")
    return df_train, df_test

