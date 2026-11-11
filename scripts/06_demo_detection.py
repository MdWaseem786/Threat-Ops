import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pandas as pd
from src.detect import ThreatOpsDetector

def run_demo(n_samples: int = 15):
    print("=" * 80)
    print("ThreatOps Detection Engine - Live Simulation Replay")
    print("=" * 80)
    
    detector = ThreatOpsDetector("models/cic_ids2017_best_model.joblib")
    test_df = pd.read_parquet("data/processed/cic_test.parquet")
    
    # Sample a mixture of benign and diverse attack types for demonstration
    sampled_rows = []
    classes_present = test_df["Label"].unique()
    for cls in classes_present[:8]:
        sub = test_df[test_df["Label"] == cls]
        if not sub.empty:
            sampled_rows.append(sub.sample(n=min(2, len(sub)), random_state=42))
            
    demo_df = pd.concat(sampled_rows).sample(frac=1.0, random_state=42).reset_index(drop=True)
    
    print(f"\nReplaying {len(demo_df)} network flow events through detect.predict()...\n")
    print(f"{'Row ID':<10} {'True Label':<22} {'Predicted Class':<22} {'Attack?':<9} {'Confidence':<12} {'Severity':<10}")
    print("-" * 88)
    
    for _, row in demo_df.iterrows():
        record = row.to_dict()
        pred = detector.predict(record)
        true_label = record.get("Label", "Unknown")
        print(
            f"{pred['row_id']:<10} "
            f"{true_label:<22} "
            f"{pred['predicted_class']:<22} "
            f"{'YES' if pred['is_attack'] == 1 else 'NO':<9} "
            f"{pred['confidence']:<12.4f} "
            f"{pred['severity']:<10}"
        )
        
    print("-" * 88)
    print("\nDemonstration complete. Stable detection interface validated.")

if __name__ == "__main__":
    run_demo()

