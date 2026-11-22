import os
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np
import pandas as pd
import lightgbm as lgb
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.metrics import roc_auc_score
from sklearn.preprocessing import StandardScaler

from src.config import load_config
from src.features import drop_correlated_features, get_feature_columns
from src.hardening.splitting import create_time_block_splits_cic

SEED = 42
BENIGN_CAP = 150_000
MIN_ROWS = 500
TARGET_FPRS = [0.001, 0.005, 0.01]
DOS_FAMILY = ["DDoS", "DoS GoldenEye", "DoS Hulk", "DoS Slowhttptest", "DoS slowloris"]
REPORT = "reports/hardening_results.md"
RESULTS_CSV = "reports/b05_unseen_results.csv"
HEADING = "## Stage B5: Unseen-Attack Test"


def remove_old_section(path, heading):
    """Idempotent reruns: drop an earlier section with this exact heading."""
    if not os.path.exists(path):
        return
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()
    start = text.find(heading)
    if start == -1:
        return
    nxt = text.find("\n## ", start + 1)
    text = text[:start].rstrip("\n") + ("\n\n" + text[nxt + 1:] if nxt != -1 else "") + "\n"
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def align_to_train(train_df, other_df, name, notes):
    """Same columns as the train block; a missing column is filled with the train mode and noted."""
    cols = list(train_df.columns)
    out = other_df.reindex(columns=cols)
    for c in [c for c in cols if c not in other_df.columns]:
        fill = train_df[c].mode().iloc[0]
        out[c] = fill
        notes.append(f"{name}: column '{c}' missing; filled with train-block mode {fill!r}")
    return out


def per_class_split(labels, seed):
    """0=train, 1=val, 2=test; 70/15/15 inside every class (works for tiny classes)."""
    rng = np.random.default_rng(seed)
    split = np.empty(len(labels), dtype=np.int8)
    for cls in np.unique(labels):
        idx = rng.permutation(np.where(labels == cls)[0])
        n = len(idx)
        n_tr, n_va = int(round(0.70 * n)), int(round(0.15 * n))
        split[idx[:n_tr]] = 0
        split[idx[n_tr:n_tr + n_va]] = 1
        split[idx[n_tr + n_va:]] = 2
    return split


def pick_threshold(val_benign_scores, target_fpr):
    """Smallest threshold whose benign FPR on the validation benign scores is <= target."""
    d = np.sort(val_benign_scores)[::-1]
    k = int(np.floor(target_fpr * len(d)))
    if k >= len(d):
        return float(d[-1])
    return float(np.nextafter(d[k], np.inf))   # flag only scores >= t, so at most k benign


def run_holdout(name, classes, X, labels, is_attack, split):
    held = np.isin(labels, classes)
    train_mask = (split == 0) & ~held
    benign_idx = np.where(train_mask & (is_attack == 0))[0]
    attack_idx = np.where(train_mask & (is_attack == 1))[0]
    rng = np.random.default_rng(SEED)
    chosen = rng.choice(benign_idx, size=min(BENIGN_CAP, len(benign_idx)), replace=False)
    idx = np.concatenate([chosen, attack_idx])
    rng.shuffle(idx)

    scaler = StandardScaler()
    X_tr = scaler.fit_transform(X[idx])
    clf = lgb.LGBMClassifier(
        n_estimators=100, learning_rate=0.1, num_leaves=63, max_depth=12,
        class_weight="balanced", random_state=SEED, n_jobs=-1, verbose=-1,
        deterministic=True, force_row_wise=True)
    clf.fit(X_tr, is_attack[idx])

    def score(mask):
        return clf.predict_proba(scaler.transform(X[mask]))[:, 1]

    val_benign = score((split == 1) & (is_attack == 0))
    test_benign = score((split == 2) & (is_attack == 0))
    test_known = score((split == 2) & (is_attack == 1) & ~held)
    held_scores = score(held)

    thresholds = {"default 0.5": 0.5}
    for t in TARGET_FPRS:
        thresholds[f"FPR<={t*100:g}%"] = pick_threshold(val_benign, t)

    auroc = float(roc_auc_score(
        np.r_[np.ones(len(held_scores)), np.zeros(len(test_benign))],
        np.r_[held_scores, test_benign]))

    row = {"holdout": name, "held_rows": int(held.sum()),
           "train_attack_rows": int(len(attack_idx)), "auroc": auroc}
    for label, t in thresholds.items():
        row[f"det@{label}"] = float((held_scores >= t).mean())
        row[f"known_recall@{label}"] = float((test_known >= t).mean())
        row[f"test_fpr@{label}"] = float((test_benign >= t).mean())
        row[f"thr@{label}"] = t
    return row


def make_figure(df, path):
    singles = df[~df["holdout"].str.startswith("FAMILY")]
    fam = df[df["holdout"].str.startswith("FAMILY")]
    d = pd.concat([singles, fam])
    x = np.arange(len(d))
    plt.figure(figsize=(max(8, 0.9 * len(d)), 5))
    plt.bar(x - 0.2, d["det@FPR<=0.1%"] * 100, 0.4, label="benign FPR <= 0.1%")
    plt.bar(x + 0.2, d["det@FPR<=1%"] * 100, 0.4, label="benign FPR <= 1%")
    plt.xticks(x, d["holdout"], rotation=45, ha="right")
    plt.ylabel("Held-out attack flows flagged (%)")
    plt.title("Unseen-attack detection (class absent from training)")
    plt.ylim(0, 105)
    plt.legend()
    plt.tight_layout()
    plt.savefig(path, dpi=150)
    plt.close()


def pct(x):
    return f"{x * 100:.1f}%"


def write_report(df, class_counts, skipped, n_before, n_after, notes):
    singles = df[~df["holdout"].str.startswith("FAMILY")]
    fam = df[df["holdout"].str.startswith("FAMILY")]
    m, md = singles["det@FPR<=0.1%"].mean(), singles["det@FPR<=0.1%"].median()
    low = singles.loc[singles["det@FPR<=0.1%"] < 0.5, "holdout"].tolist()
    L = ["", HEADING, "",
         "**Question:** if an attack class is absent from training, does the binary detector still flag it?", "",
         "### Method",
         "- Data: the three time-block CIC-IDS2017 blocks from B3 combined, then duplicate rows removed "
         f"({n_before:,} -> {n_after:,} rows, duplicates judged on the selected features plus label). "
         "A new per-class 70/15/15 split (seed 42) is used, so the splits differ from the v1 splits.",
         f"- For each hold-out the class is removed from train and validation; the training sample is "
         f"up to {BENIGN_CAP:,} benign rows plus all remaining attack rows; binary LightGBM "
         "(100 trees, 63 leaves, depth 12, class_weight balanced, seed 42, deterministic).",
         "- Thresholds come ONLY from validation benign scores (benign FPR <= 0.1%, 0.5%, 1%); "
         "the held-out class and the test set play no part in choosing them. Default 0.5 shown for comparison.",
         "- Detection rate = share of ALL rows of the held-out class (train+val+test, none of which the "
         "model saw) scored at or above the threshold. AUROC compares held-out rows with test benign rows. "
         "Known-class recall = attack recall on test rows of the classes that stayed in training.",
         "- Selected features: label-free correlation filter fitted on a 500,000-row sample that includes the "
         "held-out classes (a minor, unsupervised leak; see limitations).", ""]
    L += ["### Results (measured)",
          "| Held-out | Rows | Det. @0.5 | Det. @FPR 0.1% | Det. @0.5% | Det. @1% | AUROC | Known-class recall @0.1% | Test benign FPR @0.1% |",
          "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |"]
    for _, r in pd.concat([singles, fam]).iterrows():
        L.append(f"| {r['holdout']} | {int(r['held_rows']):,} | {pct(r['det@default 0.5'])} | "
                 f"{pct(r['det@FPR<=0.1%'])} | {pct(r['det@FPR<=0.5%'])} | {pct(r['det@FPR<=1%'])} | "
                 f"{r['auroc']:.4f} | {pct(r['known_recall@FPR<=0.1%'])} | {pct(r['test_fpr@FPR<=0.1%'])} |")
    L += ["", f"**Summary at the 0.1% operating point:** mean detection {pct(m)}, median {pct(md)} across "
          f"{len(singles)} single-class hold-outs."]
    L.append("Hold-outs detected below 50%: " + (", ".join(low) if low else "none") + ".")
    if len(fam):
        f0 = fam.iloc[0]
        L.append(f"Whole DoS/DDoS family held out together: {pct(f0['det@FPR<=0.1%'])} detected at 0.1%, "
                 f"{pct(f0['det@FPR<=1%'])} at 1%.")
    L += ["", "Reading: these numbers state how often attacks of an unseen class were flagged at fixed "
          "false-alarm rates. They do not show why. Single-class DoS hold-outs leave similar variants in "
          "training, so the family hold-out is the stricter test.", "",
          "### Classes excluded or skipped"]
    L += [f"- {k}: {v:,} rows (below {MIN_ROWS}, not evaluated)" for k, v in skipped.items()] or ["- none"]
    L += ["", "### Rows per class after deduplication",
          "| Class | Rows |", "| :--- | :--- |"] + [f"| {k} | {v:,} |" for k, v in class_counts.items()]
    if notes:
        L += ["", "### Data alignment notes"] + [f"- {n}" for n in notes]
    L += ["", "### Limitations",
          "- One seed, one run per hold-out, no confidence intervals.",
          "- Capped benign sample; time-block blocks were merged then split randomly, so temporal drift is not tested here (see B3).",
          "- Deduplication is on the selected features, which can merge flows that differ in dropped columns.",
          "- Feature selection saw the held-out classes (label-free).",
          "- Single DoS variants resemble the variants that stay in training.",
          "- Held-out classes with fewer than 500 rows were not evaluated.", "",
          "### Files", f"- {RESULTS_CSV}", "- reports/figures/b05_unseen_detection.png", ""]
    with open(REPORT, "a", encoding="utf-8") as f:
        f.write("\n".join(L))
    print(f"Wrote {HEADING} to {REPORT}")


def main():
    cfg = load_config()
    fig_dir = cfg["paths"]["figures_dir"]
    raw_glob = cfg["datasets"]["cic_ids2017"]["raw_glob"]
    notes = []
    remove_old_section(REPORT, HEADING)

    print("Loading blocks...")
    train_df, val_df, test_df = create_time_block_splits_cic(raw_glob, cfg)
    val_df = align_to_train(train_df, val_df, "val", notes)
    test_df = align_to_train(train_df, test_df, "test", notes)
    raw_feats = get_feature_columns(train_df, include_dest_port=False)
    combined = pd.concat([train_df, val_df, test_df], ignore_index=True)
    del train_df, val_df, test_df

    sample = combined.sample(n=min(500_000, len(combined)), random_state=SEED)
    feats, _ = drop_correlated_features(sample, raw_feats, threshold=0.95)
    del sample
    print(f"Using {len(feats)} features.")

    n_before = len(combined)
    combined = combined.drop_duplicates(subset=feats + ["Label"]).reset_index(drop=True)
    n_after = len(combined)
    print(f"Rows: {n_before:,} -> {n_after:,} after dropping duplicates")

    X = combined[feats].to_numpy(dtype=np.float32)
    labels = combined["Label"].to_numpy()
    is_attack = combined["is_attack"].to_numpy().astype(np.int8)
    del combined

    counts = pd.Series(labels).value_counts()
    class_counts = counts.to_dict()
    attack_counts = {c: int(n) for c, n in class_counts.items() if c != "BENIGN"}
    eligible = sorted(c for c, n in attack_counts.items() if n >= MIN_ROWS)
    skipped = {c: n for c, n in attack_counts.items() if n < MIN_ROWS}
    print("Eligible hold-outs:", eligible)
    print("Skipped (too few rows):", skipped)

    split = per_class_split(labels, SEED)
    rows = []
    for c in eligible:
        print(f"\nHold-out: {c}")
        rows.append(run_holdout(c, [c], X, labels, is_attack, split))
    family = [c for c in DOS_FAMILY if c in eligible]
    if len(family) >= 2:
        name = "FAMILY: " + "+".join(family)
        print(f"\nHold-out: {name}")
        rows.append(run_holdout(name, family, X, labels, is_attack, split))

    df = pd.DataFrame(rows)
    df.to_csv(RESULTS_CSV, index=False)
    make_figure(df, os.path.join(fig_dir, "b05_unseen_detection.png"))

    print("\n" + "-" * 78)
    print(f"{'Held-out':<34}{'rows':>9}{'@0.5':>8}{'@0.1%':>8}{'@1%':>8}{'AUROC':>9}")
    for _, r in df.iterrows():
        print(f"{r['holdout'][:33]:<34}{int(r['held_rows']):>9,}{r['det@default 0.5']*100:>7.1f}%"
              f"{r['det@FPR<=0.1%']*100:>7.1f}%{r['det@FPR<=1%']*100:>7.1f}%{r['auroc']:>9.4f}")
    write_report(df, class_counts, skipped, n_before, n_after, notes)


if __name__ == "__main__":
    main()