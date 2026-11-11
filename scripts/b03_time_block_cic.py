import os
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np
import pandas as pd
import lightgbm as lgb
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, confusion_matrix,
                             precision_recall_fscore_support)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler

from src.config import load_config
from src.evaluate import plot_confusion_matrix
from src.features import drop_correlated_features, get_feature_columns
from src.hardening.splitting import create_time_block_splits_cic

SEED = 42
BENIGN_CAP = 150_000
REPORT = "reports/hardening_results.md"
EXP_CSV = "reports/experiments_v2.csv"

# v1 numbers as recorded earlier. Reference only: v1 used larger models and the full
# training data, so the fair comparison is the matched random-split control below.
V1_REFERENCE = {"attack_f1": 0.9963, "multiclass_macro_f1": 0.9122}


# ----------------------------------------------------------------- housekeeping
def remove_old_b3_outputs():
    """Make reruns idempotent: drop any earlier B3 report section and CSV rows."""
    if os.path.exists(REPORT):
        with open(REPORT, "r", encoding="utf-8") as f:
            text = f.read()
        start = text.find("## Stage B3")
        if start != -1:
            nxt = text.find("\n## Stage ", start + 1)
            text = text[:start].rstrip("\n") + ("\n" + text[nxt:] if nxt != -1 else "") + "\n"
            with open(REPORT, "w", encoding="utf-8") as f:
                f.write(text)
    if os.path.exists(EXP_CSV):
        with open(EXP_CSV, "r", encoding="utf-8") as f:
            lines = f.readlines()
        kept = [ln for ln in lines if not ln.startswith("B3,")]
        if len(kept) != len(lines):
            with open(EXP_CSV, "w", encoding="utf-8") as f:
                f.writelines(kept)


# ----------------------------------------------------------------- data helpers
def align_to_train(train_df, other_df, name, notes):
    """Give other_df exactly the train block's columns. Missing columns are filled with
    the train-block mode and recorded, never silently."""
    train_cols = list(train_df.columns)
    missing = [c for c in train_cols if c not in other_df.columns]
    extra = [c for c in other_df.columns if c not in train_cols]
    out = other_df.reindex(columns=train_cols)
    for c in missing:
        fill = train_df[c].mode().iloc[0]
        out[c] = fill
        msg = (f"{name}: column '{c}' was missing; filled with train-block mode {fill!r} "
               f"(train has {train_df[c].nunique()} distinct values in that column)")
        print("  WARNING:", msg)
        notes.append(msg)
    if extra:
        msg = f"{name}: ignored columns not present in the train block: {extra}"
        print("  WARNING:", msg)
        notes.append(msg)
    return out


def row_hashes(df, feats):
    return pd.util.hash_pandas_object(df[feats], index=False).to_numpy()


def make_random_control(train_df, val_df, test_df, feats):
    """Same data, random stratified 70/15/15 split. Test = 15%, the other 15% is unused."""
    keep = feats + ["Label", "is_attack"]
    combined = pd.concat([train_df[keep], val_df[keep], test_df[keep]], ignore_index=True)
    try:
        tr, rest = train_test_split(combined, train_size=0.70,
                                    stratify=combined["Label"], random_state=SEED)
        _, te = train_test_split(rest, test_size=0.5,
                                 stratify=rest["Label"], random_state=SEED)
    except ValueError:
        print("  WARNING: stratified control split failed (tiny class); using unstratified.")
        tr, rest = train_test_split(combined, train_size=0.70, random_state=SEED)
        _, te = train_test_split(rest, test_size=0.5, random_state=SEED)
    return tr.reset_index(drop=True), te.reset_index(drop=True)


# ----------------------------------------------------------------- model + metrics
def fit_and_eval(train_df, test_df, feats, tag, fig_dir):
    y_tr_bin = train_df["is_attack"].to_numpy()
    y_te_bin = test_df["is_attack"].to_numpy()

    le = LabelEncoder()
    y_tr_multi = le.fit_transform(train_df["Label"].to_numpy())
    class_names = list(le.classes_)

    # Capped training sample: BENIGN_CAP benign rows + every attack row
    rng = np.random.default_rng(SEED)
    benign_idx = np.where(y_tr_bin == 0)[0]
    attack_idx = np.where(y_tr_bin == 1)[0]
    chosen = rng.choice(benign_idx, size=min(BENIGN_CAP, len(benign_idx)), replace=False)
    capped = np.concatenate([chosen, attack_idx])
    rng.shuffle(capped)

    X_tr = train_df[feats].to_numpy(dtype=np.float32)[capped]
    scaler = StandardScaler()
    X_tr = scaler.fit_transform(X_tr)
    X_te = scaler.transform(test_df[feats].to_numpy(dtype=np.float32))

    # ---- Binary (LightGBM) ----
    print(f"[{tag}] training binary model...")
    clf_bin = lgb.LGBMClassifier(
        n_estimators=100, learning_rate=0.1, num_leaves=63, max_depth=12,
        class_weight="balanced", random_state=SEED, n_jobs=-1, verbose=-1)
    clf_bin.fit(X_tr, y_tr_bin[capped])
    pred_bin = clf_bin.predict(X_te)
    bin_acc = accuracy_score(y_te_bin, pred_bin)
    _, rec_bin, f1_bin, _ = precision_recall_fscore_support(
        y_te_bin, pred_bin, labels=[1], zero_division=0)
    cm_bin = confusion_matrix(y_te_bin, pred_bin, labels=[0, 1])
    tn, fp, fn, tp = cm_bin.ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    plot_confusion_matrix(cm_bin, ["BENIGN", "ATTACK"],
                          os.path.join(fig_dir, f"b03_{tag}_binary_cm.png"),
                          title=f"{tag}: Binary CM")

    # ---- Diagnostic 1: share of each true attack class flagged as attack ----
    det = (pd.DataFrame({"Label": test_df["Label"].to_numpy(), "flagged": pred_bin})
           .loc[lambda d: d["Label"] != "BENIGN"]
           .groupby("Label")["flagged"].agg(["mean", "size"])
           .rename(columns={"mean": "flagged_share", "size": "rows"}))
    print(f"[{tag}] share of each attack class flagged as attack:")
    print(det.round(4).to_string())

    # ---- Diagnostic 2: metrics on test rows whose feature vector is NOT in train ----
    novel = ~np.isin(row_hashes(test_df, feats), row_hashes(train_df, feats))
    y_n, p_n = y_te_bin[novel], pred_bin[novel]
    unseen = {"n": int(novel.sum()), "attack_rows": int((y_n == 1).sum()),
              "recall": None, "fpr": None}
    if (y_n == 1).any():
        unseen["recall"] = float((p_n[y_n == 1] == 1).mean())
    if (y_n == 0).any():
        unseen["fpr"] = float((p_n[y_n == 0] == 1).mean())
    print(f"[{tag}] unseen rows only: n={unseen['n']:,}, attack rows={unseen['attack_rows']:,}, "
          f"recall={unseen['recall']}, FPR={unseen['fpr']}")

    # ---- Multiclass (Random Forest) ----
    print(f"[{tag}] training multiclass model...")
    known = set(class_names)
    known_mask = test_df["Label"].isin(known).to_numpy()
    excluded = test_df.loc[~known_mask, "Label"].value_counts().to_dict()
    clf_multi = RandomForestClassifier(
        n_estimators=50, max_depth=16, min_samples_split=10,
        random_state=SEED, n_jobs=-1)
    clf_multi.fit(X_tr, y_tr_multi[capped])
    pred_multi = clf_multi.predict(X_te[known_mask])
    y_te_multi = le.transform(test_df["Label"].to_numpy()[known_mask])
    all_labels = list(range(len(class_names)))
    prec_m, rec_m, f1_m, sup_m = precision_recall_fscore_support(
        y_te_multi, pred_multi, labels=all_labels, zero_division=0)
    present = [i for i in all_labels if sup_m[i] > 0]
    macro_f1 = float(np.mean(f1_m[present]))   # only classes that exist in this test set
    cm_multi = confusion_matrix(y_te_multi, pred_multi, labels=all_labels)
    plot_confusion_matrix(cm_multi, class_names,
                          os.path.join(fig_dir, f"b03_{tag}_multiclass_cm.png"),
                          title=f"{tag}: Multiclass CM")

    return {
        "tag": tag, "n_train": len(train_df), "n_test": len(test_df),
        "bin_acc": float(bin_acc), "attack_recall": float(rec_bin[0]),
        "attack_f1": float(f1_bin[0]), "benign_fpr": float(fpr),
        "macro_f1": macro_f1, "class_names": class_names,
        "prec": prec_m, "rec": rec_m, "f1": f1_m, "sup": sup_m,
        "excluded": excluded, "det": det, "unseen": unseen,
        "overlap": int(len(novel) - novel.sum()),
    }


# ----------------------------------------------------------------- reporting
def verdict(tb, ctl):
    d_f1 = tb["attack_f1"] - ctl["attack_f1"]
    d_macro = tb["macro_f1"] - ctl["macro_f1"]
    if d_f1 <= -0.005 or d_macro <= -0.02:
        txt = "The time-block split scored lower than the matched random split."
    elif d_f1 >= 0.005 or d_macro >= 0.02:
        txt = "The time-block split scored higher than the matched random split."
    else:
        txt = ("The time-block and matched random splits scored within the reporting "
               "thresholds of each other.")
    return txt, d_f1, d_macro


def fmt(x, pct=True):
    if x is None:
        return "n/a"
    return f"{x*100:.2f}%" if pct else f"{x:.4f}"


def write_report(tb, ctl, notes, block_counts):
    txt, d_f1, d_macro = verdict(tb, ctl)
    L = [
        "", "## Stage B3: Time-Block Contiguous Split on CIC-IDS2017", "",
        "### Method and assumptions",
        "- The CIC-IDS2017 CSVs have no timestamp column. Assumption: row order inside each "
        "daily file is roughly chronological. This is not verified.",
        "- Each daily file was cut into contiguous blocks: first 70% train, next 15% validation "
        "(not used for tuning here), last 15% test.",
        "- **Control:** the same data, features and models, but a random stratified 70/15/15 "
        "split. The difference between the two columns is therefore the split, not the model "
        "or sample size.",
        f"- Models: LightGBM (binary) and RandomForest (multiclass), trained on a capped sample "
        f"({BENIGN_CAP:,} benign rows plus all attack rows), seed {SEED}, a single run "
        "(no confidence interval; see B2 for variance).",
        "- Multiclass test rows whose class is absent from the train block are excluded and "
        "listed below. Macro-F1 averages only the classes present in that test set, so the two "
        "columns' macro-F1 values are NOT strictly comparable when the class mix differs.", "",
        "### Results (measured)",
        "| Metric | Random-split control | Time-block | Difference |",
        "| :--- | :--- | :--- | :--- |",
        f"| Binary accuracy | {fmt(ctl['bin_acc'])} | {fmt(tb['bin_acc'])} | {(tb['bin_acc']-ctl['bin_acc'])*100:+.2f} pts |",
        f"| Attack recall | {fmt(ctl['attack_recall'])} | {fmt(tb['attack_recall'])} | {(tb['attack_recall']-ctl['attack_recall'])*100:+.2f} pts |",
        f"| Attack F1 | {ctl['attack_f1']:.4f} | {tb['attack_f1']:.4f} | {d_f1:+.4f} |",
        f"| Benign FPR | {ctl['benign_fpr']*100:.3f}% | {tb['benign_fpr']*100:.3f}% | {(tb['benign_fpr']-ctl['benign_fpr'])*100:+.3f} pts |",
        f"| Multiclass macro-F1 (see note) | {ctl['macro_f1']:.4f} | {tb['macro_f1']:.4f} | {d_macro:+.4f} |",
        f"| Test rows | {ctl['n_test']:,} | {tb['n_test']:,} | |",
        f"| Test rows with an identical feature vector in train | {ctl['overlap']:,} ({ctl['overlap']/ctl['n_test']*100:.1f}%) | {tb['overlap']:,} ({tb['overlap']/tb['n_test']*100:.1f}%) | |",
        "",
        f"**Reading:** {txt} (Reporting thresholds are my convention, not a statistical test: "
        "0.005 attack-F1, 0.02 macro-F1.) A single seed cannot separate a real effect from "
        "noise on the small classes.", "",
        "For reference only (v1 used larger models and the full training data, so it is not a "
        f"like-for-like comparison): attack F1 {V1_REFERENCE['attack_f1']:.4f}, "
        f"macro-F1 {V1_REFERENCE['multiclass_macro_f1']:.4f}.", "",
        "### Test rows not seen in train (identical-vector rows removed)",
        "| Metric | Random-split control | Time-block |", "| :--- | :--- | :--- |",
        f"| Rows | {ctl['unseen']['n']:,} | {tb['unseen']['n']:,} |",
        f"| Attack rows | {ctl['unseen']['attack_rows']:,} | {tb['unseen']['attack_rows']:,} |",
        f"| Attack recall | {fmt(ctl['unseen']['recall'])} | {fmt(tb['unseen']['recall'])} |",
        f"| Benign FPR | {fmt(ctl['unseen']['fpr'])} | {fmt(tb['unseen']['fpr'])} |",
        "", "Identical here means identical in the selected features only.", "",
        "### Share of each attack class flagged as an attack (binary model)",
        "| Class | Control rows | Control flagged | Time-block rows | Time-block flagged |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    classes = sorted(set(tb["det"].index) | set(ctl["det"].index))
    for c in classes:
        cr = int(ctl["det"]["rows"].get(c, 0)); cf = ctl["det"]["flagged_share"].get(c)
        tr_ = int(tb["det"]["rows"].get(c, 0)); tf = tb["det"]["flagged_share"].get(c)
        L.append(f"| {c} | {cr:,} | {fmt(cf) if cr else 'n/a'} | {tr_:,} | {fmt(tf) if tr_ else 'n/a'} |")
    L.append("")
    if tb["excluded"]:
        L += ["### Test classes absent from the train block (excluded from multiclass scoring)"]
        L += [f"- {k}: {v:,} rows" for k, v in tb["excluded"].items()] + [""]
    if notes:
        L += ["### Data alignment notes"] + [f"- {n}" for n in notes] + [""]
    L += ["### Rows per class in each time block",
          "| Class | Train | Val | Test |", "| :--- | :--- | :--- | :--- |"]
    for cls, (a, b, c) in block_counts.items():
        L.append(f"| {cls} | {a:,} | {b:,} | {c:,} |")
    L += ["", "### Per-class multiclass results, time-block test set",
          "| Class | Precision | Recall | F1 | Support |",
          "| :--- | :--- | :--- | :--- | :--- |"]
    for i, cname in enumerate(tb["class_names"]):
        if tb["sup"][i] > 0:
            L.append(f"| {cname} | {tb['prec'][i]:.4f} | {tb['rec'][i]:.4f} | "
                     f"{tb['f1'][i]:.4f} | {int(tb['sup'][i]):,} |")
        else:
            L.append(f"| {cname} | n/a | n/a | n/a | 0 (not in test block) |")
    L += ["", "### Figures",
          "- reports/figures/b03_time_block_binary_cm.png",
          "- reports/figures/b03_time_block_multiclass_cm.png",
          "- reports/figures/b03_random_control_binary_cm.png",
          "- reports/figures/b03_random_control_multiclass_cm.png", ""]
    with open(REPORT, "a", encoding="utf-8") as f:
        f.write("\n".join(L))
    print(f"Wrote Stage B3 section to {REPORT}")


# ----------------------------------------------------------------- main
def run_stage_b3():
    cfg = load_config()
    fig_dir = cfg["paths"]["figures_dir"]
    raw_glob = cfg["datasets"]["cic_ids2017"]["raw_glob"]
    notes = []
    remove_old_b3_outputs()

    print("=" * 70)
    print("STAGE B3: TIME-BLOCK SPLIT ON CIC-IDS2017 (with matched random control)")
    print("=" * 70)
    train_df, val_df, test_df = create_time_block_splits_cic(raw_glob, cfg)
    print(f"Blocks: train {len(train_df):,} | val {len(val_df):,} | test {len(test_df):,}")

    print("Aligning val/test columns to the train block...")
    val_df = align_to_train(train_df, val_df, "val", notes)
    test_df = align_to_train(train_df, test_df, "test", notes)

    classes = sorted(set(train_df["Label"]) | set(val_df["Label"]) | set(test_df["Label"]))
    vc = [d["Label"].value_counts() for d in (train_df, val_df, test_df)]
    block_counts = {c: tuple(int(v.get(c, 0)) for v in vc) for c in classes}
    print("\nRows per class (train / val / test):")
    for c, t in block_counts.items():
        print(f"  {c:<28} {t[0]:>9,} {t[1]:>9,} {t[2]:>9,}")

    raw_feats = get_feature_columns(train_df, include_dest_port=False)
    feats, _ = drop_correlated_features(train_df, raw_feats, threshold=0.95)
    print(f"\nUsing {len(feats)} selected flow features.")

    tb = fit_and_eval(train_df, test_df, feats, "time_block", fig_dir)

    print("\nBuilding matched random-split control...")
    ctl_train, ctl_test = make_random_control(train_df, val_df, test_df, feats)
    del train_df, val_df, test_df
    ctl = fit_and_eval(ctl_train, ctl_test, feats, "random_control", fig_dir)

    txt, d_f1, d_macro = verdict(tb, ctl)
    print("\n" + "-" * 70)
    print(f"{'Metric':<22}{'Random control':>16}{'Time-block':>14}{'Diff':>12}")
    for label, key, scale in [("Binary accuracy", "bin_acc", 100), ("Attack recall", "attack_recall", 100),
                              ("Attack F1", "attack_f1", 1), ("Benign FPR", "benign_fpr", 100),
                              ("Macro-F1 (not strictly comparable)", "macro_f1", 1)]:
        a, b = ctl[key] * scale, tb[key] * scale
        print(f"{label:<22}{a:>16.4f}{b:>14.4f}{b - a:>+12.4f}")
    print(txt)

    rows = []
    for r, split in [(tb, "time_block contiguous (70/15/15)"),
                     (ctl, "random stratified control (70/15/15)")]:
        rows.append({"stage": "B3", "dataset": "CIC-IDS2017", "split": split,
                     "model": "LGBM(bin)/RF(multi)",
                     "binary_acc": f"{r['bin_acc']:.4f}", "attack_recall": f"{r['attack_recall']:.4f}",
                     "attack_f1": f"{r['attack_f1']:.4f}", "benign_fpr": f"{r['benign_fpr']:.4f}",
                     "multiclass_macro_f1": f"{r['macro_f1']:.4f}"})
    pd.DataFrame(rows).to_csv(EXP_CSV, mode="a", header=False, index=False)

    write_report(tb, ctl, notes, block_counts)


if __name__ == "__main__":
    run_stage_b3()