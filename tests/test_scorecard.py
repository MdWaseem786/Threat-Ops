import numpy as np

from src.hardening.scorecard import (
    read_part_a,
    threshold_from_validation,
    wilson_interval,
    write_scorecard_report,
)


def test_part_a_reader_reports_source_for_missing_value(tmp_path):
    results = tmp_path / "results.md"
    results.write_text(
        "| Attack Class | Precision | Recall | F1-Score | Test Support | Category |\n"
        "| --- | --- | --- | --- | --- | --- |\n"
        "| Bot | 0.7 | 0.8 | 0.75 | 292 | Medium |\n",
        encoding="utf-8",
    )
    t1 = tmp_path / "t1.csv"
    t1.write_text("class,flagged_share,correct_class_share,verdict\nBot,0.8,0.85,FAIL\n", encoding="utf-8")
    b5 = tmp_path / "b5.csv"
    b5.write_text("holdout,det@FPR<=0.1%\nBot,0.0\n", encoding="utf-8")
    hardening = tmp_path / "hardening.md"
    hardening.write_text(
        "## Stage B3: Split\n\n| Class | Control rows | Control flagged | Time-block rows | Time-block flagged |\n"
        "| --- | --- | --- | --- | --- |\n| Bot | 292 | 96.92% | 316 | 0.00% |\n",
        encoding="utf-8",
    )

    rows = read_part_a(str(results), str(t1), str(b5), str(hardening))
    bot = next(row for row in rows if row["class"] == "Bot")
    heartbleed = next(row for row in rows if row["class"] == "Heartbleed")
    assert bot["v1_f1"] == "0.75"
    assert bot["b3_time_block_flagged"] == "0.00%"
    assert "not available" in heartbleed["v1_precision"]
    assert str(results) in heartbleed["v1_precision"]
    assert "not available" in heartbleed["b3_control_flagged"]
    assert "Stage B3 flagged table" in heartbleed["b3_control_flagged"]


def test_wilson_interval_known_example():
    lo, hi = wilson_interval(5, 10)
    assert np.isclose(lo, 0.2366, atol=0.0001)
    assert np.isclose(hi, 0.7634, atol=0.0001)


def test_threshold_uses_validation_scores_and_respects_fpr():
    scores = np.array([0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0])
    threshold = threshold_from_validation(scores, 0.1)
    assert threshold > 0.9
    assert np.mean(scores >= threshold) <= 0.1


def test_replace_only_writer_is_idempotent(tmp_path):
    report = tmp_path / "report.md"
    report.write_text("# Report\n\n## T6\nKeep this.\n", encoding="utf-8")
    part_a = [{
        "class": "Bot", "v1_precision": "0.7", "v1_recall": "0.8", "v1_f1": "0.75",
        "v1_test_support": "292", "t1_flagged_share": "0.8", "t1_correct_class_share": "0.85",
        "t1_verdict": "FAIL", "b5_detection_at_0_1pct": "0.0", "b3_control_flagged": "96.92%",
        "b3_time_block_flagged": "0.00%",
    }]
    part_b = [{
        "class": "Bot", "test_flows": 292, "auroc_vs_benign": "0.9", "threshold_0_1pct": "0.8",
        "flagged_0_1pct_wilson": "10/292", "threshold_0_5pct": "0.7",
        "flagged_0_5pct_wilson": "20/292", "threshold_1pct": "0.6",
        "flagged_1pct_wilson": "30/292",
    }]
    write_scorecard_report(str(report), part_a, part_b)
    first = report.read_text(encoding="utf-8")
    write_scorecard_report(str(report), part_a, part_b)
    second = report.read_text(encoding="utf-8")
    assert first == second
    assert second.count("## Per-attack scorecard (T7)") == 1
    assert "## T6\nKeep this." in second
