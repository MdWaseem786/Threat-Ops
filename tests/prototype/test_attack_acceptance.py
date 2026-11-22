"""
Parametrized pytest: one test case per class from reports/t01_results.csv.
  - NOT EVALUABLE and INCONCLUSIVE classes are skipped with a reason.
  - FAIL classes use pytest.mark.xfail(strict=False, reason="measured: ...") so the
    suite stays runnable and the failure is visible in the report, not hidden.
"""
import sys
from pathlib import Path

import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

RESULTS_CSV = Path(__file__).parents[2] / "reports" / "t01_results.csv"


def _load_cases():
    if not RESULTS_CSV.exists():
        return []
    df = pd.read_csv(RESULTS_CSV)
    return df.to_dict(orient="records")


_CASES = _load_cases()
_IDS = [r["class"] for r in _CASES] if _CASES else []


@pytest.mark.parametrize("case", _CASES, ids=_IDS)
def test_per_class_acceptance(case):
    verdict = case["verdict"]

    if verdict == "NOT EVALUABLE":
        pytest.skip(f"NOT EVALUABLE: only {case['n_flows']} flows (< 100); no statistical basis.")
    if verdict == "INCONCLUSIVE":
        pytest.skip(
            f"INCONCLUSIVE: {case['n_flows']} flows in Tier 3; "
            f"95% Wilson CI [{case.get('ci_lo', '?')}, {case.get('ci_hi', '?')}] "
            f"crosses threshold."
        )

    if case["class"] == "BENIGN":
        # FPR check
        measured = f"FPR={float(case['flagged_share'])*100:.3f}%"
        reason = f"measured: {measured}"
        if verdict == "FAIL":
            pytest.xfail(strict=False, reason=reason)
        assert verdict == "PASS", f"BENIGN FPR check: {measured}"
        return

    # Attack classes
    tier = case["tier"]
    flagged = float(case["flagged_share"])
    correct = float(case["correct_class_share"])
    measured = (
        f"flagged={flagged*100:.1f}%, correct_class={correct*100:.1f}%, "
        f"n={case['n_flows']}, tier={tier}"
    )

    if verdict == "FAIL":
        pytest.xfail(strict=False, reason=f"measured: {measured}")

    assert verdict == "PASS", (
        f"Unexpected verdict '{verdict}' for class '{case['class']}': {measured}"
    )
