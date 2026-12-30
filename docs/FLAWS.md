# Flaw log
| # | Where | What I did | Expected | What I saw | Severity | Status / Notes |
|---|---|---|---|---|---|---|
| 1 | Overview, severity table | Read the B6 severity bands | Readable ranges | Raw LaTeX shown (`$[0.0098, 0.0315)$, $\ge 0.7623$`) | low | **Fixed** in `src/app_helpers.py:read_b6_operating_point` (strips `$` / `\ge` / `\le` to plain text) |
| 2 | Overview, B3 table | Looked at the B3 table | Consistent columns | Macro-F1 column aligned differently from the others | low | Open (cosmetic dataframe auto-alignment) |
| 3 | Navigation | Looked for a per-attack page | A Per-attack page | None in the sidebar | low | Already known (metrics shown under Results) |
| 4 | scripts/06_demo_detection.py vs dashboard | Compared severity for score 1.0000 flows | Same severity everywhere | Demo shows MEDIUM or HIGH by class; dashboard bands say HIGH | medium | **Documented** — frozen `scripts/06_demo_detection.py` (`src/detect.py:SEVERITY_MAP`) assigns severity by attack **class**, whereas B6/dashboard assigns severity by binary **score band** (`>= 0.7623` = HIGH). |
