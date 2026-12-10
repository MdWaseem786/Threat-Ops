# Flaw log
| # | Where | What I did | Expected | What I saw | Severity | Already known? |
|---|---|---|---|---|---|---|
| 1 | Overview, severity table | Read the B6 severity bands | Readable ranges | Raw LaTeX shown ($[0.0098, 0.0315)$, $\ge 0.7623$) | low | no |
| 2 | Overview, B3 table | Looked at the B3 table | Consistent columns | Macro-F1 column aligned differently from the others | low | no |
| 3 | Navigation | Looked for a per-attack page | A Per-attack page | None in the sidebar | low | yes |
| 4 | scripts/06_demo_detection.py vs dashboard | Compared severity for score 1.0000 flows | Same severity everywhere | Demo shows MEDIUM or HIGH by class; dashboard bands would say HIGH | medium | no |
