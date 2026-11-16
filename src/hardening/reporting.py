import os
from pathlib import Path

def remove_report_section(report_path: str, section_header: str) -> None:
    """
    Idempotent removal of a section (e.g. '## Stage B6') from a markdown report.
    Removes from section_header up to the next '## ' heading or end of file.
    """
    path = Path(report_path)
    if not path.is_file():
        return
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()
    start = text.find(section_header)
    if start == -1:
        return
    # Find the next heading starting with "\n## " after start
    nxt = text.find("\n## ", start + len(section_header))
    if nxt != -1:
        text = text[:start].rstrip("\n") + "\n\n" + text[nxt+1:].lstrip("\n")
    else:
        text = text[:start].rstrip("\n") + "\n"
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)

def remove_experiment_rows(exp_csv_path: str, stage_tag: str) -> None:
    """
    Idempotent removal of rows matching a stage tag (e.g. 'B6') from experiments_v2.csv.
    """
    path = Path(exp_csv_path)
    if not path.is_file():
        return
    with open(path, "r", encoding="utf-8") as f:
        lines = f.readlines()
    prefix = f"{stage_tag},"
    kept = [ln for ln in lines if not ln.startswith(prefix)]
    if len(kept) != len(lines):
        with open(path, "w", encoding="utf-8") as f:
            f.writelines(kept)

