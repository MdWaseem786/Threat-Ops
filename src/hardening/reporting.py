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

def replace_report_section(
    report_path: str,
    section_header: str,
    new_section_text: str,
    insert_after_header: str = None
) -> None:
    """
    Idempotent replacement of a section (e.g. '## Stage B1' or '## Stage B3 follow-up') in a markdown report.
    Replaces from section_header up to the next heading starting with '\n## ' or end of file.
    If section_header is not found:
      - If insert_after_header is provided and found, inserts right before the next '## ' heading
        following insert_after_header, or appends if no further heading exists.
      - Otherwise, appends new_section_text to the report.
    """
    path = Path(report_path)
    if not path.is_file():
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(new_section_text.strip() + "\n")
        return

    with open(path, "r", encoding="utf-8") as f:
        text = f.read()

    new_clean = new_section_text.strip()
    start = text.find(section_header)
    if start != -1:
        nxt = text.find("\n## ", start + len(section_header))
        if nxt != -1:
            updated = text[:start].rstrip("\n") + "\n\n" + new_clean + "\n\n" + text[nxt+1:].lstrip("\n")
        else:
            updated = text[:start].rstrip("\n") + "\n\n" + new_clean + "\n"
    elif insert_after_header and (pos := text.find(insert_after_header)) != -1:
        nxt = text.find("\n## ", pos + len(insert_after_header))
        if nxt != -1:
            updated = text[:nxt].rstrip("\n") + "\n\n" + new_clean + "\n\n" + text[nxt+1:].lstrip("\n")
        else:
            updated = text.rstrip("\n") + "\n\n" + new_clean + "\n"
    else:
        updated = text.rstrip("\n") + "\n\n" + new_clean + "\n"

    with open(path, "w", encoding="utf-8") as f:
        f.write(updated)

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


