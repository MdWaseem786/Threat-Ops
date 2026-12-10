"""Summarize measured simulated prevention decisions from the JSONL audit."""

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.config import load_config
from src.hardening.reporting import replace_report_section


AUDIT = Path("logs/audit.jsonl")
REPORT = Path("reports/prevention_results.md")
FIGURE = Path("reports/figures/prevention_actions.png")
HEADER = "## Prevention (simulated)"


def read_audit(path: Path = AUDIT):
    if not path.is_file():
        raise FileNotFoundError(f"No audit log found at {path}")
    records = []
    with path.open("r", encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid audit JSON on line {line_number}") from exc
            records.append(record)
    return records


def measure(records, ttl_seconds):
    actions = Counter(record["action"] for record in records)
    first_block = {}
    first_block_at = {}
    source_classes = defaultdict(Counter)
    for record in records:
        source = record["src_ip"]
        source_classes[source][record["actual_class"]] += 1
        if record["action"] == "BLOCK" and record["reason"] != "source already in simulated blocklist":
            first_block.setdefault(source, record)
            first_block_at.setdefault(source, len(first_block_at))

    attack_before = Counter()
    attack_after_total = 0
    attack_after_blocked = 0
    current_run = None
    source_blocked = set()
    active = {}
    peak = 0
    previous_time = None
    for index, record in enumerate(records):
        run_id = record.get("run_id", "")
        now = float(record["timestamp"])
        if current_run != run_id or (previous_time is not None and now <= previous_time):
            current_run = run_id
            source_blocked = set()
            active = {}
        previous_time = now
        active = {ip: expiry for ip, expiry in active.items() if expiry > now}
        is_attack = record["actual_class"] != "BENIGN"
        if is_attack:
            if source_blocked:
                attack_after_total += 1
                if record["src_ip"] in source_blocked:
                    attack_after_blocked += 1
            if record["src_ip"] not in source_blocked:
                attack_before[record["actual_class"]] += 1
        if record["action"] == "BLOCK" and record["reason"] != "source already in simulated blocklist":
            source_blocked.add(record["src_ip"])
            active[record["src_ip"]] = now + ttl_seconds
            peak = max(peak, len(active))

    blocked_sources = set(first_block)
    false_block_sources = {
        source for source in blocked_sources
        if source_classes[source]["BENIGN"] > sum(source_classes[source].values()) / 2
    }
    benign_from_blocked = sum(source_classes[source]["BENIGN"] for source in blocked_sources)
    pre_block_by_class = {name: count for name, count in sorted(attack_before.items())}
    for attack_class in sorted({record["actual_class"] for record in records if record["actual_class"] != "BENIGN"}):
        pre_block_by_class.setdefault(attack_class, 0)
    pre_block_by_class = dict(sorted(pre_block_by_class.items()))
    share = (attack_after_blocked / attack_after_total) if attack_after_total else None
    return {
        "events": len(records), "actions": actions, "first_block": first_block,
        "pre_block_by_class": pre_block_by_class, "attack_after_total": attack_after_total,
        "attack_after_blocked": attack_after_blocked, "blocked_share": share,
        "distinct_blocked": len(blocked_sources), "false_block_sources": false_block_sources,
        "benign_from_blocked": benign_from_blocked,
        "allowlist_saves": actions["SKIP_ALLOWLISTED"], "blocklist_peak": peak,
    }


def write_chart(records) -> None:
    FIGURE.parent.mkdir(parents=True, exist_ok=True)
    tally = Counter()
    x_values = []
    lines = defaultdict(list)
    action_names = sorted({record["action"] for record in records})
    for index, record in enumerate(records, 1):
        tally[record["action"]] += 1
        x_values.append(index)
        for action in action_names:
            lines[action].append(tally[action])
    fig, axis = plt.subplots(figsize=(9, 4.5))
    for action, values in sorted(lines.items()):
        axis.plot(x_values, values, label=action, linewidth=1.4)
    axis.set(title="Cumulative simulated decisions", xlabel="Audit event order", ylabel="Cumulative actions")
    axis.grid(alpha=0.25)
    axis.legend(loc="upper left", fontsize=8)
    fig.tight_layout()
    fig.savefig(FIGURE, dpi=150)
    plt.close(fig)


def render(measured) -> str:
    actions = measured["actions"]
    action_rows = "\n".join(f"| {action} | {count} |" for action, count in sorted(actions.items()))
    per_class = ", ".join(f"{name}: {count}" for name, count in measured["pre_block_by_class"].items()) or "No attack classes in audit"
    share = "not measurable (no attack flows after a block)" if measured["blocked_share"] is None else f"{measured['attack_after_blocked']}/{measured['attack_after_total']} ({measured['blocked_share']:.2%})"
    false_n = len(measured["false_block_sources"])
    return "\n".join([
        HEADER, "", "All values below are measured from `logs/audit.jsonl`.", "",
        f"- Events: {measured['events']}",
        f"- Attack flows seen through each source's first block, by actual class: {per_class}",
        f"- Attack flows from already-blocked sources after a block: {share}",
        f"- Distinct sources blocked: {measured['distinct_blocked']}",
        f"- False blocks (blocked sources with mostly benign recorded traffic): {false_n}",
        f"- Benign flows from blocked sources: {measured['benign_from_blocked']}",
        f"- Allowlist saves: {measured['allowlist_saves']}",
        f"- Peak simultaneous simulated blocklist size: {measured['blocklist_peak']}", "",
        "### Actions", "", "| Action | Count |", "| :--- | ---: |", action_rows or "| none | 0 |", "",
        "![Cumulative simulated decisions over audit event order](figures/prevention_actions.png)", "",
        "### Limitations", "",
        "Addresses are simulated and come only from documentation ranges. The replay uses recorded CIC-IDS2017 test flows, not generated attack traffic. Flows are scored when they finish, so the first attack flow is never prevented. Enforcement is dry-run only; this is not production-ready.",
    ])


def main() -> None:
    records = read_audit()
    config = load_config()
    values = measure(records, float(config["prevention"]["block_ttl_seconds"]))
    write_chart(records)
    replace_report_section(str(REPORT), HEADER, render(values))
    print(f"Updated {REPORT}")
    print(f"Updated {FIGURE}")
    print(f"Measured events: {values['events']}")


if __name__ == "__main__":
    main()
