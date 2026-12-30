"""Wireshark / Syslog-style live network flow log formatter."""
from datetime import datetime, timezone
from typing import Any, Dict


def _format_ts(iso_ts: Any) -> str:
    if isinstance(iso_ts, str) and iso_ts:
        try:
            dt = datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
            return dt.strftime("%Y-%m-%d %H:%M:%S.") + f"{dt.microsecond // 1000:03d}"
        except ValueError:
            pass
    dt = datetime.now(timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M:%S.") + f"{dt.microsecond // 1000:03d}"


def infer_proto(dst_port: int) -> str:
    if dst_port in (53, 123, 161, 162, 514, 1900, 5353):
        return "UDP"
    if dst_port == 0:
        return "IP"
    return "TCP"


def derive_flags(record: Dict[str, Any]) -> str:
    """Build compact TCP-style flag string from flow record counters."""
    parts = []
    if float(record.get("SYN Flag Count", 0) or 0) > 0:
        parts.append("SYN")
    if float(record.get("ACK Flag Count", 0) or 0) > 0:
        parts.append("ACK")
    if float(record.get("PSH Flag Count", 0) or 0) > 0:
        parts.append("PSH")
    if float(record.get("FIN Flag Count", 0) or 0) > 0:
        parts.append("FIN")
    if float(record.get("RST Flag Count", 0) or 0) > 0:
        parts.append("RST")
    if float(record.get("URG Flag Count", 0) or 0) > 0:
        parts.append("URG")
    if float(record.get("Fwd PSH Flags", 0) or 0) > 0 and "PSH" not in parts:
        parts.append("PSH")
    return "/".join(parts) if parts else "-"


def extract_flow_meta(record: Dict[str, Any], src_ip: str, dst_ip: str = "10.10.10.1") -> Dict[str, Any]:
    """Derive Wireshark-style display metadata from a replay or live flow record."""
    dst_port = int(record.get("Destination Port", 0) or 0)
    src_port = int(record.get("Source Port", 0) or (49152 + (abs(hash(f"{src_ip}:{dst_port}")) % 16000)))
    proto = str(record.get("Protocol") or infer_proto(dst_port))
    dur_us = float(record.get("Flow Duration", 0.0) or 0.0)
    dur_ms = round(max(0.0, dur_us / 1000.0), 1)

    if "pkts" in record:
        pkts = int(record["pkts"])
    else:
        pps = float(record.get("Flow Packets/s", 0.0) or 0.0)
        est = int(round(pps * (dur_us / 1_000_000.0))) if (pps > 0 and dur_us > 0) else 0
        pkts = max(1, est) if est > 0 else 2

    if "bytes" in record:
        nbytes = int(record["bytes"])
    else:
        bps = float(record.get("Flow Bytes/s", 0.0) or 0.0)
        avg_sz = float(record.get("Average Packet Size", 0.0) or 0.0)
        if bps > 0 and dur_us > 0:
            nbytes = max(0, int(round(bps * (dur_us / 1_000_000.0))))
        elif avg_sz > 0:
            nbytes = max(0, int(round(avg_sz * pkts)))
        else:
            nbytes = int(float(record.get("Subflow Fwd Bytes", 0.0) or 0.0))

    flags = str(record.get("flags") or derive_flags(record))
    return {
        "proto": proto,
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "pkts": pkts,
        "bytes": nbytes,
        "dur_ms": dur_ms,
        "flags": flags,
    }


def format_flow_line(ev: Dict[str, Any]) -> str:
    """Format a live flow event as a Wireshark / Syslog-style single line."""
    ts = _format_ts(ev.get("ts"))
    proto = str(ev.get("proto") or infer_proto(int(ev.get("dst_port", 0) or 0)))
    src_ip = str(ev.get("src", "0.0.0.0"))
    src_port = int(ev.get("src_port", 0) or 0)
    dst_ip = str(ev.get("dst_ip", "10.10.10.1"))
    dst_port = int(ev.get("dst_port", 0) or 0)
    pkts = int(ev.get("pkts", 0) or 0)
    nbytes = int(ev.get("bytes", 0) or 0)
    dur_ms = float(ev.get("dur_ms", 0.0) or 0.0)
    flags = str(ev.get("flags") or "-")
    score = f"{float(ev.get('score', 0.0) or 0.0):.4f}"
    verdict = str(ev.get("label") or ev.get("verdict") or "BENIGN")
    action = str(ev.get("action") or "LOG")
    return (
        f"[{ts}] | {proto} | {src_ip}:{src_port} -> {dst_ip}:{dst_port} | "
        f"{pkts}pkts | {nbytes}B | {dur_ms:.1f}ms | {flags} | {score} | {verdict} | {action}"
    )
