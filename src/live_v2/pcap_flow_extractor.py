"""Optional Scapy-based live/offline PCAP -> 43-feature CIC flow extractor.

Replaces the buggy cicflowmeter CLI for optional live capture on Linux (e.g., enp0s8).
Pure-Python FlowAccumulator works without Scapy installed so unit tests always run;
live sniffing and .pcap reading import Scapy lazily and raise a clear message if absent.
"""
import math
import statistics
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import numpy as np


@dataclass
class PacketEvent:
    ts: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str
    length: int
    header_len: int = 20
    tcp_flags: str = ""
    tcp_window: int = -1


@dataclass
class _FlowState:
    fwd_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str
    start_ts: float
    last_ts: float
    fwd_lens: List[int] = field(default_factory=list)
    bwd_lens: List[int] = field(default_factory=list)
    fwd_ts: List[float] = field(default_factory=list)
    bwd_ts: List[float] = field(default_factory=list)
    all_ts: List[float] = field(default_factory=list)
    all_lens: List[int] = field(default_factory=list)
    bwd_hdr_bytes: int = 0
    init_win_fwd: int = -1
    init_win_bwd: int = -1
    flags_seen: Dict[str, int] = field(default_factory=lambda: {"F": 0, "S": 0, "R": 0, "P": 0, "A": 0, "U": 0, "E": 0, "C": 0})
    fwd_psh: int = 0
    min_seg_fwd: int = 20


def _iats_us(timestamps: List[float]) -> List[float]:
    if len(timestamps) < 2:
        return []
    return [max(0.0, (timestamps[i] - timestamps[i - 1]) * 1_000_000.0) for i in range(1, len(timestamps))]


def _stats(vals: List[float]) -> Tuple[float, float, float, float, float]:
    if not vals:
        return 0.0, 0.0, 0.0, 0.0, 0.0
    total = float(sum(vals))
    mean = total / len(vals)
    std = float(statistics.pstdev(vals)) if len(vals) > 1 else 0.0
    return total, mean, std, float(max(vals)), float(min(vals))


class FlowAccumulator:
    """Aggregates bidirectional PacketEvents into CIC-IDS2017 43-feature dicts."""

    def __init__(self, feature_cols: List[str], idle_timeout: float = 2.0, active_timeout: float = 10.0):
        self.feature_cols = list(feature_cols)
        self.idle_timeout = float(idle_timeout)
        self.active_timeout = float(active_timeout)
        self._flows: Dict[Tuple[str, str, int, int, str], _FlowState] = {}

    def _canonical_key(self, pkt: PacketEvent) -> Tuple[Tuple[str, str, int, int, str], bool]:
        fwd = (pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port, pkt.proto)
        rev = (pkt.dst_ip, pkt.src_ip, pkt.dst_port, pkt.src_port, pkt.proto)
        if rev in self._flows:
            return rev, False
        return fwd, True

    def add_packet(self, pkt: PacketEvent) -> List[Dict[str, Any]]:
        """Ingest one packet and return any flows flushed due to timeout or FIN/RST."""
        key, is_fwd = self._canonical_key(pkt)
        st = self._flows.get(key)
        if st is None:
            st = _FlowState(
                fwd_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                src_port=pkt.src_port,
                dst_port=pkt.dst_port,
                proto=pkt.proto,
                start_ts=pkt.ts,
                last_ts=pkt.ts,
                min_seg_fwd=max(0, pkt.header_len),
            )
            self._flows[key] = st

        st.last_ts = max(st.last_ts, pkt.ts)
        st.all_ts.append(pkt.ts)
        st.all_lens.append(pkt.length)
        if is_fwd:
            st.fwd_lens.append(pkt.length)
            st.fwd_ts.append(pkt.ts)
            if st.init_win_fwd == -1 and pkt.tcp_window >= 0:
                st.init_win_fwd = pkt.tcp_window
            if pkt.header_len > 0:
                st.min_seg_fwd = min(st.min_seg_fwd, pkt.header_len)
            if "P" in pkt.tcp_flags:
                st.fwd_psh += 1
        else:
            st.bwd_lens.append(pkt.length)
            st.bwd_ts.append(pkt.ts)
            st.bwd_hdr_bytes += max(0, pkt.header_len)
            if st.init_win_bwd == -1 and pkt.tcp_window >= 0:
                st.init_win_bwd = pkt.tcp_window

        for ch in st.flags_seen:
            if ch in pkt.tcp_flags:
                st.flags_seen[ch] += 1

        flushed: List[Dict[str, Any]] = []
        if ("F" in pkt.tcp_flags or "R" in pkt.tcp_flags) and len(st.all_lens) >= 2:
            flushed.append(self._finalize(self._flows.pop(key)))
        elif (st.last_ts - st.start_ts) >= self.active_timeout:
            flushed.append(self._finalize(self._flows.pop(key)))
        return flushed

    def flush_expired(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        ts = time.time() if now is None else float(now)
        out = []
        for key in list(self._flows.keys()):
            if (ts - self._flows[key].last_ts) >= self.idle_timeout:
                out.append(self._finalize(self._flows.pop(key)))
        return out

    def flush_all(self) -> List[Dict[str, Any]]:
        out = [self._finalize(st) for st in self._flows.values()]
        self._flows.clear()
        return out

    def _finalize(self, st: _FlowState) -> Dict[str, Any]:
        dur_s = max(1e-6, st.last_ts - st.start_ts)
        dur_us = dur_s * 1_000_000.0
        total_pkts = max(1, len(st.all_lens))
        total_bytes = float(sum(st.all_lens))
        all_iat_tot, all_iat_mean, all_iat_std, all_iat_max, all_iat_min = _stats(_iats_us(st.all_ts))
        fwd_iat_tot, fwd_iat_mean, fwd_iat_std, fwd_iat_max, fwd_iat_min = _stats(_iats_us(st.fwd_ts))
        bwd_iat_tot, bwd_iat_mean, bwd_iat_std, bwd_iat_max, bwd_iat_min = _stats(_iats_us(st.bwd_ts))

        all_mean = total_bytes / total_pkts
        all_var = float(np.var(st.all_lens)) if len(st.all_lens) > 1 else 0.0
        fwd_mean = float(np.mean(st.fwd_lens)) if st.fwd_lens else 0.0
        bwd_mean = float(np.mean(st.bwd_lens)) if st.bwd_lens else 0.0
        down_up = (len(st.bwd_lens) / len(st.fwd_lens)) if st.fwd_lens else 0.0

        features = {
            "ACK Flag Count": float(st.flags_seen["A"]),
            "Active Max": 0.0,
            "Active Mean": 0.0,
            "Active Min": 0.0,
            "Active Std": 0.0,
            "Average Packet Size": all_mean,
            "Avg Bwd Segment Size": bwd_mean,
            "Avg Fwd Segment Size": fwd_mean,
            "Bwd Header Length": float(st.bwd_hdr_bytes),
            "Bwd IAT Max": bwd_iat_max,
            "Bwd IAT Mean": bwd_iat_mean,
            "Bwd IAT Min": bwd_iat_min,
            "Bwd IAT Std": bwd_iat_std,
            "Bwd IAT Total": bwd_iat_tot,
            "Bwd Packet Length Min": float(min(st.bwd_lens)) if st.bwd_lens else 0.0,
            "Bwd Packets/s": len(st.bwd_lens) / dur_s,
            "CWE Flag Count": float(st.flags_seen["C"]),
            "Down/Up Ratio": down_up,
            "ECE Flag Count": float(st.flags_seen["E"]),
            "FIN Flag Count": float(st.flags_seen["F"]),
            "Flow Bytes/s": total_bytes / dur_s,
            "Flow Duration": dur_us,
            "Flow IAT Max": all_iat_max,
            "Flow IAT Mean": all_iat_mean,
            "Flow IAT Min": all_iat_min,
            "Flow IAT Std": all_iat_std,
            "Flow Packets/s": total_pkts / dur_s,
            "Fwd IAT Mean": fwd_iat_mean,
            "Fwd IAT Min": fwd_iat_min,
            "Fwd IAT Std": fwd_iat_std,
            "Fwd PSH Flags": float(st.fwd_psh),
            "Fwd Packet Length Max": float(max(st.fwd_lens)) if st.fwd_lens else 0.0,
            "Fwd Packet Length Min": float(min(st.fwd_lens)) if st.fwd_lens else 0.0,
            "Idle Std": 0.0,
            "Init_Win_bytes_backward": float(st.init_win_bwd),
            "Init_Win_bytes_forward": float(st.init_win_fwd),
            "Max Packet Length": float(max(st.all_lens)),
            "Min Packet Length": float(min(st.all_lens)),
            "PSH Flag Count": float(st.flags_seen["P"]),
            "Packet Length Variance": all_var,
            "Subflow Fwd Bytes": float(sum(st.fwd_lens)),
            "URG Flag Count": float(st.flags_seen["U"]),
            "min_seg_size_forward": float(st.min_seg_fwd),
        }

        rec = {col: float(features.get(col, 0.0)) for col in self.feature_cols}
        rec["Destination Port"] = st.dst_port
        rec["Source Port"] = st.src_port
        rec["Protocol"] = st.proto
        rec["pkts"] = total_pkts
        rec["bytes"] = int(total_bytes)
        rec["dur_ms"] = round(dur_us / 1000.0, 1)
        rec["flags"] = "/".join(k for k, v in st.flags_seen.items() if v > 0) or "-"
        return {
            "record": rec,
            "src_ip": st.fwd_ip,
            "dst_ip": st.dst_ip,
            "dst_port": st.dst_port,
            "src_port": st.src_port,
            "simulated": False,
            "true_label": "LIVE",
        }


def _import_scapy():
    try:
        from scapy.all import IP, TCP, UDP, rdpcap, sniff  # type: ignore
        return IP, TCP, UDP, rdpcap, sniff
    except ImportError as exc:
        raise ImportError(
            "Scapy is required for live sniffing or .pcap reading. "
            "Install scapy in your Linux VM/capture environment (kept out of core requirements.txt)."
        ) from exc


def extract_pcap_flows(pcap_path: str, feature_cols: List[str]) -> List[Dict[str, Any]]:
    """Read an offline .pcap file via Scapy and return 43-feature flow items."""
    IP, TCP, UDP, rdpcap, _ = _import_scapy()
    acc = FlowAccumulator(feature_cols=feature_cols)
    out: List[Dict[str, Any]] = []
    for pkt in rdpcap(str(Path(pcap_path))):
        if not pkt.haslayer(IP):
            continue
        ip_l = pkt[IP]
        if pkt.haslayer(TCP):
            l4 = pkt[TCP]
            proto, sport, dport = "TCP", int(l4.sport), int(l4.dport)
            flags, win, hlen = str(l4.flags), int(l4.window), int(l4.dataofs or 5) * 4
        elif pkt.haslayer(UDP):
            l4 = pkt[UDP]
            proto, sport, dport = "UDP", int(l4.sport), int(l4.dport)
            flags, win, hlen = "", -1, 8
        else:
            continue
        pe = PacketEvent(
            ts=float(pkt.time), src_ip=str(ip_l.src), dst_ip=str(ip_l.dst),
            src_port=sport, dst_port=dport, proto=proto,
            length=len(pkt), header_len=hlen, tcp_flags=flags, tcp_window=win,
        )
        out.extend(acc.add_packet(pe))
    out.extend(acc.flush_all())
    return out


def sniff_live_flows(
    iface: str,
    feature_cols: List[str],
    on_flow: Callable[[Dict[str, Any]], None],
    stop_filter: Optional[Callable[[Any], bool]] = None,
) -> None:
    """Live-sniff packets from `iface` (e.g., enp0s8) and emit 43-feature flow dicts."""
    IP, TCP, UDP, _, sniff = _import_scapy()
    acc = FlowAccumulator(feature_cols=feature_cols)

    def _cb(pkt):
        if not pkt.haslayer(IP):
            return
        ip_l = pkt[IP]
        if pkt.haslayer(TCP):
            l4 = pkt[TCP]
            proto, sport, dport = "TCP", int(l4.sport), int(l4.dport)
            flags, win, hlen = str(l4.flags), int(l4.window), int(l4.dataofs or 5) * 4
        elif pkt.haslayer(UDP):
            l4 = pkt[UDP]
            proto, sport, dport = "UDP", int(l4.sport), int(l4.dport)
            flags, win, hlen = "", -1, 8
        else:
            return
        pe = PacketEvent(
            ts=float(pkt.time), src_ip=str(ip_l.src), dst_ip=str(ip_l.dst),
            src_port=sport, dst_port=dport, proto=proto,
            length=len(pkt), header_len=hlen, tcp_flags=flags, tcp_window=win,
        )
        for flow_item in acc.add_packet(pe) + acc.flush_expired(float(pkt.time)):
            on_flow(flow_item)

    sniff(iface=iface, prn=_cb, store=False, stop_filter=stop_filter)
