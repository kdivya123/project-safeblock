"""Traffic ingestion for CIC-IDS2017 CSV files and Scapy PCAP captures."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from scapy.all import ICMP, IP, TCP, UDP, rdpcap

from config import PORT_SERVICES

NORMALIZED_COLUMNS = [
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "service_name",
    "packet_count",
    "byte_count",
    "duration_ms",
    "packets_per_sec",
    "bytes_per_sec",
    "syn_count",
    "label",
    "is_normal",
    "threat_reason",
    "timestamp",
]

_PROTOCOL_MAP = {
    "6": "TCP",
    "6.0": "TCP",
    "TCP": "TCP",
    "17": "UDP",
    "17.0": "UDP",
    "UDP": "UDP",
    "1": "ICMP",
    "1.0": "ICMP",
    "ICMP": "ICMP",
}

_OFFICE_CLIENTS = [
    "192.168.10.12",
    "192.168.10.15",
    "192.168.10.21",
    "192.168.10.24",
    "192.168.10.33",
    "192.168.10.40",
]

_OFFICE_SERVERS = {
    53: "192.168.10.2",
    445: "192.168.10.5",
    3306: "192.168.10.6",
    5432: "192.168.10.6",
    22: "192.168.10.8",
    8080: "192.168.10.10",
    8443: "192.168.10.10",
}

_ATTACKER_POOL = [
    "172.16.0.99",
    "185.220.101.14",
    "45.155.205.88",
    "203.0.113.55",
]


def describe_port(port: int) -> str:
    """Return a plain-English service name for a destination port."""
    if port <= 0:
        return "Network / ICMP"
    return PORT_SERVICES.get(int(port), f"Port {int(port)}")


def normalize_protocol(value: Any) -> str:
    """Normalize numeric or text protocol identifiers to TCP/UDP/ICMP/OTHER."""
    if value is None or (isinstance(value, float) and np.isnan(value)):
        return "TCP"
    key = str(value).strip().upper()
    if key in _PROTOCOL_MAP:
        return _PROTOCOL_MAP[key]
    return key if key else "TCP"


def _synthesize_ip_pair(row_idx: int, dst_port: int, label: str, is_normal: int) -> tuple[str, str]:
    """Generate deterministic lab/office IPs for CIC-IDS2017 CSVs that omit IP columns."""
    if is_normal == 1:
        client = _OFFICE_CLIENTS[row_idx % len(_OFFICE_CLIENTS)]
        if dst_port in _OFFICE_SERVERS:
            return client, _OFFICE_SERVERS[dst_port]
        ext_oct = 20 + (dst_port % 200)
        return client, f"104.18.{ext_oct}.{(row_idx % 200) + 10}"

    digest = hashlib.md5(label.encode("utf-8")).hexdigest()
    attacker = _ATTACKER_POOL[int(digest[:4], 16) % len(_ATTACKER_POOL)]
    target = _OFFICE_SERVERS.get(dst_port, "192.168.10.10")
    return attacker, target


def _safe_int(series: pd.Series, default: int = 0) -> pd.Series:
    return pd.to_numeric(series, errors="coerce").fillna(default).astype(int)


def _safe_float(series: pd.Series, default: float = 0.0) -> pd.Series:
    numeric = pd.to_numeric(series, errors="coerce").replace([np.inf, -np.inf], np.nan)
    return numeric.fillna(default).astype(float)


def _find_col(df: pd.DataFrame, candidates: list[str]) -> str | None:
    lowered = {col.lower(): col for col in df.columns}
    for cand in candidates:
        if cand.lower() in lowered:
            return lowered[cand.lower()]
    return None


def load_cic_ids2017_csv(file_path: Path | str, max_rows: int = 5000) -> pd.DataFrame:
    """Parse a CIC-IDS2017 (TrafficLabelling or MachineLearningCVE) CSV into normalized flows."""
    raw = pd.read_csv(file_path, nrows=max_rows, low_memory=False)
    if raw.empty:
        return pd.DataFrame(columns=NORMALIZED_COLUMNS)

    raw.columns = [str(c).strip() for c in raw.columns]

    dst_port_col = _find_col(raw, ["Destination Port", "dst_port", "Dst Port"])
    src_port_col = _find_col(raw, ["Source Port", "src_port", "Src Port"])
    src_ip_col = _find_col(raw, ["Source IP", "src_ip", "Src IP"])
    dst_ip_col = _find_col(raw, ["Destination IP", "dst_ip", "Dst IP"])
    proto_col = _find_col(raw, ["Protocol", "protocol"])
    label_col = _find_col(raw, ["Label", "label", "Attack"])
    dur_col = _find_col(raw, ["Flow Duration", "duration_ms", "Duration"])
    fwd_pkt_col = _find_col(raw, ["Total Fwd Packets", "Tot Fwd Pkts", "packet_count"])
    bwd_pkt_col = _find_col(raw, ["Total Backward Packets", "Tot Bwd Pkts"])
    fwd_len_col = _find_col(raw, ["Total Length of Fwd Packets", "TotLen Fwd Pkts", "byte_count"])
    bwd_len_col = _find_col(raw, ["Total Length of Bwd Packets", "TotLen Bwd Pkts"])
    pps_col = _find_col(raw, ["Flow Packets/s", "Flow Pkts/s", "packets_per_sec"])
    bps_col = _find_col(raw, ["Flow Bytes/s", "Flow Byts/s", "bytes_per_sec"])
    syn_col = _find_col(raw, ["SYN Flag Count", "SYN Flag Cnt", "syn_count"])
    ts_col = _find_col(raw, ["Timestamp", "timestamp"])

    dst_ports = _safe_int(raw[dst_port_col], 0) if dst_port_col else pd.Series(0, index=raw.index)
    src_ports = (
        _safe_int(raw[src_port_col], 0)
        if src_port_col
        else pd.Series([50000 + (i % 10000) for i in range(len(raw))], index=raw.index)
    )
    protocols = (
        raw[proto_col].apply(normalize_protocol)
        if proto_col
        else pd.Series("TCP", index=raw.index)
    )

    if label_col:
        labels = raw[label_col].astype(str).str.strip().replace({"": "BENIGN", "nan": "BENIGN"})
    else:
        labels = pd.Series("BENIGN", index=raw.index)

    is_normal = (labels.str.upper() == "BENIGN").astype(int)

    if src_ip_col and dst_ip_col:
        src_ips = raw[src_ip_col].astype(str).str.strip()
        dst_ips = raw[dst_ip_col].astype(str).str.strip()
    else:
        pairs = [
            _synthesize_ip_pair(idx, int(dp), str(lbl), int(norm))
            for idx, (dp, lbl, norm) in enumerate(zip(dst_ports, labels, is_normal))
        ]
        src_ips = pd.Series([p[0] for p in pairs], index=raw.index)
        dst_ips = pd.Series([p[1] for p in pairs], index=raw.index)

    fwd_pkts = _safe_int(raw[fwd_pkt_col], 1) if fwd_pkt_col else pd.Series(1, index=raw.index)
    bwd_pkts = _safe_int(raw[bwd_pkt_col], 0) if bwd_pkt_col else pd.Series(0, index=raw.index)
    packet_counts = (fwd_pkts + bwd_pkts).clip(lower=1)

    fwd_bytes = _safe_int(raw[fwd_len_col], 64) if fwd_len_col else pd.Series(64, index=raw.index)
    bwd_bytes = _safe_int(raw[bwd_len_col], 0) if bwd_len_col else pd.Series(0, index=raw.index)
    byte_counts = (fwd_bytes + bwd_bytes).clip(lower=0)

    # CIC-IDS2017 stores Flow Duration in microseconds
    raw_dur = _safe_float(raw[dur_col], 1000.0) if dur_col else pd.Series(1000.0, index=raw.index)
    duration_ms = (raw_dur / 1000.0).round(2)

    pps = _safe_float(raw[pps_col], 0.0).round(2) if pps_col else pd.Series(0.0, index=raw.index)
    bps = _safe_float(raw[bps_col], 0.0).round(2) if bps_col else pd.Series(0.0, index=raw.index)
    syn_counts = _safe_int(raw[syn_col], 0) if syn_col else pd.Series(0, index=raw.index)
    timestamps = (
        raw[ts_col].astype(str).str.strip() if ts_col else pd.Series("", index=raw.index)
    )

    threat_reasons = [
        "" if norm == 1 else f"CIC-IDS2017 labeled attack: {lbl}"
        for lbl, norm in zip(labels, is_normal)
    ]

    normalized = pd.DataFrame(
        {
            "src_ip": src_ips,
            "dst_ip": dst_ips,
            "src_port": src_ports,
            "dst_port": dst_ports,
            "protocol": protocols,
            "service_name": dst_ports.apply(describe_port),
            "packet_count": packet_counts,
            "byte_count": byte_counts,
            "duration_ms": duration_ms,
            "packets_per_sec": pps,
            "bytes_per_sec": bps,
            "syn_count": syn_counts,
            "label": labels,
            "is_normal": is_normal,
            "threat_reason": threat_reasons,
            "timestamp": timestamps,
        }
    )
    return normalized[NORMALIZED_COLUMNS]


def _classify_pcap_flows(flows: pd.DataFrame) -> pd.DataFrame:
    """Apply heuristic flow classification to unlabeled PCAP traffic."""
    if flows.empty:
        return flows

    # Count distinct destination ports contacted per source IP (port scan indicator)
    port_fanout = flows.groupby("src_ip")["dst_port"].nunique().to_dict()
    # Count repeated auth attempts from same src_ip to sensitive admin ports
    auth_ports = {21, 22, 23, 3389}
    auth_attempts = (
        flows[flows["dst_port"].isin(auth_ports)]
        .groupby(["src_ip", "dst_port"])
        .size()
        .to_dict()
    )

    labels: list[str] = []
    is_normals: list[int] = []
    reasons: list[str] = []

    for row in flows.itertuples(index=False):
        fanout = port_fanout.get(row.src_ip, 1)
        auth_cnt = auth_attempts.get((row.src_ip, row.dst_port), 0)

        if fanout >= 8 and row.packet_count <= 5:
            labels.append("PortScan")
            is_normals.append(0)
            reasons.append(f"Host scanned {fanout} different ports from {row.src_ip}")
        elif (row.packet_count >= 15 and row.packets_per_sec >= 120) or (
            row.packet_count >= 50 and row.syn_count >= 25
        ):
            labels.append("DDoS / SYN Flood")
            is_normals.append(0)
            reasons.append(
                f"Abnormal packet burst ({row.packets_per_sec:.0f} pkt/s, {row.syn_count} SYN packets)"
            )
        elif row.dst_port in auth_ports and auth_cnt >= 5:
            labels.append("Brute Force")
            is_normals.append(0)
            reasons.append(
                f"Repeated login attempts ({auth_cnt} sessions) targeting {describe_port(row.dst_port)}"
            )
        else:
            labels.append("BENIGN")
            is_normals.append(1)
            reasons.append("")

    flows["label"] = labels
    flows["is_normal"] = is_normals
    flows["threat_reason"] = reasons
    return flows


def load_pcap_file(
    file_path: Path | str,
    baseline_normal: bool = False,
    max_packets: int = 20000,
) -> pd.DataFrame:
    """Read a .pcap/.pcapng file using Scapy and aggregate packets into normalized flows."""
    packets = rdpcap(str(file_path), count=max_packets)
    records: list[dict[str, Any]] = []

    for pkt in packets:
        if not pkt.haslayer(IP):
            continue
        ip_layer = pkt[IP]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
        pkt_len = int(len(pkt))
        pkt_time = float(pkt.time)

        src_port = 0
        dst_port = 0
        protocol = "OTHER"
        is_syn = 0

        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            src_port = int(tcp.sport)
            dst_port = int(tcp.dport)
            protocol = "TCP"
            # Flag S without A indicates SYN initiation
            flags = str(tcp.flags)
            if "S" in flags and "A" not in flags:
                is_syn = 1
        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            src_port = int(udp.sport)
            dst_port = int(udp.dport)
            protocol = "UDP"
        elif pkt.haslayer(ICMP):
            protocol = "ICMP"

        records.append(
            {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": protocol,
                "pkt_len": pkt_len,
                "pkt_time": pkt_time,
                "is_syn": is_syn,
            }
        )

    if not records:
        return pd.DataFrame(columns=NORMALIZED_COLUMNS)

    pkt_df = pd.DataFrame(records)
    grouped = (
        pkt_df.groupby(["src_ip", "dst_ip", "src_port", "dst_port", "protocol"], as_index=False)
        .agg(
            packet_count=("pkt_len", "count"),
            byte_count=("pkt_len", "sum"),
            min_time=("pkt_time", "min"),
            max_time=("pkt_time", "max"),
            syn_count=("is_syn", "sum"),
        )
    )

    duration_sec = (grouped["max_time"] - grouped["min_time"]).clip(lower=0.001)
    grouped["duration_ms"] = (duration_sec * 1000.0).round(2)
    grouped["packets_per_sec"] = (grouped["packet_count"] / duration_sec).round(2)
    grouped["bytes_per_sec"] = (grouped["byte_count"] / duration_sec).round(2)
    grouped["service_name"] = grouped["dst_port"].apply(describe_port)
    grouped["timestamp"] = ""

    if baseline_normal:
        grouped["label"] = "BENIGN"
        grouped["is_normal"] = 1
        grouped["threat_reason"] = ""
    else:
        grouped = _classify_pcap_flows(grouped)

    return grouped[NORMALIZED_COLUMNS]
