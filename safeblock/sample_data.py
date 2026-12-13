"""Generates realistic CIC-IDS2017-compatible CSV and Scapy PCAP sample datasets."""

from __future__ import annotations

import random
from pathlib import Path

import pandas as pd
from scapy.all import IP, TCP, UDP, Ether, wrpcap

from config import SAMPLES_DIR


def ensure_sample_cic_ids2017_csv(target_path: Path | None = None) -> Path:
    """Create a realistic CIC-IDS2017-schema CSV covering normal office traffic + attacks."""
    path = target_path or (SAMPLES_DIR / "cic_ids2017_office_lab.csv")
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return path

    rng = random.Random(2017)
    rows: list[dict[str, object]] = []

    def add_row(
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        proto: int,
        dur_us: int,
        fwd_pkts: int,
        bwd_pkts: int,
        fwd_bytes: int,
        bwd_bytes: int,
        syn_cnt: int,
        label: str,
        ts: str,
    ) -> None:
        sec = max(dur_us / 1_000_000.0, 0.001)
        rows.append(
            {
                "Source IP": src_ip,
                "Source Port": src_port,
                "Destination IP": dst_ip,
                "Destination Port": dst_port,
                "Protocol": proto,
                "Timestamp": ts,
                "Flow Duration": dur_us,
                "Total Fwd Packets": fwd_pkts,
                "Total Backward Packets": bwd_pkts,
                "Total Length of Fwd Packets": fwd_bytes,
                "Total Length of Bwd Packets": bwd_bytes,
                "Flow Bytes/s": round((fwd_bytes + bwd_bytes) / sec, 2),
                "Flow Packets/s": round((fwd_pkts + bwd_pkts) / sec, 2),
                "SYN Flag Count": syn_cnt,
                "Label": label,
            }
        )

    # 1. Normal office & lab traffic (BENIGN)
    office_hosts = ["192.168.10.12", "192.168.10.15", "192.168.10.21", "192.168.10.33"]
    for i in range(60):
        src = office_hosts[i % len(office_hosts)]
        add_row(
            src, "104.18.22.45", 50000 + i, 443, 6,
            rng.randint(120_000, 950_000), 12, 14, 1800, 9400, 1,
            "BENIGN", f"07/07/2017 09:{10 + (i // 10):02d}:{i % 60:02d}",
        )
    for i in range(35):
        src = office_hosts[i % len(office_hosts)]
        add_row(
            src, "192.168.10.2", 52000 + i, 53, 17,
            rng.randint(8_000, 45_000), 2, 2, 140, 260, 0,
            "BENIGN", f"07/07/2017 09:{15 + (i // 10):02d}:{i % 60:02d}",
        )
    for i in range(30):
        src = office_hosts[i % len(office_hosts)]
        add_row(
            src, "93.184.216.34", 53000 + i, 80, 6,
            rng.randint(80_000, 450_000), 8, 9, 920, 4600, 1,
            "BENIGN", f"07/07/2017 09:{20 + (i // 10):02d}:{i % 60:02d}",
        )
    for i in range(25):
        src = office_hosts[i % len(office_hosts)]
        add_row(
            src, "192.168.10.5", 54000 + i, 445, 6,
            rng.randint(150_000, 800_000), 18, 16, 4200, 12800, 1,
            "BENIGN", f"07/07/2017 09:{25 + (i // 10):02d}:{i % 60:02d}",
        )
    for i in range(15):
        add_row(
            "192.168.10.12", "192.168.10.8", 55000 + i, 22, 6,
            rng.randint(250_000, 1_200_000), 20, 22, 2400, 5100, 1,
            "BENIGN", f"07/07/2017 09:{30 + (i // 10):02d}:{i % 60:02d}",
        )

    # Shared lab jump/printer gateway 192.168.10.25 also performs legitimate office SMB & HTTPS
    for i in range(18):
        port, dst, proto = (445, "192.168.10.5", 6) if i % 2 == 0 else (443, "104.18.22.45", 6)
        add_row(
            "192.168.10.25", dst, 56000 + i, port, proto,
            rng.randint(100_000, 600_000), 10, 12, 1600, 5200, 1,
            "BENIGN", f"07/07/2017 09:35:{i:02d}",
        )

    # 2. Attack A: External PortScan from 172.16.0.99 (safe to block entire IP)
    scan_ports = [21, 22, 23, 25, 80, 110, 135, 139, 443, 445, 1433, 3306, 3389, 5900, 8080, 8443]
    for idx, p in enumerate(scan_ports):
        add_row(
            "172.16.0.99", "192.168.10.10", 40100 + idx, p, 6,
            rng.randint(1_500, 6_000), 2, 0, 120, 0, 1,
            "PortScan", f"07/07/2017 10:02:{idx:02d}",
        )

    # 3. Attack B: SSH-Patator brute force from compromised shared host 192.168.10.25 -> 192.168.10.8:22
    # Broadly blocking 192.168.10.25 breaks its 18 normal SMB/HTTPS sessions; narrowing to port 22 is safe!
    for i in range(14):
        add_row(
            "192.168.10.25", "192.168.10.8", 41200 + i, 22, 6,
            rng.randint(20_000, 60_000), 8, 6, 960, 720, 1,
            "SSH-Patator", f"07/07/2017 10:08:{i:02d}",
        )

    # 4. Attack C: Distributed DDoS targeting HTTP port 80 from multiple external bots
    ddos_ips = ["185.220.101.14", "45.155.205.88", "91.240.118.22", "203.0.113.55"]
    for i in range(28):
        attacker = ddos_ips[i % len(ddos_ips)]
        add_row(
            attacker, "192.168.10.10", 42000 + i, 80, 6,
            rng.randint(5_000, 15_000), 140, 2, 8400, 120, 95,
            "DDoS", f"07/07/2017 10:15:{i:02d}",
        )

    df = pd.DataFrame(rows)
    df.to_csv(path, index=False)
    return path


def ensure_sample_pcap(target_path: Path | None = None) -> Path:
    """Create a real Scapy-generated .pcap file with office baseline + attack bursts."""
    path = target_path or (SAMPLES_DIR / "office_lab_capture.pcap")
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return path

    packets = []
    base_time = 1700000000.0

    # Normal office DNS + HTTPS + SMB packets
    for i in range(12):
        client = f"192.168.10.{12 + (i % 4)}"
        pkt_dns = (
            Ether()
            / IP(src=client, dst="192.168.10.2")
            / UDP(sport=51000 + i, dport=53)
            / b"dns-query-office"
        )
        pkt_dns.time = base_time + i * 0.2
        packets.append(pkt_dns)

        pkt_https = (
            Ether()
            / IP(src=client, dst="104.18.22.45")
            / TCP(sport=52000 + i, dport=443, flags="PA")
            / b"GET /dashboard HTTP/1.1"
        )
        pkt_https.time = base_time + i * 0.25 + 0.05
        packets.append(pkt_https)

    # Port scan from 203.0.113.77 across 12 ports
    for idx, port in enumerate([21, 22, 23, 25, 80, 110, 139, 443, 445, 3306, 3389, 8080]):
        scan_pkt = (
            Ether()
            / IP(src="203.0.113.77", dst="192.168.10.10")
            / TCP(sport=44000 + idx, dport=port, flags="S")
        )
        scan_pkt.time = base_time + 10.0 + idx * 0.02
        packets.append(scan_pkt)

    # SSH brute force from 185.220.101.99
    for idx in range(7):
        for p_idx in range(3):
            bf_pkt = (
                Ether()
                / IP(src="185.220.101.99", dst="192.168.10.8")
                / TCP(sport=45000 + idx, dport=22, flags="S")
            )
            bf_pkt.time = base_time + 15.0 + idx * 0.1 + p_idx * 0.01
            packets.append(bf_pkt)

    wrpcap(str(path), packets)
    return path
