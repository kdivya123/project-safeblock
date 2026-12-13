"""Tests for CIC-IDS2017 CSV and Scapy PCAP traffic loading."""

from __future__ import annotations

import pandas as pd

from safeblock.sample_data import ensure_sample_cic_ids2017_csv, ensure_sample_pcap
from safeblock.traffic_loader import load_cic_ids2017_csv, load_pcap_file


def test_load_cic_ids2017_csv_with_whitespace_and_inf(tmp_path):
    csv_path = tmp_path / "cic_ml_variant.csv"
    # MachineLearningCVE variant has leading spaces in headers, inf values, and no IP columns
    csv_path.write_text(
        " Destination Port, Flow Duration, Total Fwd Packets, Total Backward Packets, "
        "Total Length of Fwd Packets, Total Length of Bwd Packets, Flow Bytes/s, Flow Packets/s, "
        "SYN Flag Count, Label\n"
        "443, 500000, 10, 12, 1200, 4800, Infinity, 44.0, 1, BENIGN\n"
        "80, 12000, 120, 2, 7200, 120, 610000, Infinity, 80, DDoS\n",
        encoding="utf-8",
    )

    df = load_cic_ids2017_csv(csv_path)
    assert len(df) == 2
    assert list(df["is_normal"]) == [1, 0]
    assert df.loc[0, "service_name"] == "HTTPS (Secure Web)"
    assert df.loc[0, "bytes_per_sec"] == 0.0  # Infinity sanitized safely
    assert df.loc[1, "label"] == "DDoS"
    assert df.loc[1, "src_ip"] != ""


def test_load_sample_cic_ids2017_csv(tmp_path):
    csv_path = ensure_sample_cic_ids2017_csv(tmp_path / "sample.csv")
    df = load_cic_ids2017_csv(csv_path)
    assert not df.empty
    assert (df["is_normal"] == 1).sum() > 100
    assert (df["is_normal"] == 0).sum() >= 50
    assert set(df[df["is_normal"] == 0]["label"]) == {"PortScan", "SSH-Patator", "DDoS"}


def test_load_scapy_pcap_detects_attacks_and_supports_baseline(tmp_path):
    pcap_path = ensure_sample_pcap(tmp_path / "sample.pcap")

    mixed_df = load_pcap_file(pcap_path, baseline_normal=False)
    assert not mixed_df.empty
    assert (mixed_df["is_normal"] == 1).sum() >= 10
    assert (mixed_df["is_normal"] == 0).sum() >= 10
    assert "203.0.113.77" in set(mixed_df[mixed_df["is_normal"] == 0]["src_ip"])

    baseline_df = load_pcap_file(pcap_path, baseline_normal=True)
    assert not baseline_df.empty
    assert (baseline_df["is_normal"] == 1).all()
