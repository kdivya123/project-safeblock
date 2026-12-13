"""Tests for the Trial Room replay engine and safer alternative finder."""

from __future__ import annotations

from safeblock.replay_engine import (
    flow_matches_rule,
    replay_rule_against_normal_traffic,
    suggest_safer_alternative,
)
from safeblock.sample_data import ensure_sample_cic_ids2017_csv
from safeblock.traffic_loader import load_cic_ids2017_csv


def test_flow_matching_supports_cidr_and_port_ranges():
    flow = {
        "src_ip": "192.168.10.25",
        "dst_ip": "192.168.10.8",
        "dst_port": 22,
        "protocol": "TCP",
    }
    assert flow_matches_rule(flow, {"src_ip": "192.168.10.0/24", "dst_ip": "ANY", "dst_port": "20-25", "protocol": "TCP"})
    assert not flow_matches_rule(flow, {"src_ip": "192.168.10.0/24", "dst_ip": "ANY", "dst_port": "80,443", "protocol": "TCP"})
    assert not flow_matches_rule(flow, {"src_ip": "192.168.10.25", "dst_ip": "ANY", "dst_port": "22", "protocol": "UDP"})


def test_replay_catches_broad_rule_collateral_damage_and_finds_safer_scope(tmp_path):
    csv_path = ensure_sample_cic_ids2017_csv(tmp_path / "cic.csv")
    df = load_cic_ids2017_csv(csv_path)
    normal_df = df[df["is_normal"] == 1]
    suspicious_df = df[df["is_normal"] == 0]

    # Broadly blocking external scanner 172.16.0.99 is SAFE (0 normal flows broken)
    safe_rule = {"src_ip": "172.16.0.99", "dst_ip": "ANY", "dst_port": "ANY", "protocol": "ANY"}
    safe_res = replay_rule_against_normal_traffic(safe_rule, normal_df)
    assert safe_res["risk_level"] == "SAFE"
    assert safe_res["blocked_normal_flows"] == 0

    # Broadly blocking compromised shared host 192.168.10.25 breaks its legitimate SMB/HTTPS flows
    risky_host_rule = {"src_ip": "192.168.10.25", "dst_ip": "ANY", "dst_port": "ANY", "protocol": "ANY"}
    risky_res = replay_rule_against_normal_traffic(risky_host_rule, normal_df)
    assert risky_res["risk_level"] == "HIGH_RISK"
    assert risky_res["blocked_normal_flows"] == 18

    safer = suggest_safer_alternative(risky_host_rule, suspicious_df, normal_df)
    assert safer is not None
    assert safer["dst_port"] == "22"
    assert safer["replay"]["risk_level"] == "SAFE"
    assert safer["replay"]["blocked_normal_flows"] == 0
