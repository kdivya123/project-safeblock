"""Tests for suspicious traffic detection and firewall rule suggestions."""

from __future__ import annotations

from safeblock.detector import generate_rule_suggestions
from safeblock.sample_data import ensure_sample_cic_ids2017_csv
from safeblock.traffic_loader import load_cic_ids2017_csv


def test_generate_rule_suggestions_from_sample_cic(tmp_path):
    csv_path = ensure_sample_cic_ids2017_csv(tmp_path / "cic.csv")
    flows_df = load_cic_ids2017_csv(csv_path)

    rules = generate_rule_suggestions(flows_df, dataset_id=1)
    assert len(rules) == 3

    syntaxes = {r["rule_syntax"] for r in rules}
    assert any("172.16.0.99" in s for s in syntaxes)
    assert any("192.168.10.25" in s for s in syntaxes)
    assert any("port 80" in s for s in syntaxes)


def test_no_suggestions_for_clean_traffic(tmp_path):
    csv_path = ensure_sample_cic_ids2017_csv(tmp_path / "cic.csv")
    flows_df = load_cic_ids2017_csv(csv_path)
    clean_only = flows_df[flows_df["is_normal"] == 1]

    assert generate_rule_suggestions(clean_only) == []
