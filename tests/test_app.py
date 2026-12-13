"""End-to-end integration tests for the SafeBlock Flask app and SQLite state."""

from __future__ import annotations

import io

import pytest

from app import create_app
from safeblock import db
from safeblock.sample_data import ensure_sample_pcap


@pytest.fixture()
def client(tmp_path):
    db_file = tmp_path / "test_safeblock.db"
    flask_app = create_app(db_path=db_file, auto_seed=True)
    flask_app.config["TESTING"] = True
    with flask_app.test_client() as test_client:
        yield test_client, db_file


def test_dashboard_and_trial_room_workflow(client):
    test_client, db_file = client

    # Dashboard loads with auto-seeded CIC-IDS2017 data
    resp = test_client.get("/")
    assert resp.status_code == 200
    assert b"Firewall Safety Dashboard" in resp.data
    assert b"172.16.0.99" in resp.data

    rules = db.get_rules(db_file, status="suggested")
    assert len(rules) == 3

    # Find the risky host rule for 192.168.10.25
    host_rule = next(r for r in rules if r["src_ip"] == "192.168.10.25")
    assert host_rule["replay"]["risk_level"] == "HIGH_RISK"

    # Open Trial Room
    trial_resp = test_client.get(f"/trial/{host_rule['id']}")
    assert trial_resp.status_code == 200
    assert b"Safer Narrow Alternative Available" in trial_resp.data

    # Apply Safer Scope and verify it becomes SAFE
    safer_resp = test_client.post(f"/trial/{host_rule['id']}/apply-safer", follow_redirects=True)
    assert safer_resp.status_code == 200
    updated_rule = db.get_rule(db_file, host_rule["id"])
    assert updated_rule["dst_port"] == "22"
    assert updated_rule["replay"]["risk_level"] == "SAFE"

    # Approve rule -> becomes active -> then Undo -> becomes undone
    test_client.post(f"/rules/{host_rule['id']}/approve", follow_redirects=True)
    assert db.get_rule(db_file, host_rule["id"])["status"] == "approved"

    test_client.post(f"/rules/{host_rule['id']}/undo", follow_redirects=True)
    assert db.get_rule(db_file, host_rule["id"])["status"] == "undone"

    # Reject another rule
    port_rule = next(r for r in rules if r["dst_port"] == "80")
    test_client.post(f"/rules/{port_rule['id']}/reject", follow_redirects=True)
    assert db.get_rule(db_file, port_rule["id"])["status"] == "rejected"

    # Check history & audit log
    hist_resp = test_client.get("/history")
    assert hist_resp.status_code == 200
    assert b"UNDONE" in hist_resp.data
    assert b"REJECTED" in hist_resp.data


def test_custom_rule_and_pcap_upload_and_api(client, tmp_path):
    test_client, db_file = client

    # Test custom rule creation -> redirects to Trial Room
    custom_resp = test_client.post(
        "/rules/custom",
        data={
            "name": "Block DNS Test",
            "src_ip": "ANY",
            "dst_ip": "ANY",
            "dst_port": "53",
            "protocol": "UDP",
        },
        follow_redirects=True,
    )
    assert custom_resp.status_code == 200
    assert b"Block DNS Test" in custom_resp.data
    assert b"High Risk" in custom_resp.data

    # Upload a Scapy PCAP capture
    pcap_path = ensure_sample_pcap(tmp_path / "upload_test.pcap")
    with open(pcap_path, "rb") as fh:
        upload_resp = test_client.post(
            "/traffic/upload",
            data={
                "dataset_name": "Uploaded Scapy Lab Capture",
                "traffic_file": (io.BytesIO(fh.read()), "upload_test.pcap"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
    assert upload_resp.status_code == 200
    assert b"Uploaded Scapy Lab Capture" in upload_resp.data

    # Verify JSON API endpoints
    stats_resp = test_client.get("/api/stats")
    assert stats_resp.status_code == 200
    stats_json = stats_resp.get_json()
    assert stats_json["datasets"] == 2

    preview_resp = test_client.post(
        "/api/replay-preview",
        json={"src_ip": "ANY", "dst_ip": "ANY", "dst_port": "443", "protocol": "TCP"},
    )
    assert preview_resp.status_code == 200
    preview_json = preview_resp.get_json()
    assert preview_json["risk_level"] == "HIGH_RISK"
    assert preview_json["blocked_normal_flows"] > 0
