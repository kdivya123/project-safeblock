"""Trial Room replay engine: tests firewall rules against recorded normal traffic."""

from __future__ import annotations

import ipaddress
from collections import Counter
from typing import Any

import pandas as pd

from config import CRITICAL_OFFICE_PORTS
from safeblock.db import format_rule_syntax
from safeblock.traffic_loader import describe_port


def _ip_matches(flow_ip: str, rule_ip: str) -> bool:
    """Match an IP address against 'ANY', an exact IP, or a CIDR subnet."""
    rule_val = (rule_ip or "ANY").strip()
    if rule_val.upper() == "ANY" or rule_val == "*":
        return True
    if "/" in rule_val:
        try:
            network = ipaddress.ip_network(rule_val, strict=False)
            addr = ipaddress.ip_address(flow_ip.strip())
            return addr in network
        except ValueError:
            return False
    return flow_ip.strip() == rule_val


def _port_matches(flow_port: int, rule_port: str) -> bool:
    """Match a port number against 'ANY', exact port, comma list, or range (a-b)."""
    rule_val = str(rule_port or "ANY").strip()
    if rule_val.upper() == "ANY" or rule_val == "*":
        return True

    for token in rule_val.split(","):
        token = token.strip()
        if not token:
            continue
        if "-" in token:
            parts = token.split("-", 1)
            try:
                low, high = int(parts[0]), int(parts[1])
                if low <= int(flow_port) <= high:
                    return True
            except ValueError:
                continue
        else:
            try:
                if int(flow_port) == int(token):
                    return True
            except ValueError:
                continue
    return False


def _protocol_matches(flow_proto: str, rule_proto: str) -> bool:
    """Match a protocol string against 'ANY' or exact protocol."""
    rule_val = (rule_proto or "ANY").strip().upper()
    if rule_val in ("ANY", "*"):
        return True
    return (flow_proto or "").strip().upper() == rule_val


def flow_matches_rule(flow: dict[str, Any] | Any, rule: dict[str, Any]) -> bool:
    """Return True if a network flow would be matched (blocked) by the given firewall rule."""
    src_ip = flow["src_ip"] if isinstance(flow, dict) else flow.src_ip
    dst_ip = flow["dst_ip"] if isinstance(flow, dict) else flow.dst_ip
    dst_port = flow["dst_port"] if isinstance(flow, dict) else flow.dst_port
    protocol = flow["protocol"] if isinstance(flow, dict) else flow.protocol

    return (
        _ip_matches(str(src_ip), str(rule.get("src_ip", "ANY")))
        and _ip_matches(str(dst_ip), str(rule.get("dst_ip", "ANY")))
        and _port_matches(int(dst_port), str(rule.get("dst_port", "ANY")))
        and _protocol_matches(str(protocol), str(rule.get("protocol", "ANY")))
    )


def replay_rule_against_normal_traffic(
    rule: dict[str, Any],
    normal_flows_df: pd.DataFrame,
) -> dict[str, Any]:
    """Replay all recorded benign flows against a candidate rule and summarize collateral impact."""
    total_normal = int(len(normal_flows_df))
    if total_normal == 0:
        return {
            "total_normal_flows": 0,
            "blocked_normal_flows": 0,
            "impact_percent": 0.0,
            "risk_level": "CAUTION",
            "affected_services": [],
            "affected_hosts": [],
            "broken_flows_sample": [],
            "summary_text": (
                "No recorded normal traffic available yet. Load or upload baseline normal traffic "
                "to test whether this rule breaks genuine users."
            ),
        }

    broken_rows: list[dict[str, Any]] = []
    service_counts: Counter[str] = Counter()
    host_counts: Counter[str] = Counter()
    critical_hit = False

    for row in normal_flows_df.itertuples(index=False):
        if flow_matches_rule(row, rule):
            port_int = int(row.dst_port)
            svc = row.service_name or describe_port(port_int)
            service_counts[svc] += 1
            host_counts[str(row.src_ip)] += 1
            if port_int in CRITICAL_OFFICE_PORTS:
                critical_hit = True
            if len(broken_rows) < 25:
                broken_rows.append(
                    {
                        "src_ip": str(row.src_ip),
                        "dst_ip": str(row.dst_ip),
                        "dst_port": port_int,
                        "protocol": str(row.protocol),
                        "service_name": svc,
                        "packet_count": int(row.packet_count),
                        "byte_count": int(row.byte_count),
                        "impact_note": f"Would block genuine {svc} session from {row.src_ip} to {row.dst_ip}",
                    }
                )

    blocked_count = int(sum(service_counts.values()))
    impact_percent = round((blocked_count / total_normal) * 100.0, 2)

    if blocked_count == 0:
        risk_level = "SAFE"
        summary_text = (
            f"Safe to apply: replayed {total_normal} recorded normal sessions and 0 would be blocked."
        )
    elif impact_percent > 5.0 or critical_hit:
        risk_level = "HIGH_RISK"
        top_svcs = ", ".join(svc for svc, _ in service_counts.most_common(3))
        summary_text = (
            f"High risk! This rule would break {blocked_count} of {total_normal} normal sessions "
            f"({impact_percent}%), disrupting {top_svcs}."
        )
    else:
        risk_level = "CAUTION"
        top_svcs = ", ".join(svc for svc, _ in service_counts.most_common(2))
        summary_text = (
            f"Caution: this rule would block {blocked_count} of {total_normal} normal sessions "
            f"({impact_percent}%), affecting {top_svcs}."
        )

    affected_services = [
        {"service": svc, "count": cnt} for svc, cnt in service_counts.most_common(8)
    ]
    affected_hosts = [
        {"host": host, "count": cnt} for host, cnt in host_counts.most_common(8)
    ]

    return {
        "total_normal_flows": total_normal,
        "blocked_normal_flows": blocked_count,
        "impact_percent": impact_percent,
        "risk_level": risk_level,
        "affected_services": affected_services,
        "affected_hosts": affected_hosts,
        "broken_flows_sample": broken_rows,
        "summary_text": summary_text,
    }


def suggest_safer_alternative(
    rule: dict[str, Any],
    suspicious_flows_df: pd.DataFrame,
    normal_flows_df: pd.DataFrame,
) -> dict[str, Any] | None:
    """When a candidate rule breaks normal traffic, find a narrower rule that stops threats safely."""
    if suspicious_flows_df.empty:
        return None

    # Find suspicious flows that the current rule catches
    matched_threats = [
        row for row in suspicious_flows_df.itertuples(index=False) if flow_matches_rule(row, rule)
    ]
    if not matched_threats:
        return None

    threat_df = pd.DataFrame([row._asdict() for row in matched_threats])
    top_src = str(threat_df["src_ip"].mode().iloc[0])
    top_port = str(int(threat_df["dst_port"].mode().iloc[0]))
    top_proto = str(threat_df["protocol"].mode().iloc[0])

    candidates: list[dict[str, Any]] = []

    # Option A: Narrow to specific src_ip + dst_port + protocol
    candidates.append(
        {
            "src_ip": top_src,
            "dst_ip": "ANY",
            "dst_port": top_port,
            "protocol": top_proto,
            "reason": f"Narrow block to only {top_src} targeting {describe_port(int(top_port))} ({top_port}/{top_proto})",
        }
    )

    # Option B: If rule blocked ANY src_ip on a port (like port 80 DDoS), scope to the top attacker IP
    if str(rule.get("src_ip", "ANY")).upper() == "ANY":
        candidates.append(
            {
                "src_ip": top_src,
                "dst_ip": "ANY",
                "dst_port": "ANY",
                "protocol": "ANY",
                "reason": f"Block only attacker IP {top_src} instead of blocking port {rule.get('dst_port')} for everyone",
            }
        )

    best_option: dict[str, Any] | None = None
    best_blocked = float("inf")

    for cand in candidates:
        is_same = (
            cand["src_ip"] == str(rule.get("src_ip", "ANY"))
            and cand["dst_ip"] == str(rule.get("dst_ip", "ANY"))
            and cand["dst_port"] == str(rule.get("dst_port", "ANY"))
            and cand["protocol"] == str(rule.get("protocol", "ANY"))
        )
        if is_same:
            continue

        replay = replay_rule_against_normal_traffic(cand, normal_flows_df)
        if replay["blocked_normal_flows"] < best_blocked:
            best_blocked = replay["blocked_normal_flows"]
            best_option = {
                **cand,
                "rule_syntax": format_rule_syntax(
                    src_ip=cand["src_ip"],
                    dst_ip=cand["dst_ip"],
                    dst_port=cand["dst_port"],
                    protocol=cand["protocol"],
                ),
                "replay": replay,
            }

    return best_option
