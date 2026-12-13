"""Suspicious traffic detection and firewall rule suggestion engine."""

from __future__ import annotations

from typing import Any

import pandas as pd

from safeblock.db import format_rule_syntax
from safeblock.traffic_loader import describe_port


def _build_rule_candidate(
    name: str,
    description: str,
    src_ip: str,
    dst_ip: str,
    dst_port: str,
    protocol: str,
    threat_category: str,
    confidence: float,
    dataset_id: int | None,
) -> dict[str, Any]:
    return {
        "name": name,
        "description": description,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "protocol": protocol,
        "action": "BLOCK",
        "rule_syntax": format_rule_syntax(
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=dst_port,
            protocol=protocol,
            action="BLOCK",
        ),
        "status": "suggested",
        "threat_category": threat_category,
        "confidence": round(confidence, 2),
        "source_dataset_id": dataset_id,
    }


def generate_rule_suggestions(
    flows_df: pd.DataFrame,
    dataset_id: int | None = None,
) -> list[dict[str, Any]]:
    """Analyze suspicious flows and propose human-readable firewall rules."""
    if flows_df.empty:
        return []

    suspicious = flows_df[flows_df["is_normal"] == 0]
    if suspicious.empty:
        return []

    suggestions: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str, str]] = set()

    # Group suspicious flows by attack label first so distributed attacks vs single-host attacks
    # produce realistic firewall rule proposals (including overly broad ones that need the Trial Room!)
    for label, label_group in suspicious.groupby("label"):
        label_str = str(label)
        unique_srcs = label_group["src_ip"].nunique()
        unique_ports = label_group["dst_port"].nunique()
        top_port = int(label_group["dst_port"].mode().iloc[0])
        top_proto = str(label_group["protocol"].mode().iloc[0])
        flow_count = len(label_group)
        service_label = describe_port(top_port)

        # Case 1: Distributed flood / DDoS from >= 3 distinct source IPs targeting one service port.
        # Naive firewall rule suggests blocking the targeted port, which the Trial Room checks!
        if unique_srcs >= 3 and unique_ports <= 2 and top_port > 0:
            key = ("ANY", "ANY", str(top_port), top_proto)
            if key not in seen_keys:
                seen_keys.add(key)
                suggestions.append(
                    _build_rule_candidate(
                        name=f"Block {service_label} port {top_port} ({label_str})",
                        description=(
                            f"Detected {flow_count} {label_str} flows from {unique_srcs} external hosts "
                            f"targeting {service_label} (port {top_port}/{top_proto}). "
                            f"Test in the Trial Room before applying to verify normal users are not locked out."
                        ),
                        src_ip="ANY",
                        dst_ip="ANY",
                        dst_port=str(top_port),
                        protocol=top_proto,
                        threat_category=label_str,
                        confidence=min(0.96, 0.72 + flow_count * 0.01),
                        dataset_id=dataset_id,
                    )
                )
            continue

        # Case 2: Single/few source IPs attacking -> propose blocking per source IP
        for src_ip, src_group in label_group.groupby("src_ip"):
            src_str = str(src_ip)
            src_ports_targeted = src_group["dst_port"].nunique()
            src_flow_count = len(src_group)
            primary_port = int(src_group["dst_port"].mode().iloc[0])
            primary_proto = str(src_group["protocol"].mode().iloc[0])
            target_service = describe_port(primary_port)

            if src_ports_targeted >= 4:
                # Port scan across many ports -> broad source IP block
                key = (src_str, "ANY", "ANY", "ANY")
                if key not in seen_keys:
                    seen_keys.add(key)
                    suggestions.append(
                        _build_rule_candidate(
                            name=f"Block scanner host {src_str}",
                            description=(
                                f"{src_str} probed {src_ports_targeted} ports ({src_flow_count} flows, "
                                f"{label_str}). Blocking all traffic from this host."
                            ),
                            src_ip=src_str,
                            dst_ip="ANY",
                            dst_port="ANY",
                            protocol="ANY",
                            threat_category=label_str,
                            confidence=min(0.98, 0.78 + src_ports_targeted * 0.015),
                            dataset_id=dataset_id,
                        )
                    )
            else:
                # Targeted attack (e.g. SSH brute force / Web attack) from a specific host:
                # Suggest blocking the source host broadly first so the Trial Room warns if
                # that host also sends legitimate office/lab traffic!
                key = (src_str, "ANY", "ANY", "ANY")
                if key not in seen_keys:
                    seen_keys.add(key)
                    suggestions.append(
                        _build_rule_candidate(
                            name=f"Block host {src_str} ({label_str})",
                            description=(
                                f"{src_str} sent {src_flow_count} suspicious {label_str} flows "
                                f"toward {target_service} (port {primary_port}/{primary_proto}). "
                                f"Replay normal traffic to confirm blocking {src_str} won't disrupt legitimate work."
                            ),
                            src_ip=src_str,
                            dst_ip="ANY",
                            dst_port="ANY",
                            protocol="ANY",
                            threat_category=label_str,
                            confidence=min(0.94, 0.75 + src_flow_count * 0.015),
                            dataset_id=dataset_id,
                        )
                    )

    return suggestions
