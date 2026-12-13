"""SQLite persistence layer for SafeBlock."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

import pandas as pd


def utc_now_iso() -> str:
    """Return current UTC timestamp formatted cleanly."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


@contextmanager
def get_connection(db_path: Path | str) -> Iterator[sqlite3.Connection]:
    """Open a SQLite connection with row factory and foreign keys enabled."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path | str) -> None:
    """Initialize SQLite schema if it does not already exist."""
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS datasets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                source_type TEXT NOT NULL,
                filename TEXT NOT NULL,
                total_flows INTEGER NOT NULL DEFAULT 0,
                normal_flows INTEGER NOT NULL DEFAULT 0,
                suspicious_flows INTEGER NOT NULL DEFAULT 0,
                uploaded_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS traffic_flows (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                dataset_id INTEGER NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                src_port INTEGER NOT NULL DEFAULT 0,
                dst_port INTEGER NOT NULL DEFAULT 0,
                protocol TEXT NOT NULL DEFAULT 'TCP',
                service_name TEXT NOT NULL DEFAULT '',
                packet_count INTEGER NOT NULL DEFAULT 1,
                byte_count INTEGER NOT NULL DEFAULT 0,
                duration_ms REAL NOT NULL DEFAULT 0.0,
                packets_per_sec REAL NOT NULL DEFAULT 0.0,
                bytes_per_sec REAL NOT NULL DEFAULT 0.0,
                syn_count INTEGER NOT NULL DEFAULT 0,
                label TEXT NOT NULL DEFAULT 'BENIGN',
                is_normal INTEGER NOT NULL DEFAULT 1,
                threat_reason TEXT NOT NULL DEFAULT '',
                timestamp TEXT NOT NULL DEFAULT '',
                FOREIGN KEY (dataset_id) REFERENCES datasets(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_flows_is_normal
                ON traffic_flows(is_normal);
            CREATE INDEX IF NOT EXISTS idx_flows_src_dst
                ON traffic_flows(src_ip, dst_ip, dst_port);

            CREATE TABLE IF NOT EXISTS firewall_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                description TEXT NOT NULL,
                src_ip TEXT NOT NULL DEFAULT 'ANY',
                dst_ip TEXT NOT NULL DEFAULT 'ANY',
                dst_port TEXT NOT NULL DEFAULT 'ANY',
                protocol TEXT NOT NULL DEFAULT 'ANY',
                action TEXT NOT NULL DEFAULT 'BLOCK',
                rule_syntax TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'suggested',
                threat_category TEXT NOT NULL DEFAULT '',
                confidence REAL NOT NULL DEFAULT 0.0,
                source_dataset_id INTEGER,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (source_dataset_id) REFERENCES datasets(id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS replay_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_id INTEGER NOT NULL,
                total_normal_flows INTEGER NOT NULL DEFAULT 0,
                blocked_normal_flows INTEGER NOT NULL DEFAULT 0,
                impact_percent REAL NOT NULL DEFAULT 0.0,
                risk_level TEXT NOT NULL DEFAULT 'SAFE',
                affected_services_json TEXT NOT NULL DEFAULT '[]',
                affected_hosts_json TEXT NOT NULL DEFAULT '[]',
                broken_flows_sample_json TEXT NOT NULL DEFAULT '[]',
                summary_text TEXT NOT NULL DEFAULT '',
                replayed_at TEXT NOT NULL,
                FOREIGN KEY (rule_id) REFERENCES firewall_rules(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS rule_audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_id INTEGER,
                event_type TEXT NOT NULL,
                details TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                FOREIGN KEY (rule_id) REFERENCES firewall_rules(id) ON DELETE CASCADE
            );
            """
        )


def clear_all_data(db_path: Path | str) -> None:
    """Remove all datasets, flows, rules, replays, and audit logs."""
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            DELETE FROM rule_audit_log;
            DELETE FROM replay_results;
            DELETE FROM firewall_rules;
            DELETE FROM traffic_flows;
            DELETE FROM datasets;
            """
        )


def insert_dataset(
    db_path: Path | str,
    name: str,
    source_type: str,
    filename: str,
    flows_df: pd.DataFrame,
) -> int:
    """Insert a dataset and its normalized flows in a single transaction."""
    now = utc_now_iso()
    total_flows = int(len(flows_df))
    normal_flows = int((flows_df["is_normal"] == 1).sum()) if total_flows else 0
    suspicious_flows = total_flows - normal_flows

    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO datasets (
                name, source_type, filename, total_flows,
                normal_flows, suspicious_flows, uploaded_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (name, source_type, filename, total_flows, normal_flows, suspicious_flows, now),
        )
        dataset_id = int(cursor.lastrowid)

        if total_flows > 0:
            rows = [
                (
                    dataset_id,
                    str(r.src_ip),
                    str(r.dst_ip),
                    int(r.src_port),
                    int(r.dst_port),
                    str(r.protocol),
                    str(r.service_name),
                    int(r.packet_count),
                    int(r.byte_count),
                    float(r.duration_ms),
                    float(r.packets_per_sec),
                    float(r.bytes_per_sec),
                    int(r.syn_count),
                    str(r.label),
                    int(r.is_normal),
                    str(r.threat_reason),
                    str(r.timestamp or now),
                )
                for r in flows_df.itertuples(index=False)
            ]
            conn.executemany(
                """
                INSERT INTO traffic_flows (
                    dataset_id, src_ip, dst_ip, src_port, dst_port, protocol,
                    service_name, packet_count, byte_count, duration_ms,
                    packets_per_sec, bytes_per_sec, syn_count, label,
                    is_normal, threat_reason, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )

    return dataset_id


def get_datasets(db_path: Path | str) -> list[dict[str, Any]]:
    """Return all uploaded/loaded traffic datasets ordered newest first."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM datasets ORDER BY id DESC"
        ).fetchall()
    return [dict(row) for row in rows]


def get_flows(
    db_path: Path | str,
    is_normal: int | None = None,
    dataset_id: int | None = None,
    limit: int = 200,
) -> list[dict[str, Any]]:
    """Query traffic flows with optional normal/suspicious and dataset filters."""
    clauses: list[str] = []
    params: list[Any] = []
    if is_normal is not None:
        clauses.append("is_normal = ?")
        params.append(int(is_normal))
    if dataset_id is not None:
        clauses.append("dataset_id = ?")
        params.append(int(dataset_id))

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(int(limit))

    with get_connection(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT tf.*, d.name AS dataset_name
            FROM traffic_flows tf
            JOIN datasets d ON d.id = tf.dataset_id
            {where_sql}
            ORDER BY tf.is_normal ASC, tf.id DESC
            LIMIT ?
            """,
            params,
        ).fetchall()
    return [dict(row) for row in rows]


def get_flows_df(db_path: Path | str, is_normal: int | None = None) -> pd.DataFrame:
    """Return traffic flows as a Pandas DataFrame for analysis and replay."""
    query = "SELECT * FROM traffic_flows"
    params: list[Any] = []
    if is_normal is not None:
        query += " WHERE is_normal = ?"
        params.append(int(is_normal))

    with get_connection(db_path) as conn:
        return pd.read_sql_query(query, conn, params=params)


def format_rule_syntax(
    src_ip: str = "ANY",
    dst_ip: str = "ANY",
    dst_port: str = "ANY",
    protocol: str = "ANY",
    action: str = "BLOCK",
) -> str:
    """Render an easy-to-read ufw/iptables-style firewall rule preview."""
    proto = protocol.lower() if protocol != "ANY" else "any"
    src = src_ip if src_ip != "ANY" else "any"
    dst = dst_ip if dst_ip != "ANY" else "any"
    port_part = f" port {dst_port}" if dst_port != "ANY" else ""
    verb = "deny" if action.upper() == "BLOCK" else "allow"
    return f"ufw {verb} proto {proto} from {src} to {dst}{port_part}"


def insert_rule(db_path: Path | str, rule: dict[str, Any]) -> int:
    """Insert a suggested or custom firewall rule, deduplicating active/suggested rules."""
    now = utc_now_iso()
    src_ip = str(rule.get("src_ip", "ANY"))
    dst_ip = str(rule.get("dst_ip", "ANY"))
    dst_port = str(rule.get("dst_port", "ANY"))
    protocol = str(rule.get("protocol", "ANY"))
    action = str(rule.get("action", "BLOCK")).upper()
    rule_syntax = rule.get("rule_syntax") or format_rule_syntax(
        src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port, protocol=protocol, action=action
    )

    with get_connection(db_path) as conn:
        existing = conn.execute(
            """
            SELECT id FROM firewall_rules
            WHERE src_ip = ? AND dst_ip = ? AND dst_port = ? AND protocol = ?
              AND status IN ('suggested', 'approved')
            LIMIT 1
            """,
            (src_ip, dst_ip, dst_port, protocol),
        ).fetchone()
        if existing:
            return int(existing["id"])

        cursor = conn.execute(
            """
            INSERT INTO firewall_rules (
                name, description, src_ip, dst_ip, dst_port, protocol,
                action, rule_syntax, status, threat_category, confidence,
                source_dataset_id, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(rule["name"]),
                str(rule["description"]),
                src_ip,
                dst_ip,
                dst_port,
                protocol,
                action,
                rule_syntax,
                str(rule.get("status", "suggested")),
                str(rule.get("threat_category", "Suspicious Traffic")),
                float(rule.get("confidence", 0.85)),
                rule.get("source_dataset_id"),
                now,
                now,
            ),
        )
        rule_id = int(cursor.lastrowid)
        conn.execute(
            """
            INSERT INTO rule_audit_log (rule_id, event_type, details, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (rule_id, "SUGGESTED", f"Created rule: {rule['name']}", now),
        )
        return rule_id


def _deserialize_replay(row: sqlite3.Row | dict[str, Any] | None) -> dict[str, Any] | None:
    if not row:
        return None
    data = dict(row)
    for key, json_key in (
        ("affected_services", "affected_services_json"),
        ("affected_hosts", "affected_hosts_json"),
        ("broken_flows_sample", "broken_flows_sample_json"),
    ):
        try:
            data[key] = json.loads(data.get(json_key) or "[]")
        except json.JSONDecodeError:
            data[key] = []
    return data


def get_rules(db_path: Path | str, status: str | None = None) -> list[dict[str, Any]]:
    """Return firewall rules enriched with their most recent replay result."""
    where_sql = "WHERE r.status = ?" if status else ""
    params: list[Any] = [status] if status else []

    with get_connection(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT r.*,
                   rr.id AS replay_id,
                   rr.total_normal_flows,
                   rr.blocked_normal_flows,
                   rr.impact_percent,
                   rr.risk_level,
                   rr.affected_services_json,
                   rr.affected_hosts_json,
                   rr.broken_flows_sample_json,
                   rr.summary_text,
                   rr.replayed_at
            FROM firewall_rules r
            LEFT JOIN replay_results rr
              ON rr.id = (
                  SELECT id FROM replay_results
                  WHERE rule_id = r.id
                  ORDER BY id DESC
                  LIMIT 1
              )
            {where_sql}
            ORDER BY
                CASE r.status
                    WHEN 'suggested' THEN 1
                    WHEN 'approved' THEN 2
                    WHEN 'undone' THEN 3
                    WHEN 'rejected' THEN 4
                    ELSE 5
                END,
                r.id DESC
            """,
            params,
        ).fetchall()

    results: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        if item.get("replay_id") is not None:
            replay_data = _deserialize_replay(item)
            item["replay"] = replay_data
        else:
            item["replay"] = None
        results.append(item)
    return results


def get_rule(db_path: Path | str, rule_id: int) -> dict[str, Any] | None:
    """Return a single firewall rule with its latest replay result."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM firewall_rules WHERE id = ?", (int(rule_id),)
        ).fetchone()
        if not row:
            return None
        replay_row = conn.execute(
            "SELECT * FROM replay_results WHERE rule_id = ? ORDER BY id DESC LIMIT 1",
            (int(rule_id),),
        ).fetchone()

    rule_dict = dict(row)
    rule_dict["replay"] = _deserialize_replay(replay_row)
    return rule_dict


def update_rule_scope(
    db_path: Path | str,
    rule_id: int,
    src_ip: str,
    dst_ip: str,
    dst_port: str,
    protocol: str,
    name: str | None = None,
    description: str | None = None,
) -> None:
    """Update a rule's matching fields (e.g. narrowing scope in the Trial Room)."""
    now = utc_now_iso()
    syntax = format_rule_syntax(src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port, protocol=protocol)

    with get_connection(db_path) as conn:
        current = conn.execute(
            "SELECT name, description FROM firewall_rules WHERE id = ?", (int(rule_id),)
        ).fetchone()
        if not current:
            return
        new_name = name if name is not None else current["name"]
        new_desc = description if description is not None else current["description"]
        conn.execute(
            """
            UPDATE firewall_rules
            SET name = ?, description = ?, src_ip = ?, dst_ip = ?,
                dst_port = ?, protocol = ?, rule_syntax = ?, updated_at = ?
            WHERE id = ?
            """,
            (new_name, new_desc, src_ip, dst_ip, dst_port, protocol, syntax, now, int(rule_id)),
        )
        conn.execute(
            """
            INSERT INTO rule_audit_log (rule_id, event_type, details, created_at)
            VALUES (?, 'CUSTOMIZED', ?, ?)
            """,
            (int(rule_id), f"Updated rule scope to: {syntax}", now),
        )


def save_replay_result(db_path: Path | str, rule_id: int, replay: dict[str, Any]) -> int:
    """Persist a normal-traffic replay simulation result and log the test."""
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO replay_results (
                rule_id, total_normal_flows, blocked_normal_flows, impact_percent,
                risk_level, affected_services_json, affected_hosts_json,
                broken_flows_sample_json, summary_text, replayed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                int(rule_id),
                int(replay["total_normal_flows"]),
                int(replay["blocked_normal_flows"]),
                float(replay["impact_percent"]),
                str(replay["risk_level"]),
                json.dumps(replay.get("affected_services", [])),
                json.dumps(replay.get("affected_hosts", [])),
                json.dumps(replay.get("broken_flows_sample", [])),
                str(replay.get("summary_text", "")),
                now,
            ),
        )
        replay_id = int(cursor.lastrowid)
        conn.execute(
            """
            INSERT INTO rule_audit_log (rule_id, event_type, details, created_at)
            VALUES (?, 'REPLAYED', ?, ?)
            """,
            (
                int(rule_id),
                f"Trial Room replay: {replay['risk_level']} "
                f"({replay['blocked_normal_flows']}/{replay['total_normal_flows']} normal flows affected)",
                now,
            ),
        )
    return replay_id


def update_rule_status(
    db_path: Path | str,
    rule_id: int,
    new_status: str,
    details: str | None = None,
) -> None:
    """Transition a firewall rule status (approved, rejected, undone, suggested) and audit it."""
    allowed = {"suggested", "approved", "rejected", "undone"}
    if new_status not in allowed:
        raise ValueError(f"Unsupported rule status: {new_status}")

    now = utc_now_iso()
    event_map = {
        "approved": "APPROVED",
        "rejected": "REJECTED",
        "undone": "UNDONE",
        "suggested": "RESTORED",
    }
    event_type = event_map[new_status]
    detail_msg = details or f"Rule status changed to {new_status}"

    with get_connection(db_path) as conn:
        conn.execute(
            "UPDATE firewall_rules SET status = ?, updated_at = ? WHERE id = ?",
            (new_status, now, int(rule_id)),
        )
        conn.execute(
            """
            INSERT INTO rule_audit_log (rule_id, event_type, details, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (int(rule_id), event_type, detail_msg, now),
        )


def get_audit_log(db_path: Path | str, limit: int = 100) -> list[dict[str, Any]]:
    """Return chronological audit trail joined with rule metadata."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT l.*, r.name AS rule_name, r.rule_syntax, r.status AS current_status
            FROM rule_audit_log l
            LEFT JOIN firewall_rules r ON r.id = l.rule_id
            ORDER BY l.id DESC
            LIMIT ?
            """,
            (int(limit),),
        ).fetchall()
    return [dict(row) for row in rows]


def get_dashboard_stats(db_path: Path | str) -> dict[str, int]:
    """Compute summary KPI counts for the SafeBlock dashboard."""
    with get_connection(db_path) as conn:
        flow_counts = conn.execute(
            """
            SELECT
                COUNT(*) AS total_flows,
                COALESCE(SUM(CASE WHEN is_normal = 1 THEN 1 ELSE 0 END), 0) AS normal_flows,
                COALESCE(SUM(CASE WHEN is_normal = 0 THEN 1 ELSE 0 END), 0) AS suspicious_flows
            FROM traffic_flows
            """
        ).fetchone()
        rule_counts = conn.execute(
            """
            SELECT
                COALESCE(SUM(CASE WHEN status = 'suggested' THEN 1 ELSE 0 END), 0) AS suggested_rules,
                COALESCE(SUM(CASE WHEN status = 'approved' THEN 1 ELSE 0 END), 0) AS approved_rules,
                COALESCE(SUM(CASE WHEN status = 'rejected' THEN 1 ELSE 0 END), 0) AS rejected_rules,
                COALESCE(SUM(CASE WHEN status = 'undone' THEN 1 ELSE 0 END), 0) AS undone_rules
            FROM firewall_rules
            """
        ).fetchone()
        dataset_count = conn.execute("SELECT COUNT(*) AS cnt FROM datasets").fetchone()

    return {
        "total_flows": int(flow_counts["total_flows"]),
        "normal_flows": int(flow_counts["normal_flows"]),
        "suspicious_flows": int(flow_counts["suspicious_flows"]),
        "suggested_rules": int(rule_counts["suggested_rules"]),
        "approved_rules": int(rule_counts["approved_rules"]),
        "rejected_rules": int(rule_counts["rejected_rules"]),
        "undone_rules": int(rule_counts["undone_rules"]),
        "datasets": int(dataset_count["cnt"]),
    }
