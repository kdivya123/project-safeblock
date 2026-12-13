"""SafeBlock Flask web application — A trial room for firewall rules."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from flask import Flask, flash, jsonify, redirect, render_template, request, url_for
from werkzeug.utils import secure_filename

import config
from safeblock import db
from safeblock.detector import generate_rule_suggestions
from safeblock.replay_engine import (
    replay_rule_against_normal_traffic,
    suggest_safer_alternative,
)
from safeblock.sample_data import ensure_sample_cic_ids2017_csv, ensure_sample_pcap
from safeblock.traffic_loader import load_cic_ids2017_csv, load_pcap_file


def _ingest_and_analyze(
    db_path: Path | str,
    name: str,
    source_type: str,
    filename: str,
    flows_df,
) -> dict[str, int]:
    """Store flows in SQLite, generate rule suggestions, and pre-run Trial Room replays."""
    dataset_id = db.insert_dataset(
        db_path=db_path,
        name=name,
        source_type=source_type,
        filename=filename,
        flows_df=flows_df,
    )
    suggestions = generate_rule_suggestions(flows_df, dataset_id=dataset_id)
    normal_df = db.get_flows_df(db_path, is_normal=1)

    created_rules = 0
    for rule_candidate in suggestions:
        rule_id = db.insert_rule(db_path, rule_candidate)
        created_rules += 1
        rule_record = db.get_rule(db_path, rule_id)
        if rule_record:
            replay = replay_rule_against_normal_traffic(rule_record, normal_df)
            db.save_replay_result(db_path, rule_id, replay)

    # Re-evaluate any existing suggested rules against the updated normal baseline
    for existing in db.get_rules(db_path, status="suggested"):
        replay = replay_rule_against_normal_traffic(existing, normal_df)
        db.save_replay_result(db_path, existing["id"], replay)

    return {
        "dataset_id": dataset_id,
        "total_flows": int(len(flows_df)),
        "normal_flows": int((flows_df["is_normal"] == 1).sum()) if len(flows_df) else 0,
        "suspicious_flows": int((flows_df["is_normal"] == 0).sum()) if len(flows_df) else 0,
        "rules_suggested": created_rules,
    }


def load_demo_cic_dataset(db_path: Path | str) -> dict[str, int]:
    """Ensure sample CIC-IDS2017 CSV exists and ingest it into SafeBlock."""
    csv_path = ensure_sample_cic_ids2017_csv()
    flows_df = load_cic_ids2017_csv(csv_path)
    return _ingest_and_analyze(
        db_path=db_path,
        name="CIC-IDS2017 Office & Lab Sample",
        source_type="cic_ids2017_csv",
        filename=csv_path.name,
        flows_df=flows_df,
    )


def load_demo_pcap_dataset(db_path: Path | str) -> dict[str, int]:
    """Ensure sample Scapy PCAP exists and ingest it into SafeBlock."""
    pcap_path = ensure_sample_pcap()
    flows_df = load_pcap_file(pcap_path, baseline_normal=False)
    return _ingest_and_analyze(
        db_path=db_path,
        name="Office Lab Packet Capture (PCAP)",
        source_type="pcap",
        filename=pcap_path.name,
        flows_df=flows_df,
    )


def create_app(
    db_path: Path | str | None = None,
    auto_seed: bool = True,
) -> Flask:
    """Application factory for SafeBlock."""
    app = Flask(__name__)
    app.config["SECRET_KEY"] = config.SECRET_KEY
    app.config["MAX_CONTENT_LENGTH"] = config.MAX_CONTENT_LENGTH
    resolved_db = Path(db_path) if db_path else config.DATABASE_PATH
    app.config["DATABASE_PATH"] = resolved_db

    config.UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
    db.init_db(resolved_db)

    if auto_seed:
        stats = db.get_dashboard_stats(resolved_db)
        if stats["datasets"] == 0:
            load_demo_cic_dataset(resolved_db)

    @app.context_processor
    def inject_nav_stats() -> dict[str, Any]:
        return {"nav_stats": db.get_dashboard_stats(app.config["DATABASE_PATH"])}

    @app.route("/")
    def dashboard():
        db_file = app.config["DATABASE_PATH"]
        stats = db.get_dashboard_stats(db_file)
        suggested_rules = db.get_rules(db_file, status="suggested")
        approved_rules = db.get_rules(db_file, status="approved")
        recent_suspicious = db.get_flows(db_file, is_normal=0, limit=8)
        return render_template(
            "dashboard.html",
            stats=stats,
            suggested_rules=suggested_rules,
            approved_rules=approved_rules,
            recent_suspicious=recent_suspicious,
        )

    @app.route("/trial/<int:rule_id>")
    def trial_room(rule_id: int):
        db_file = app.config["DATABASE_PATH"]
        rule = db.get_rule(db_file, rule_id)
        if not rule:
            flash("Firewall rule not found.", "error")
            return redirect(url_for("dashboard"))

        normal_df = db.get_flows_df(db_file, is_normal=1)
        suspicious_df = db.get_flows_df(db_file, is_normal=0)

        if rule["replay"] is None:
            replay = replay_rule_against_normal_traffic(rule, normal_df)
            db.save_replay_result(db_file, rule_id, replay)
            rule = db.get_rule(db_file, rule_id)

        safer_alt = None
        if rule and rule["replay"] and rule["replay"]["blocked_normal_flows"] > 0:
            safer_alt = suggest_safer_alternative(rule, suspicious_df, normal_df)

        return render_template(
            "trial_room.html",
            rule=rule,
            safer_alt=safer_alt,
        )

    @app.route("/trial/<int:rule_id>/retest", methods=["POST"])
    def retest_rule(rule_id: int):
        db_file = app.config["DATABASE_PATH"]
        rule = db.get_rule(db_file, rule_id)
        if not rule:
            flash("Firewall rule not found.", "error")
            return redirect(url_for("dashboard"))

        src_ip = (request.form.get("src_ip") or "ANY").strip() or "ANY"
        dst_ip = (request.form.get("dst_ip") or "ANY").strip() or "ANY"
        dst_port = (request.form.get("dst_port") or "ANY").strip() or "ANY"
        protocol = (request.form.get("protocol") or "ANY").strip().upper() or "ANY"

        db.update_rule_scope(
            db_file,
            rule_id=rule_id,
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=dst_port,
            protocol=protocol,
        )
        updated_rule = db.get_rule(db_file, rule_id)
        normal_df = db.get_flows_df(db_file, is_normal=1)
        replay = replay_rule_against_normal_traffic(updated_rule, normal_df)
        db.save_replay_result(db_file, rule_id, replay)

        flash(
            f"Trial Room replay updated: {replay['blocked_normal_flows']} of "
            f"{replay['total_normal_flows']} normal sessions affected ({replay['risk_level']}).",
            "info" if replay["risk_level"] == "SAFE" else "warning",
        )
        return redirect(url_for("trial_room", rule_id=rule_id))

    @app.route("/trial/<int:rule_id>/apply-safer", methods=["POST"])
    def apply_safer_scope(rule_id: int):
        db_file = app.config["DATABASE_PATH"]
        rule = db.get_rule(db_file, rule_id)
        if not rule:
            flash("Firewall rule not found.", "error")
            return redirect(url_for("dashboard"))

        normal_df = db.get_flows_df(db_file, is_normal=1)
        suspicious_df = db.get_flows_df(db_file, is_normal=0)
        safer = suggest_safer_alternative(rule, suspicious_df, normal_df)
        if not safer:
            flash("No narrower alternative could be computed automatically.", "warning")
            return redirect(url_for("trial_room", rule_id=rule_id))

        db.update_rule_scope(
            db_file,
            rule_id=rule_id,
            src_ip=safer["src_ip"],
            dst_ip=safer["dst_ip"],
            dst_port=safer["dst_port"],
            protocol=safer["protocol"],
            description=f"{rule['description']} [Scoped safely: {safer['reason']}]",
        )
        updated_rule = db.get_rule(db_file, rule_id)
        replay = replay_rule_against_normal_traffic(updated_rule, normal_df)
        db.save_replay_result(db_file, rule_id, replay)

        flash("Applied safer narrow scope and re-verified against recorded normal traffic.", "success")
        return redirect(url_for("trial_room", rule_id=rule_id))

    @app.route("/rules/custom", methods=["POST"])
    def create_custom_rule():
        db_file = app.config["DATABASE_PATH"]
        name = (request.form.get("name") or "").strip() or "Custom Firewall Rule"
        src_ip = (request.form.get("src_ip") or "ANY").strip() or "ANY"
        dst_ip = (request.form.get("dst_ip") or "ANY").strip() or "ANY"
        dst_port = (request.form.get("dst_port") or "ANY").strip() or "ANY"
        protocol = (request.form.get("protocol") or "ANY").strip().upper() or "ANY"

        rule_id = db.insert_rule(
            db_file,
            {
                "name": name,
                "description": f"Custom rule created for Trial Room testing ({src_ip} -> {dst_ip}:{dst_port}/{protocol}).",
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "protocol": protocol,
                "threat_category": "Custom Test",
                "confidence": 1.0,
            },
        )
        rule = db.get_rule(db_file, rule_id)
        normal_df = db.get_flows_df(db_file, is_normal=1)
        replay = replay_rule_against_normal_traffic(rule, normal_df)
        db.save_replay_result(db_file, rule_id, replay)
        flash("Custom rule created and replayed in the Trial Room.", "info")
        return redirect(url_for("trial_room", rule_id=rule_id))

    @app.route("/rules/<int:rule_id>/approve", methods=["POST"])
    def approve_rule(rule_id: int):
        db_file = app.config["DATABASE_PATH"]
        rule = db.get_rule(db_file, rule_id)
        if not rule:
            flash("Firewall rule not found.", "error")
            return redirect(url_for("dashboard"))

        # Ensure a replay exists before approval
        if rule["replay"] is None:
            normal_df = db.get_flows_df(db_file, is_normal=1)
            replay = replay_rule_against_normal_traffic(rule, normal_df)
            db.save_replay_result(db_file, rule_id, replay)

        db.update_rule_status(
            db_file,
            rule_id,
            "approved",
            details=f"Approved & applied rule: {rule['rule_syntax']}",
        )
        flash(f"Rule '{rule['name']}' approved and active. You can undo it anytime.", "success")
        return redirect(request.referrer or url_for("dashboard"))

    @app.route("/rules/<int:rule_id>/reject", methods=["POST"])
    def reject_rule(rule_id: int):
        db_file = app.config["DATABASE_PATH"]
        rule = db.get_rule(db_file, rule_id)
        if not rule:
            flash("Firewall rule not found.", "error")
            return redirect(url_for("dashboard"))

        db.update_rule_status(
            db_file,
            rule_id,
            "rejected",
            details=f"Rejected rule after review: {rule['rule_syntax']}",
        )
        flash(f"Rule '{rule['name']}' rejected and will not be applied.", "info")
        return redirect(request.referrer or url_for("dashboard"))

    @app.route("/rules/<int:rule_id>/undo", methods=["POST"])
    def undo_rule(rule_id: int):
        db_file = app.config["DATABASE_PATH"]
        rule = db.get_rule(db_file, rule_id)
        if not rule:
            flash("Firewall rule not found.", "error")
            return redirect(url_for("dashboard"))

        db.update_rule_status(
            db_file,
            rule_id,
            "undone",
            details=f"Undid active rule (rolled back): {rule['rule_syntax']}",
        )
        flash(f"Rule '{rule['name']}' has been undone and traffic is restored.", "warning")
        return redirect(request.referrer or url_for("dashboard"))

    @app.route("/rules/<int:rule_id>/restore", methods=["POST"])
    def restore_to_trial(rule_id: int):
        db_file = app.config["DATABASE_PATH"]
        rule = db.get_rule(db_file, rule_id)
        if not rule:
            flash("Firewall rule not found.", "error")
            return redirect(url_for("history"))

        db.update_rule_status(
            db_file,
            rule_id,
            "suggested",
            details=f"Returned rule to Trial Room for re-evaluation: {rule['rule_syntax']}",
        )
        flash(f"Rule '{rule['name']}' moved back to the Trial Room.", "info")
        return redirect(url_for("trial_room", rule_id=rule_id))

    @app.route("/traffic")
    def traffic_view():
        db_file = app.config["DATABASE_PATH"]
        filter_mode = request.args.get("filter", "all")
        is_normal = None
        if filter_mode == "normal":
            is_normal = 1
        elif filter_mode == "suspicious":
            is_normal = 0

        datasets = db.get_datasets(db_file)
        flows = db.get_flows(db_file, is_normal=is_normal, limit=150)
        return render_template(
            "traffic.html",
            datasets=datasets,
            flows=flows,
            filter_mode=filter_mode,
        )

    @app.route("/traffic/upload", methods=["POST"])
    def upload_traffic():
        db_file = app.config["DATABASE_PATH"]
        uploaded = request.files.get("traffic_file")
        if not uploaded or not uploaded.filename:
            flash("Please choose a CIC-IDS2017 CSV or .pcap/.pcapng file to upload.", "error")
            return redirect(url_for("traffic_view"))

        safe_name = secure_filename(uploaded.filename)
        ext = Path(safe_name).suffix.lower()
        if ext not in {".csv", ".pcap", ".pcapng"}:
            flash("Unsupported file format. Please upload a .csv, .pcap, or .pcapng file.", "error")
            return redirect(url_for("traffic_view"))

        save_path = config.UPLOADS_DIR / safe_name
        uploaded.save(save_path)
        dataset_name = (request.form.get("dataset_name") or "").strip() or safe_name
        baseline_normal = request.form.get("baseline_normal") == "on"

        try:
            if ext == ".csv":
                flows_df = load_cic_ids2017_csv(save_path)
                if baseline_normal and not flows_df.empty:
                    flows_df["is_normal"] = 1
                    flows_df["label"] = "BENIGN"
                    flows_df["threat_reason"] = ""
                source_type = "cic_ids2017_csv"
            else:
                flows_df = load_pcap_file(save_path, baseline_normal=baseline_normal)
                source_type = "pcap"

            if flows_df.empty:
                flash("No valid IP flows were found in the uploaded file.", "warning")
                return redirect(url_for("traffic_view"))

            summary = _ingest_and_analyze(
                db_path=db_file,
                name=dataset_name,
                source_type=source_type,
                filename=safe_name,
                flows_df=flows_df,
            )
            flash(
                f"Loaded '{dataset_name}': {summary['total_flows']} flows "
                f"({summary['normal_flows']} normal, {summary['suspicious_flows']} suspicious). "
                f"Suggested {summary['rules_suggested']} rule(s).",
                "success",
            )
        except Exception as exc:
            flash(f"Failed to parse traffic file: {exc}", "error")

        return redirect(url_for("traffic_view"))

    @app.route("/traffic/load-sample/<sample_kind>", methods=["POST"])
    def load_sample_route(sample_kind: str):
        db_file = app.config["DATABASE_PATH"]
        if sample_kind == "cic":
            summary = load_demo_cic_dataset(db_file)
            flash(
                f"Loaded CIC-IDS2017 sample ({summary['total_flows']} flows, "
                f"{summary['suspicious_flows']} suspicious).",
                "success",
            )
        elif sample_kind == "pcap":
            summary = load_demo_pcap_dataset(db_file)
            flash(
                f"Loaded Scapy PCAP office capture ({summary['total_flows']} flows, "
                f"{summary['suspicious_flows']} suspicious).",
                "success",
            )
        elif sample_kind == "reset":
            db.clear_all_data(db_file)
            summary = load_demo_cic_dataset(db_file)
            flash(
                f"Reset database and reloaded clean CIC-IDS2017 sample ({summary['total_flows']} flows).",
                "info",
            )
        else:
            flash("Unknown sample dataset requested.", "error")
        return redirect(url_for("traffic_view"))

    @app.route("/history")
    def history():
        db_file = app.config["DATABASE_PATH"]
        all_rules = db.get_rules(db_file)
        audit_entries = db.get_audit_log(db_file, limit=120)
        return render_template(
            "history.html",
            all_rules=all_rules,
            audit_entries=audit_entries,
        )

    @app.route("/api/stats")
    def api_stats():
        return jsonify(db.get_dashboard_stats(app.config["DATABASE_PATH"]))

    @app.route("/api/replay-preview", methods=["POST"])
    def api_replay_preview():
        payload = request.get_json(silent=True) or {}
        candidate = {
            "src_ip": payload.get("src_ip", "ANY"),
            "dst_ip": payload.get("dst_ip", "ANY"),
            "dst_port": str(payload.get("dst_port", "ANY")),
            "protocol": str(payload.get("protocol", "ANY")).upper(),
        }
        normal_df = db.get_flows_df(app.config["DATABASE_PATH"], is_normal=1)
        result = replay_rule_against_normal_traffic(candidate, normal_df)
        return jsonify(result)

    return app


app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="127.0.0.1", port=port, debug=False)
