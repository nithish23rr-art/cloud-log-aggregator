"""M&K Nexus Cloud — Enterprise Audit & Compliance Report Exporter (SOC2 / ISO-27001 Ready).

Backward-compatible drop-in replacement for compliance.py:
- Preserves compliance_bp, generate_csv_report(log_data_list), and
  POST /api/v3/reports/export-csv (@login_required).

Enterprise Upgrades:
- CSV Formula / Macro Injection Protection: Neutralizes leading =, +, -, @,
  tab, or carriage-return characters so exported CSVs are safe in Excel/Sheets.
- Quantum Vault Redaction Enforcement: Runs mask_secrets() on every exported
  message to guarantee zero credential leakage in compliance artifacts.
- Enriched Telemetry Schema: Exports Trace ID, Timestamp, Severity, Tag,
  Team, Threat Score, Integrity Hash, and Message.
- Tamper-Evident Response Headers: Attaches X-Nexus-Report-SHA256,
  X-Nexus-Trace-ID, and X-Nexus-Record-Count for chain-of-custody verification.
"""
import csv
from datetime import datetime, timezone
import hashlib
import io
import logging
import os
import secrets
from typing import Any, Dict, Iterable, Union

from flask import Blueprint, jsonify, make_response, request
from flask_login import current_user, login_required

from log_parser import mask_secrets,parse_line

logger = logging.getLogger("mknexus.compliance")

compliance_bp = Blueprint("compliance_bp", __name__)

MAX_EXPORT_ROWS = int(os.getenv("COMPLIANCE_MAX_EXPORT_ROWS", "10000"))
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _sanitize_csv_cell(value: Any) -> str:
    """Prevent CSV formula/macro injection when reports are opened in spreadsheet tools."""
    if value is None:
        return ""
    text = str(value).replace("\r\n", " ").replace("\n", " ").strip()
    if text.startswith(_FORMULA_PREFIXES):
        return f"'{text}"
    return text


def _normalize_log_record(item: Union[Dict[str, Any], str]) -> Dict[str, Any]:
    """Normalize dict or raw log string into a Quantum-Vault-masked audit record."""
    if isinstance(item, str):
        parsed = parse_line(item, redact=True)
        parsed.setdefault("team", "Application")
        return parsed

    if not isinstance(item, dict):
        parsed = parse_line(str(item), redact=True)
        parsed.setdefault("team", "Application")
        return parsed

    ts = str(item.get("timestamp") or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"))
    sev = str(item.get("severity") or item.get("level") or "INFO").upper()
    tag = str(item.get("tag") or item.get("service") or "GENERAL")
    team = str(item.get("team") or "Application")
    raw_msg = str(item.get("message") or "")
    safe_msg = mask_secrets(raw_msg)
    score = item.get("threat_score", 0.0)
    trace_id = str(item.get("trace_id") or f"#MK-TRC-{secrets.token_hex(3).upper()}")
    integrity = str(
        item.get("integrity_hash")
        or hashlib.sha256(f"{ts}|{sev}|{tag}|{safe_msg}".encode("utf-8")).hexdigest()[:16]
    )

    return {
        "trace_id": trace_id,
        "timestamp": ts,
        "severity": sev,
        "tag": tag,
        "team": team,
        "threat_score": score,
        "integrity_hash": integrity,
        "message": safe_msg,
    }


def generate_csv_report(log_data_list: Iterable[Union[Dict[str, Any], str]]) -> str:
    """Generate a formula-safe, Quantum-Vault-redacted CSV audit report."""
    output = io.StringIO()
    writer = csv.writer(output, quoting=csv.QUOTE_MINIMAL)
    writer.writerow(
        [
            "Trace ID",
            "Timestamp",
            "Severity",
            "Tag",
            "Team",
            "Threat Score",
            "Integrity Hash",
            "Message",
        ]
    )

    for raw_item in log_data_list or []:
        rec = _normalize_log_record(raw_item)
        writer.writerow(
            [
                _sanitize_csv_cell(rec["trace_id"]),
                _sanitize_csv_cell(rec["timestamp"]),
                _sanitize_csv_cell(rec["severity"]),
                _sanitize_csv_cell(rec["tag"]),
                _sanitize_csv_cell(rec["team"]),
                _sanitize_csv_cell(rec["threat_score"]),
                _sanitize_csv_cell(rec["integrity_hash"]),
                _sanitize_csv_cell(rec["message"]),
            ]
        )

    return output.getvalue()


@compliance_bp.route("/api/v3/reports/export-csv", methods=["POST"])
@login_required
def export_compliance_csv():
    data = request.get_json(silent=True) or {}
    logs = data.get("logs", [])

    if not isinstance(logs, list) or len(logs) == 0:
        return jsonify({"error": "No log data provided for export"}), 400
    if len(logs) > MAX_EXPORT_ROWS:
        return jsonify({"error": f"Export limit exceeded (max {MAX_EXPORT_ROWS} rows)."}), 413

    report_trace_id = f"#MK-RPT-{secrets.token_hex(3).upper()}"
    csv_data = generate_csv_report(logs)
    report_sha256 = hashlib.sha256(csv_data.encode("utf-8")).hexdigest()
    utc_stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"mknexus_compliance_audit_{utc_stamp}.csv"

    operator = getattr(current_user, "email", None) or getattr(current_user, "username", "operator")
    logger.info(
        "Compliance CSV exported (%s) | rows=%d | operator=%s | sha256=%s",
        report_trace_id,
        len(logs),
        operator,
        report_sha256[:12],
    )

    response = make_response(csv_data)
    response.headers["Content-Disposition"] = f"attachment; filename={filename}"
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["X-Nexus-Trace-ID"] = report_trace_id
    response.headers["X-Nexus-Report-SHA256"] = report_sha256
    response.headers["X-Nexus-Record-Count"] = str(len(logs))
    return response