"""M&K Nexus Cloud — Enterprise Multi-Source Log Hub Blueprint (Datadog-Tier).

Backward-compatible drop-in replacement for log_hub.py:
- Preserves log_hub_bp, VALID_API_KEYS, build_report(lines, company, extra=None),
  POST /api/v3/hub/ingest, and GET|POST /api/v3/hub/pull.

Enterprise Upgrades:
- Constant-time X-API-Key authentication via api_keys.verify_hub_key (while
  honoring runtime overrides to VALID_API_KEYS for tests).
- Full Quantum Vault parsing & Hybrid AI/SRE triage (IntelligentLogAnalyzer.analyze_batch)
  preserving original log timestamps, #MK-TRC-... Trace IDs, team, reason, fix,
  and redacted_secrets telemetry counters.
- Strict upload validation (extension allowlist + 10 MB payload cap), symlink-safe
  folder traversal guard, and SSRF-safe HTTPS remote pull with TLS verification.
- Live Socket.IO push (new_live_log) to connected index.html dashboards.
"""
from datetime import datetime, timezone
import json
import logging
import os
import secrets
import ssl
from typing import Any, Dict, Iterable, List, Optional, Tuple
import urllib.error
import urllib.request

from flask import Blueprint, current_app, jsonify, request

from ai_classifier import classify_batch, ai_enabled
from api_keys import HUB_KEYS, _is_safe_source_url, mask_api_key, verify_hub_key
from intelligent_log_analyzer import IntelligentLogAnalyzer
from log_parser import CATEGORIES

logger = logging.getLogger("mknexus.loghub")

log_hub_bp = Blueprint("log_hub_bp", __name__)

VALID_API_KEYS = HUB_KEYS  # Preserved for backward compatibility & test monkeypatching
ALLOWED_EXT = (".log", ".txt", ".json", ".ndjson")
MAX_UPLOAD_BYTES = int(os.getenv("HUB_MAX_UPLOAD_BYTES", str(10 * 1024 * 1024)))  # 10 MB
MAX_FILES = int(os.getenv("HUB_MAX_FILES", "50"))
MAX_LINES_PER_FILE = int(os.getenv("HUB_MAX_LINES_PER_FILE", "5000"))
MAX_REMOTE_BYTES = int(os.getenv("HUB_MAX_REMOTE_BYTES", str(5 * 1024 * 1024)))
REMOTE_TIMEOUT = float(os.getenv("HUB_REMOTE_TIMEOUT", "15"))
VALID_REGIONS = {"ap-south-1", "eu-west-2", "ap-southeast-1"}


def _auth() -> Optional[dict]:
    """Authenticate X-API-Key in constant time while supporting test dict overrides."""
    key = (request.headers.get("X-API-Key") or "").strip()
    if not key:
        return None
    if VALID_API_KEYS is not HUB_KEYS:
        meta = VALID_API_KEYS.get(key)
        return dict(meta) if isinstance(meta, dict) else None
    return verify_hub_key(key)


def _resolve_region(client_meta: dict) -> str:
    req_region = (request.headers.get("X-Nexus-Region") or "").strip().lower()
    if req_region in VALID_REGIONS:
        return req_region
    return str(client_meta.get("region") or "ap-south-1")


def _emit_live_logs(logs: List[Dict[str, Any]], company: str, region: str) -> None:
    """Broadcast top parsed events to connected Socket.IO dashboards if active."""
    try:
        socketio = current_app.extensions.get("socketio")
        if not socketio:
            return
        for entry in logs[:25]:
            payload = dict(entry)
            payload["company"] = company
            payload["region"] = region
            socketio.emit("new_live_log", payload)
    except Exception:
        pass


def build_report(
    lines: Iterable[str],
    company: str,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Parse, redact, AI-triage, and bucket log lines into the Log Hub dashboard schema."""
    clean = [str(l).strip() for l in (lines or []) if l and str(l).strip()]
    analysis = IntelligentLogAnalyzer.analyze_batch(clean, use_ai=True, redact=True)

    ai_map = classify_batch(clean) or {}
    ai_used = False

    buckets: Dict[str, List[Dict[str, Any]]] = {c: [] for c in CATEGORIES}
    for entry in analysis["logs"]:
        row = dict(entry)
        cat = row.pop("severity", "OTHER")
        if cat not in buckets:
            cat = "OTHER"

        msg = row.get("message", "")
        ai_info = ai_map.get(msg)
        if not ai_info:
            for idx, raw_line in enumerate(clean):
                if raw_line == msg or raw_line in msg:
                    ai_info = ai_map.get(idx) or ai_map.get(str(idx)) or ai_map.get(raw_line)
                    break

        if isinstance(ai_info, dict):
            new_cat = str(ai_info.get("category") or ai_info.get("severity") or "").upper()
            conf = float(ai_info.get("confidence", 1.0))
            row.update({k: v for k, v in ai_info.items() if k not in ("category", "severity")})
            if cat == "OTHER" and new_cat in buckets and new_cat != "OTHER" and conf >= 0.7:
                cat = new_cat
                ai_used = True

        buckets[cat].append(row)

    hub_trace_id = f"#MK-HUB-{secrets.token_hex(3).upper()}"
    report: Dict[str, Any] = {
        "status": "success",
        "trace_id": hub_trace_id,
        "cluster_hub": company,
        "total_logs_analyzed": analysis["total_logs"],
        "cluster_threat_index": analysis["cluster_threat_index"],
        "risk_status": analysis["risk_status"],
        "redacted_secrets": analysis["redacted_secrets"],
        "top_services": analysis["top_services"],
        "impacted_teams": analysis["impacted_teams"],
        "ai_summary": analysis["summary"],
        "category_summary": {c.lower(): len(buckets[c]) for c in CATEGORIES},
        "categorized_data": buckets,
        "ai_used": ai_used,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
    if extra:
        report.update(extra)
    return report


@log_hub_bp.route("/api/v3/hub/ingest", methods=["POST"])
def ingest_log_hub_data():
    client = _auth()
    if not client:
        logger.warning(
            "Unauthorized Log Hub ingest attempt from %s (key=%s)",
            request.remote_addr,
            mask_api_key(request.headers.get("X-API-Key")),
        )
        return jsonify({"error": "Unauthorized: Invalid or missing API Key"}), 401

    if "file" not in request.files:
        return jsonify({"error": "No log file attached in 'file' field"}), 400

    file = request.files["file"]
    filename = (file.filename or "").strip()
    if not filename:
        return jsonify({"error": "Selected file is empty"}), 400
    if not filename.lower().endswith(ALLOWED_EXT):
        return jsonify(
            {"error": f"Unsupported file format. Allowed extensions: {', '.join(ALLOWED_EXT)}"}
        ), 415

    try:
        raw_bytes = file.read(MAX_UPLOAD_BYTES + 1)
        if len(raw_bytes) > MAX_UPLOAD_BYTES:
            return jsonify({"error": f"Uploaded file exceeds {MAX_UPLOAD_BYTES // (1024 * 1024)}MB limit."}), 413

        lines = raw_bytes.decode("utf-8", errors="ignore").splitlines()[-MAX_LINES_PER_FILE:]
        region = _resolve_region(client)
        report = build_report(
            lines,
            client["company"],
            extra={
                "region": region,
                "tier": client.get("tier", "Standard"),
                "sources": [{"type": "upload", "name": os.path.basename(filename), "lines": len(lines)}],
            },
        )

        # Stream newly ingested events to live dashboard clients
        flat_logs = [item for bucket in report["categorized_data"].values() for item in bucket]
        _emit_live_logs(flat_logs, client["company"], region)
        return jsonify(report), 200
    except Exception as exc:
        logger.error("Log Hub ingest error for %s: %s", client.get("company"), exc)
        return jsonify({"error": f"Log parsing failed: {str(exc)}"}), 500


def _read_folder(folder: str) -> Tuple[List[str], List[Dict[str, Any]]]:
    """Read .log/.txt/.json files directly inside configured folder (symlink-safe)."""
    lines: List[str] = []
    sources: List[Dict[str, Any]] = []
    real_folder = os.path.realpath(folder)
    if not os.path.isdir(real_folder):
        raise FileNotFoundError(f"log_dir not found on server: {folder}")

    names = sorted(n for n in os.listdir(real_folder) if n.lower().endswith(ALLOWED_EXT))[:MAX_FILES]
    for name in names:
        candidate = os.path.join(real_folder, name)
        real_file = os.path.realpath(candidate)
        # Prevent symlink escape outside configured directory
        if os.path.dirname(real_file) != real_folder or not os.path.isfile(real_file):
            continue
        with open(real_file, "r", encoding="utf-8", errors="ignore") as fh:
            file_lines = fh.read().splitlines()[-MAX_LINES_PER_FILE:]
        lines.extend(file_lines)
        sources.append({"type": "folder", "name": name, "lines": len(file_lines)})
    return lines, sources


def _read_remote(url: str, token: Optional[str]) -> Tuple[List[str], List[Dict[str, Any]]]:
    """Fetch remote company log endpoint over verified TLS (with SSRF guard)."""
    allow_http = os.getenv("HUB_ALLOW_INSECURE_HTTP") == "1"
    if allow_http:
        if not url.lower().startswith(("https://", "http://")):
            raise ValueError("source_url must use http(s)")
    elif not _is_safe_source_url(url):
        raise ValueError("source_url blocked by SSRF policy (public HTTPS endpoint required)")

    req = urllib.request.Request(
        url,
        headers={
            "Accept": "text/plain, application/json",
            "User-Agent": "MKNexus-LogHub-Collector/3.4",
        },
    )
    if token:
        req.add_header("Authorization", f"Bearer {token}")

    tls_ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=REMOTE_TIMEOUT, context=tls_ctx) as resp:
        body = resp.read(MAX_REMOTE_BYTES + 1)
        if len(body) > MAX_REMOTE_BYTES:
            raise ValueError("remote log response too large")
        text = body.decode("utf-8", errors="ignore")

    try:
        data = json.loads(text)
        if isinstance(data, dict) and isinstance(data.get("logs"), list):
            file_lines = [str(x) for x in data["logs"]]
        elif isinstance(data, list):
            file_lines = [json.dumps(x) if isinstance(x, dict) else str(x) for x in data]
        else:
            file_lines = text.splitlines()
    except ValueError:
        file_lines = text.splitlines()

    file_lines = file_lines[-MAX_LINES_PER_FILE:]
    return file_lines, [{"type": "remote", "name": url, "lines": len(file_lines)}]

@log_hub_bp.route("/api/v1/hub/pull", methods=["POST", "GET"])
@log_hub_bp.route("/api/v3/hub/pull", methods=["POST", "GET"])
def pull_company_logs():
    """API-key-only pull: collector reads company's configured log source and categorizes it."""
    client = _auth()
    if not client:
        return jsonify({"error": "Unauthorized: Invalid or missing API Key"}), 401

    folder, url = client.get("log_dir"), client.get("source_url")
    if not folder and not url:
        return jsonify(
            {
                "error": "No log source is registered for this API key. "
                "Ask the admin to set log_dir or source_url for it."
            }
        ), 404

    lines: List[str] = []
    sources: List[Dict[str, Any]] = []
    errors: List[str] = []

    if folder:
        try:
            l, s = _read_folder(folder)
            lines.extend(l)
            sources.extend(s)
        except Exception as exc:
            errors.append(f"folder: {exc}")

    if url:
        try:
            l, s = _read_remote(url, client.get("source_token"))
            lines.extend(l)
            sources.extend(s)
        except (urllib.error.URLError, ValueError, OSError) as exc:
            errors.append(f"remote: {exc}")

    if not lines and errors:
        return jsonify({"error": "Could not read company logs", "details": errors}), 502

    region = _resolve_region(client)
    extra: Dict[str, Any] = {
        "region": region,
        "tier": client.get("tier", "Standard"),
        "sources": sources,
    }
    if errors:
        extra["warnings"] = errors

    report = build_report(lines, client["company"], extra)
    flat_logs = [item for bucket in report["categorized_data"].values() for item in bucket]
    _emit_live_logs(flat_logs, client["company"], region)
    return jsonify(report), 200