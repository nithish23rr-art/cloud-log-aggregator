"""M&K Nexus Cloud — Enterprise Incident Alerting & Ingestion Gateway (Datadog-Tier).

Backward-compatible drop-in replacement for alert_gateway.py:
- Preserves alert_gateway_bp, ENTERPRISE_API_KEYS, require_enterprise_api_key,
  dispatch_developer_alert(developer_email, alerts), and POST /api/v3/ingest.

Enterprise Upgrades:
- Constant-time API key authentication via api_keys.verify_alert_key (with fallback
  to ENTERPRISE_API_KEYS so unit tests patching the dict continue to work).
- Hybrid AI & SRE root-cause enrichment (IntelligentLogAnalyzer.analyze_batch)
  so alert digests include impacted Team, Root Cause, Fix, and #MK-TRC-... IDs.
- Alert-Storm Deduplication & Cooldown (prevents inbox flooding during outage spikes).
- Optional Slack/Discord/PagerDuty webhook dispatch when ALERT_WEBHOOK_URL is set.
- Live Socket.IO dashboard push (new_live_log) when Flask-SocketIO is attached.
"""
from datetime import datetime, timezone
from functools import wraps
import hashlib
import json
import logging
import os
import secrets
import threading
import time
from typing import Any, Dict, List, Optional
from urllib import request as urllib_request

from flask import Blueprint, current_app, jsonify, request

from api_keys import ALERT_KEYS, mask_api_key, verify_alert_key
from intelligent_log_analyzer import IntelligentLogAnalyzer
from log_parser import mask_secrets
from mailer import send_mail

logger = logging.getLogger("mknexus.alerts")

alert_gateway_bp = Blueprint("alert_gateway_bp", __name__)

ENTERPRISE_API_KEYS = ALERT_KEYS  # Kept for backward compatibility & test monkeypatching
MAX_LOGS_PER_REQUEST = int(os.getenv("ALERT_MAX_LOGS", "1000"))
MAX_ALERT_LINES = int(os.getenv("ALERT_MAX_DIGEST_LINES", "10"))
ALERT_COOLDOWN_SECONDS = int(os.getenv("ALERT_COOLDOWN_SECONDS", "60"))
VALID_REGIONS = {"ap-south-1", "eu-west-2", "ap-southeast-1"}

_cooldown_lock = threading.Lock()
_RECENT_ALERT_FINGERPRINTS: Dict[str, float] = {}


def _authenticate_key(raw_key: Optional[str]) -> Optional[dict]:
    """Authenticate X-API-Key using constant-time lookup, honoring runtime overrides."""
    candidate = (raw_key or "").strip()
    if not candidate:
        return None
    if ENTERPRISE_API_KEYS is not ALERT_KEYS:
        # Support tests or dynamic overrides that reassign ENTERPRISE_API_KEYS
        meta = ENTERPRISE_API_KEYS.get(candidate)
        return dict(meta) if isinstance(meta, dict) else None
    return verify_alert_key(candidate)


def require_enterprise_api_key(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        api_key = request.headers.get("X-API-Key")
        key_meta = _authenticate_key(api_key)
        if not key_meta:
            logger.warning(
                "Rejected unauthorized alert gateway request from %s (key=%s)",
                request.remote_addr,
                mask_api_key(api_key),
            )
            return jsonify({"error": "Unauthorized: Invalid or missing API Key"}), 401

        request.developer_email = key_meta.get("email", "")
        request.alert_role = key_meta.get("role", "OPERATOR")
        req_region = (request.headers.get("X-Nexus-Region") or "").strip().lower()
        request.nexus_region = (
            req_region if req_region in VALID_REGIONS else key_meta.get("region", "ap-south-1")
        )
        return f(*args, **kwargs)

    return decorated_function


def _should_suppress_storm(developer_email: str, top_alerts: List[Dict[str, Any]]) -> bool:
    """Suppress duplicate alert storms for the same incident fingerprint within cooldown window."""
    if ALERT_COOLDOWN_SECONDS <= 0 or not top_alerts:
        return False

    sig_parts = [developer_email.lower()] + [
        f"{a.get('severity')}:{a.get('tag')}:{str(a.get('message', ''))[:80]}"
        for a in top_alerts[:3]
    ]
    fp = hashlib.sha256("|".join(sig_parts).encode("utf-8")).hexdigest()
    now = time.time()

    with _cooldown_lock:
        # Purge stale entries
        stale = [k for k, exp in _RECENT_ALERT_FINGERPRINTS.items() if now > exp]
        for k in stale:
            _RECENT_ALERT_FINGERPRINTS.pop(k, None)

        if fp in _RECENT_ALERT_FINGERPRINTS:
            return True
        _RECENT_ALERT_FINGERPRINTS[fp] = now + ALERT_COOLDOWN_SECONDS
    return False


def _post_optional_webhook(subject: str, summary: str, top_alerts: List[Dict[str, Any]], trace_id: str) -> None:
    """Optionally push a JSON alert card to Slack/Discord/PagerDuty if ALERT_WEBHOOK_URL is configured."""
    webhook_url = (os.getenv("ALERT_WEBHOOK_URL") or "").strip()
    if not webhook_url.startswith("https://"):
        return
    try:
        preview = "\n".join(
            f"• [{a.get('severity')}] ({a.get('tag', 'GENERAL')}) {mask_secrets(a.get('message', ''))[:140]}"
            for a in top_alerts[:5]
        )
        payload = json.dumps(
            {
                "text": f"🚨 {subject} ({trace_id})\n{summary}\n\n{preview}",
                "trace_id": trace_id,
                "source": "M&K Nexus Cloud Alert Gateway",
            }
        ).encode("utf-8")
        req = urllib_request.Request(
            webhook_url,
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "MKNexus-AlertGateway/3.4"},
            method="POST",
        )
        with urllib_request.urlopen(req, timeout=8):
            pass
    except Exception as exc:
        logger.warning("Optional alert webhook dispatch failed (%s): %s", trace_id, exc)


def dispatch_developer_alert(
    developer_email: Optional[str],
    alerts: List[Dict[str, Any]],
    region: str = "ap-south-1",
    trace_id: Optional[str] = None,
) -> bool:
    """Dispatch ONE enriched security/incident digest email (plus optional webhook) asynchronously."""
    if not alerts or not developer_email:
        return False

    top = sorted(alerts, key=lambda a: float(a.get("threat_score", 0)), reverse=True)[:MAX_ALERT_LINES]
    if _should_suppress_storm(developer_email, top):
        logger.info("Alert storm cooldown active for %s; suppressed duplicate digest.", developer_email)
        return False

    incident_trace = trace_id or f"#MK-ALT-{secrets.token_hex(3).upper()}"
    peak_score = max(float(a.get("threat_score", 0)) for a in top)
    timestamp_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    formatted_entries = []
    for idx, a in enumerate(top, start=1):
        sev = a.get("severity", "CRITICAL")
        score = a.get("threat_score", 0.90)
        tag = a.get("tag", "GENERAL")
        ts = a.get("timestamp", timestamp_utc)
        trc = a.get("trace_id", incident_trace)
        team = a.get("team", "Security")
        reason = a.get("reason", "High-severity anomaly detected.")
        fix = a.get("fix", "Inspect service telemetry and isolate affected node.")
        clean_msg = mask_secrets(str(a.get("message", "")))

        formatted_entries.append(
            f"{idx}. [{sev}] score={score} | team={team} | tag={tag} | {trc}\n"
            f"   Time   : {ts}\n"
            f"   Event  : {clean_msg}\n"
            f"   Cause  : {reason}\n"
            f"   Action : {fix}"
        )

    summary_line = IntelligentLogAnalyzer.generate_smart_summary(alerts)
    body = (
        f"M&K NEXUS CLOUD — AUTONOMOUS INCIDENT DISPATCH\n"
        f"==============================================\n"
        f"Trace ID   : {incident_trace}\n"
        f"Region     : {region}\n"
        f"Peak Score : {peak_score:.2f} / 1.00\n"
        f"Triggered  : {len(alerts)} high-priority event(s) (top {len(top)} shown)\n"
        f"{summary_line}\n\n"
        f"TRIAGED INCIDENT EVENTS:\n"
        f"------------------------\n"
        + "\n\n".join(formatted_entries)
    )
    subject = (
        f"SECURITY ALERT [{region.upper()}]: {len(alerts)} critical/security log(s) "
        f"(Peak {peak_score:.2f}) — {incident_trace}"
    )

    def _worker():
        ok, info = send_mail(developer_email, subject, body)
        logger.info("Alert dispatch (%s) -> ok=%s info=%s", incident_trace, ok, info)
        _post_optional_webhook(subject, summary_line, top, incident_trace)

    threading.Thread(target=_worker, daemon=True).start()
    return True


def _emit_live_telemetry(processed_logs: List[Dict[str, Any]], region: str) -> None:
    """Push newly ingested urgent logs to connected Socket.IO dashboards if active."""
    try:
        socketio = current_app.extensions.get("socketio")
        if not socketio:
            return
        for entry in processed_logs[:25]:
            payload = dict(entry)
            payload["region"] = region
            socketio.emit("new_live_log", payload)
    except Exception:
        pass


@alert_gateway_bp.route("/api/v3/ingest", methods=["POST"])
@require_enterprise_api_key
def ingest_and_alert():
    data = request.get_json(silent=True)
    if not data or not isinstance(data.get("logs"), list):
        return jsonify({"error": "Invalid payload format. Expected JSON with 'logs' list."}), 400
    if len(data["logs"]) == 0:
        return jsonify({"error": "Log batch cannot be empty."}), 400
    if len(data["logs"]) > MAX_LOGS_PER_REQUEST:
        return jsonify({"error": f"Too many logs (max {MAX_LOGS_PER_REQUEST})."}), 413

    batch_trace_id = f"#MK-ALT-{secrets.token_hex(3).upper()}"
    region = getattr(request, "nexus_region", "ap-south-1")

    analysis = IntelligentLogAnalyzer.analyze_batch(data["logs"], use_ai=True, redact=True)
    processed_logs = analysis["logs"]
    urgent = [p for p in processed_logs if p["severity"] in ("CRITICAL", "SECURITY")]

    notified = dispatch_developer_alert(
        request.developer_email,
        urgent,
        region=region,
        trace_id=batch_trace_id,
    )
    _emit_live_telemetry(processed_logs, region)

    return jsonify(
        {
            "status": "success",
            "trace_id": batch_trace_id,
            "region": region,
            "cluster_threat_index": analysis["cluster_threat_index"],
            "risk_status": analysis["risk_status"],
            "redacted_secrets": analysis["redacted_secrets"],
            "developer_notified": request.developer_email if notified else None,
            "ai_summary": analysis["summary"],
            "data": processed_logs,
        }
    ), 200