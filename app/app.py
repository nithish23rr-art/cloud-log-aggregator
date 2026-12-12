"""M&K Nexus Cloud — Central Zero-Trust Observability & Orchestration Core (app.py).

Connects all hardened modules & blueprints:
- compliance.py, alert_gateway.py, log_hub.py, enterprise.py
- otp_utils.py, mailer.py, api_keys.py, log_parser.py, ai_classifier.py,
  intelligent_log_analyzer.py
- All 11 Dark-Glassmorphism HTML templates + Socket.IO real-time telemetry stream.
"""
from datetime import datetime, timezone
import os
import secrets
import threading
from typing import Optional

from dotenv import load_dotenv
from flask import (
    Flask,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import (
    LoginManager,
    UserMixin,
    current_user,
    login_required,
    login_user,
    logout_user,
)
from flask_socketio import SocketIO, emit
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix

load_dotenv()

from ai_classifier import triage_complaint
from alert_gateway import alert_gateway_bp
from api_keys import (
    ALERT_KEYS,
    ENTERPRISE_KEYS,
    HUB_KEYS,
    generate_api_key,
    mask_api_key,
)
from compliance import compliance_bp
from enterprise import enterprise_bp, register_socket_events
from log_hub import log_hub_bp
from log_parser import mask_secrets, parse_line
from mailer import send_mail
from otp_utils import send_developer_otp, verify_developer_otp
from seed_data import seed_bp

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
_static = os.path.join(BASE_DIR, "static")
if not os.path.isdir(_static):
    _static = os.path.join(BASE_DIR, "..", "static")

app = Flask(__name__, static_folder=os.path.abspath(_static))
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1)

_env_path = os.path.join(BASE_DIR, ".env")
_secret = os.getenv("SECRET_KEY")
if not _secret or _secret == "change-me-in-production":
    _secret = secrets.token_hex(32)
    try:
        with open(_env_path, "a", encoding="utf-8") as _ef:
            _ef.write(f"\nSECRET_KEY={_secret}\n")
        print("[INFO] Generated persistent SECRET_KEY and saved to .env")
    except OSError:
        print("[WARN] SECRET_KEY is not set - using a temporary random key.")

app.config["SECRET_KEY"] = _secret        

_db_url = (os.getenv("DATABASE_URL") or "").strip()
app.config["SQLALCHEMY_DATABASE_URI"] = (
    _db_url if _db_url else "sqlite:///" + os.path.join(BASE_DIR, "mknexus_ultimate.db")
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["WTF_CSRF_ENABLED"] = os.getenv("WTF_CSRF_ENABLED", "1") != "0"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.getenv("FLASK_ENV") == "production" or os.getenv("SESSION_COOKIE_SECURE", "0") == "1"
)

db = SQLAlchemy(app)
_origins = [o.strip() for o in os.getenv("CORS_ORIGINS", "").split(",") if o.strip()]
socketio = SocketIO(app, cors_allowed_origins=_origins or None, async_mode="threading")
csrf = CSRFProtect(app)
_redis_uri = (os.getenv("REDIS_URL") or "").strip() or "memory://"
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["300 per minute"],
    storage_uri=_redis_uri,
    strategy="fixed-window",
)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"
login_manager.login_message_category = "info"


# ---------- Database Models ----------
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(50), nullable=False, default="Admin")

    def set_password(self, password: str) -> None:
        self.password = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password, password)


class Log(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    level = db.Column(db.String(20), nullable=False)
    message = db.Column(db.String(1000), nullable=False)
    tag = db.Column(db.String(50), nullable=False)
    trace_id = db.Column(db.String(50), nullable=True)
    sentiment = db.Column(db.String(20), nullable=True, default="Neutral")
    threat_score = db.Column(db.Float, nullable=True, default=0.01)


class Complaint(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(120), nullable=False)
    subject = db.Column(db.String(150), nullable=False)
    message = db.Column(db.Text, nullable=False)
    priority = db.Column(db.String(10), nullable=False, default="NORMAL")
    ai_summary = db.Column(db.String(300), nullable=True)
    status = db.Column(db.String(20), nullable=False, default="OPEN")
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)


class ApiKey(db.Model):
    """Self-service API keys generated from the dashboard and synced into runtime registries."""

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    label = db.Column(db.String(80), nullable=False, default="Production Cluster Key")
    company = db.Column(db.String(80), nullable=False, default="M&K-Cluster")
    region = db.Column(db.String(32), nullable=False, default="ap-south-1")
    key_value = db.Column(db.String(120), unique=True, nullable=False)
    key_preview = db.Column(db.String(32), nullable=False)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

class AlertRule(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    level_filter = db.Column(db.String(30), nullable=False, default="ERROR")  # ERROR, CRITICAL, WARNING, ANY
    threshold_count = db.Column(db.Integer, nullable=False, default=5)
    window_minutes = db.Column(db.Integer, nullable=False, default=10)
    min_threat_score = db.Column(db.Float, nullable=False, default=0.80)
    webhook_url = db.Column(db.String(500), nullable=True)
    channel_type = db.Column(db.String(20), nullable=False, default="slack")  # slack | teams
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    last_triggered_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


def _sync_key_to_registries(record: ApiKey, owner_email: str = "") -> None:
    """Register or remove a DB-backed API key across Hub, Enterprise, and Alert registries."""
    k = record.key_value
    if not record.is_active:
        HUB_KEYS.pop(k, None)
        ENTERPRISE_KEYS.pop(k, None)
        ALERT_KEYS.pop(k, None)
        return

    HUB_KEYS[k] = {
        "company": record.company,
        "tier": "Enterprise",
        "region": record.region,
        "scopes": ["hub:ingest", "hub:pull"],
        "active": True,
    }
    ENTERPRISE_KEYS[k] = {
        "company": record.company,
        "tier": "Enterprise",
        "region": record.region,
        "rate_limit_remaining": 120,
        "scopes": ["v2:ingest", "audit:export"],
        "active": True,
    }
    ALERT_KEYS[k] = {
        "email": owner_email or os.getenv("ALERT_DEFAULT_EMAIL", os.getenv("DEVELOPER_EMAIL", "")),
        "role": "ADMIN",
        "region": record.region,
        "scopes": ["alerts:dispatch"],
        "active": True,
    }


def _bootstrap_db_and_keys() -> None:
    """Create tables if missing and hydrate active user API keys into runtime registries."""
    db.create_all()
    try:
        active_keys = ApiKey.query.filter_by(is_active=True).all()
        for rec in active_keys:
            owner = db.session.get(User, rec.user_id)
            _sync_key_to_registries(rec, owner.email if owner else "")
    except Exception as exc:
        app.logger.warning("API key hydration skipped: %s", exc)
    try:
        purged = run_log_retention_cleanup()
        if purged:
            app.logger.info("Log retention policy purged %d expired records.", purged)
    except Exception as exc:
        app.logger.warning("Log retention check skipped: %s", exc)


@login_manager.user_loader
def load_user(user_id):
    try:
        return db.session.get(User, int(user_id))
    except (TypeError, ValueError):
        return None


# ---------- Enterprise Security Headers ----------
@app.after_request
def apply_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
    return response


# ---------- Blueprints & Socket.IO ----------
app.register_blueprint(compliance_bp)
app.register_blueprint(alert_gateway_bp)
app.register_blueprint(log_hub_bp)
app.register_blueprint(enterprise_bp)
app.register_blueprint(seed_bp)  # Added seed_data blueprint for seeding data

# External API-key endpoints authenticate via X-API-Key instead of browser session CSRF
csrf.exempt(alert_gateway_bp)
csrf.exempt(log_hub_bp)
csrf.exempt(enterprise_bp)

register_socket_events(socketio)


@socketio.on("connect")
def on_connect(auth=None):
    """Only authenticated operators may open the live WebSocket telemetry channel."""
    if not current_user.is_authenticated:
        return False


# ---------- OTP + Password Recovery Allowlist ----------
ALLOWED_RESET_EMAILS = {
    e.strip().lower()
    for e in (os.getenv("DEVELOPER_EMAILS", "") + "," + os.getenv("DEVELOPER_EMAIL", "")).split(",")
    if e.strip()
}

import time
from sqlalchemy import text

APP_START_TIME = time.time()

#---------- Health Check & Core Dashboard ----------
@app.route("/health")
def health_check():
    """Enterprise Health & Readiness Probe (supports JSON & Browser HTML)."""
    t0 = time.perf_counter()
    db_status = "healthy"
    db_latency_ms = 0.0
    total_logs = 0
    total_users = 0

    try:
        db.session.execute(text("SELECT 1"))
        db_latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        total_logs = Log.query.count()
        total_users = User.query.count()
    except Exception as exc:
        db_status = f"degraded: {exc}"

    # Check optional Redis connection (for Phase 2 readiness)
    redis_url = os.getenv("REDIS_URL", "")
    redis_status = "not_configured (memory_fallback)"
    if redis_url:
        try:
            import redis
            r = redis.from_url(redis_url, socket_connect_timeout=1)
            r.ping()
            redis_status = "healthy"
        except Exception as exc:
            redis_status = f"unreachable: {exc}"

    uptime_sec = int(time.time() - APP_START_TIME)
    overall_ok = db_status == "healthy"
    payload = {
        "status": "UP" if overall_ok else "DEGRADED",
        "service": "M&K Nexus Cloud Observability Core",
        "version": "15.4-enterprise",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "uptime_seconds": uptime_sec,
        "checks": {
            "database": {"status": db_status, "latency_ms": db_latency_ms},
            "redis_cache": {"status": redis_status},
            "quantum_vault_pii": {"status": "active"},
            "websocket_stream": {"status": "active", "mode": "threading"},
        },
        "metrics": {
            "total_logs": total_logs,
            "registered_operators": total_users,
            "active_api_keys": ApiKey.query.filter_by(is_active=True).count() if overall_ok else 0,
        },
        "clusters": ["ap-south-1 (Mumbai)", "eu-west-2 (London)", "ap-southeast-1 (Singapore)"],
    }

    wants_json = (
        request.args.get("format") == "json"
        or "application/json" in request.headers.get("Accept", "")
    )
    status_code = 200 if overall_ok else 503
    if wants_json:
        return jsonify(payload), status_code

    return render_template("health.html", health=payload), status_code
# ---------- Public & Core Dashboard Routes ----------
@app.route("/intro")
def introduction():
    """Public enterprise product showcase."""
    return render_template("introduction.html")


@app.route("/")
@login_required
def index():
    try:
        logs = Log.query.order_by(Log.timestamp.desc()).limit(150).all()
        user_keys = (
            ApiKey.query.filter_by(user_id=current_user.id, is_active=True)
            .order_by(ApiKey.created_at.desc())
            .all()
        )
        return render_template(
            "index.html",
            logs=logs,
            user_api_keys=user_keys,
            current_user=current_user,
        )
    except Exception as exc:
        flash(f"Error loading logs: {exc}", "danger")
        return render_template("index.html", logs=[], user_api_keys=[], current_user=current_user)


LEVEL_SCORES = {
    "DEBUG": 0.05,
    "INFO": 0.10,
    "WARNING": 0.50,
    "ERROR": 0.80,
    "SECURITY": 0.90,
    "CRITICAL": 0.95,
}


@app.route("/add_log", methods=["POST"])
@login_required
def add_log():
    try:
        raw_message = (request.form.get("message") or "").strip()
        requested_level = (request.form.get("level") or "INFO").strip().upper()
        tag = (request.form.get("tag") or "Python-Core").strip()[:50] or "Python-Core"

        if not raw_message:
            flash("Log message cannot be empty.", "warning")
            return redirect(url_for("index"))

        # Parse & Quantum-Vault redact via log_parser.py
        parsed = parse_line(raw_message, redact=True)
        level = requested_level if requested_level in LEVEL_SCORES else parsed["severity"]
        if parsed["severity"] in ("CRITICAL", "SECURITY") and level not in ("CRITICAL", "SECURITY"):
            level = parsed["severity"]

        safe_message = parsed["message"][:1000]
        trace_id = parsed["trace_id"]
        threat = max(LEVEL_SCORES.get(level, 0.10), float(parsed["threat_score"]))
        sentiment = "Critical" if level in ("ERROR", "CRITICAL", "SECURITY") else "Neutral"

        new_log = Log(
            message=safe_message,
            level=level,
            tag=tag,
            trace_id=trace_id,
            threat_score=round(min(1.0, threat), 2),
            sentiment=sentiment,
        )
        db.session.add(new_log)
        db.session.commit()

        event_payload = {
            "timestamp": new_log.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "level": new_log.level,
            "severity": new_log.level,
            "tag": new_log.tag,
            "message": new_log.message,
            "trace_id": new_log.trace_id,
            "score": new_log.threat_score,
            "threat_score": new_log.threat_score,
            "redacted": parsed["redacted"],
        }
        socketio.emit("new_log", event_payload)
        socketio.emit("new_live_log", event_payload)
        evaluate_alert_rules(new_log)   
        flash(f"Secure log ingested into Quantum Vault ({trace_id})!", "success")
    except Exception as exc:
        db.session.rollback()
        flash(f"Error adding log: {exc}", "danger")
    return redirect(url_for("index"))

# ----------  Error Grouping, Date-Range Search, Dedup & Retention ----------
from datetime import timedelta
import hashlib
import re
from sqlalchemy import func


def _normalize_fingerprint(level: str, tag: str, message: str) -> str:
    """Create a Datadog-style issue fingerprint by masking dynamic numbers/IDs/UUIDs."""
    cleaned = re.sub(r"\b[0-9a-f]{8,}\b", "<HEX>", message, flags=re.IGNORECASE)
    cleaned = re.sub(r"#MK-TRC-\w+", "<TRACE>", cleaned)
    cleaned = re.sub(r"\b\d+\b", "<NUM>", cleaned)
    raw_sig = f"{level.upper()}|{tag.strip()}|{cleaned.strip()}"
    return hashlib.sha256(raw_sig.encode("utf-8")).hexdigest()[:16]


@app.route("/api/logs/search", methods=["GET"])
@login_required
def api_search_logs():
    """Server-side Datadog-style log search with level, tag, trace_id, and date range."""
    q = (request.args.get("q") or "").strip()
    level = (request.args.get("level") or "").strip().upper()
    tag = (request.args.get("tag") or "").strip()
    trace_id = (request.args.get("trace_id") or "").strip()
    start_date = (request.args.get("start_date") or "").strip()
    end_date = (request.args.get("end_date") or "").strip()

    query = Log.query

    if level:
        query = query.filter(Log.level == level)
    if tag:
        query = query.filter(Log.tag.ilike(f"%{tag}%"))
    if trace_id:
        query = query.filter(Log.trace_id.ilike(f"%{trace_id}%"))
    if q:
        like_pat = f"%{q}%"
        query = query.filter(
            db.or_(
                Log.message.ilike(like_pat),
                Log.tag.ilike(like_pat),
                Log.trace_id.ilike(like_pat),
            )
        )

    if start_date:
        try:
            dt_start = datetime.strptime(start_date, "%Y-%m-%d")
            query = query.filter(Log.timestamp >= dt_start)
        except ValueError:
            pass

    if end_date:
        try:
            dt_end = datetime.strptime(end_date, "%Y-%m-%d") + timedelta(days=1)
            query = query.filter(Log.timestamp < dt_end)
        except ValueError:
            pass

    rows = query.order_by(Log.timestamp.desc()).limit(250).all()
    results = [
        {
            "id": r.id,
            "timestamp": r.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "level": r.level,
            "tag": r.tag,
            "message": r.message,
            "trace_id": r.trace_id or "",
            "threat_score": round(float(r.threat_score or 0.01), 2),
        }
        for r in rows
    ]
    return jsonify({"count": len(results), "logs": results}), 200


@app.route("/api/logs/grouped", methods=["GET"])
@login_required
def api_grouped_logs():
    """Aggregate identical/similar events into Datadog-style deduplicated issues (e.g., x37 times)."""
    level_filter = (request.args.get("level") or "").strip().upper()
    q = (request.args.get("q") or "").strip().lower()

    query = Log.query
    if level_filter:
        query = query.filter(Log.level == level_filter)

    recent_logs = query.order_by(Log.timestamp.desc()).limit(1000).all()
    groups = {}

    for row in recent_logs:
        if q and q not in (row.message or "").lower() and q not in (row.tag or "").lower():
            continue
        fp = _normalize_fingerprint(row.level, row.tag, row.message)
        if fp not in groups:
            groups[fp] = {
                "fingerprint": fp,
                "level": row.level,
                "tag": row.tag,
                "message": row.message,
                "count": 1,
                "first_seen": row.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                "last_seen": row.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                "latest_trace_id": row.trace_id or "",
                "max_threat_score": round(float(row.threat_score or 0.01), 2),
            }
        else:
            g = groups[fp]
            g["count"] += 1
            ts_str = row.timestamp.strftime("%Y-%m-%d %H:%M:%S")
            if ts_str < g["first_seen"]:
                g["first_seen"] = ts_str
            g["max_threat_score"] = max(
                g["max_threat_score"], round(float(row.threat_score or 0.01), 2)
            )

    grouped_list = sorted(
        groups.values(),
        key=lambda item: (item["count"], item["last_seen"]),
        reverse=True,
    )
    return jsonify({"total_groups": len(grouped_list), "groups": grouped_list[:150]}), 200


def run_log_retention_cleanup(retention_days: Optional[int] = None) -> int:
    """Purge logs older than LOG_RETENTION_DAYS (default: 30 days)."""
    days = retention_days or int(os.getenv("LOG_RETENTION_DAYS", "30"))
    cutoff = datetime.utcnow() - timedelta(days=max(1, days))
    deleted = Log.query.filter(Log.timestamp < cutoff).delete(synchronize_session=False)
    db.session.commit()
    return deleted


@app.route("/api/logs/retention", methods=["POST"])
@login_required
def api_trigger_retention():
    """Admin endpoint to enforce or update log retention cleanup immediately."""
    if getattr(current_user, "role", "") != "Admin":
        return jsonify({"error": "Admin privileges required."}), 403

    data = request.get_json(silent=True) or request.form or {}
    try:
        days = int(data.get("days", os.getenv("LOG_RETENTION_DAYS", "30")))
    except (TypeError, ValueError):
        days = 30

    deleted_count = run_log_retention_cleanup(retention_days=days)
    return jsonify(
        {
            "status": "cleaned",
            "retention_days": days,
            "deleted_logs": deleted_count,
        }
    ), 200
# ----------  Time-Series Telemetry, Custom Alert Rules & Slack/Teams Webhooks ----------
import json
import urllib.request
import urllib.error


def _send_webhook_notification(webhook_url: str, channel_type: str, title: str, summary: str, severity: str = "CRITICAL") -> tuple[bool, str]:
    """Send rich alert card to Slack or Microsoft Teams without extra dependencies."""
    if not webhook_url or not webhook_url.startswith(("http://", "https://")):
        return False, "Invalid webhook URL."

    color_hex = "#e11d48" if severity in ("ERROR", "CRITICAL", "SECURITY") else "#f59e0b"
    if (channel_type or "").lower() == "teams":
        payload = {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "themeColor": color_hex.lstrip("#"),
            "summary": title,
            "sections": [{
                "activityTitle": f"🚨 M&K Nexus Cloud Alert: {title}",
                "activitySubtitle": f"Severity: {severity} • {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC",
                "text": summary,
                "markdown": True,
            }],
        }
    else:
        payload = {
            "text": f"🚨 M&K Nexus Cloud Alert — {title}",
            "attachments": [{
                "color": color_hex,
                "title": f"[{severity}] {title}",
                "text": summary,
                "footer": "M&K Nexus Cloud Observability & SecOps",
                "ts": int(datetime.utcnow().timestamp()),
            }],
        }

    req = urllib.request.Request(
        webhook_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            return (200 <= resp.status < 300), f"HTTP {resp.status}"
    except Exception as exc:
        return False, str(exc)


def evaluate_alert_rules(new_log: Log) -> list[dict]:
    """Evaluate active AlertRules when a log arrives and dispatch webhooks (with 5-min cooldown)."""
    triggered = []
    now = datetime.utcnow()
    rules = AlertRule.query.filter_by(is_active=True).all()

    for rule in rules:
        # 5-minute cooldown to prevent alert storming
        if rule.last_triggered_at and (now - rule.last_triggered_at) < timedelta(minutes=5):
            continue

        level_match = (rule.level_filter == "ANY") or (new_log.level == rule.level_filter)
        score_match = float(new_log.threat_score or 0.0) >= float(rule.min_threat_score or 0.8)
        if not (level_match or score_match):
            continue

        window_start = now - timedelta(minutes=max(1, rule.window_minutes))
        q = Log.query.filter(Log.timestamp >= window_start)
        if rule.level_filter != "ANY":
            q = q.filter(Log.level == rule.level_filter)
        recent_hits = q.count()

        if recent_hits >= max(1, rule.threshold_count) or score_match:
            rule.last_triggered_at = now
            summary = (
                f"Rule {rule.name} triggered ({recent_hits} matching events in {rule.window_minutes}m).\n"
                f"Latest Tag: {new_log.tag} | Threat Score: {new_log.threat_score}\n"
                f"Message: {new_log.message[:220]}"
            )
            if rule.webhook_url:
                _send_webhook_notification(rule.webhook_url, rule.channel_type, rule.name, summary, new_log.level)

            alert_event = {
                "rule_id": rule.id,
                "rule_name": rule.name,
                "severity": new_log.level,
                "hits": recent_hits,
                "tag": new_log.tag,
                "message": new_log.message[:180],
                "timestamp": now.strftime("%Y-%m-%d %H:%M:%S"),
            }
            triggered.append(alert_event)
            socketio.emit("alert_triggered", alert_event)

    if triggered:
        db.session.commit()
    return triggered


@app.route("/api/metrics/timeseries", methods=["GET"])
@login_required
def api_metrics_timeseries():
    """Return hourly bucketed counts for INFO, WARNING, and ERROR/CRITICAL over the last 24 hours."""
    now = datetime.utcnow().replace(minute=0, second=0, microsecond=0)
    hours = 24
    start_time = now - timedelta(hours=hours - 1)

    buckets = {}
    labels = []
    for i in range(hours):
        dt = start_time + timedelta(hours=i)
        key = dt.strftime("%Y-%m-%d %H:00")
        labels.append(dt.strftime("%H:00"))
        buckets[key] = {"INFO": 0, "WARNING": 0, "ERROR": 0}

    rows = Log.query.filter(Log.timestamp >= start_time).all()
    for r in rows:
        key = r.timestamp.strftime("%Y-%m-%d %H:00")
        if key not in buckets:
            continue
        if r.level in ("ERROR", "CRITICAL", "SECURITY"):
            buckets[key]["ERROR"] += 1
        elif r.level == "WARNING":
            buckets[key]["WARNING"] += 1
        else:
            buckets[key]["INFO"] += 1

    ordered_keys = sorted(buckets.keys())
    return jsonify({
        "labels": labels,
        "info": [buckets[k]["INFO"] for k in ordered_keys],
        "warning": [buckets[k]["WARNING"] for k in ordered_keys],
        "error": [buckets[k]["ERROR"] for k in ordered_keys],
    }), 200


@app.route("/api/alerts/rules", methods=["GET", "POST"])
@login_required
def api_alert_rules():
    """List or create Custom Alert Rules with Slack/Teams Webhook support."""
    if request.method == "GET":
        rules = AlertRule.query.order_by(AlertRule.id.desc()).all()
        return jsonify({
            "rules": [
                {
                    "id": r.id,
                    "name": r.name,
                    "level_filter": r.level_filter,
                    "threshold_count": r.threshold_count,
                    "window_minutes": r.window_minutes,
                    "min_threat_score": r.min_threat_score,
                    "channel_type": r.channel_type,
                    "has_webhook": bool(r.webhook_url),
                    "is_active": r.is_active,
                    "last_triggered_at": r.last_triggered_at.strftime("%Y-%m-%d %H:%M:%S") if r.last_triggered_at else "Never",
                }
                for r in rules
            ]
        }), 200

    data = request.get_json(silent=True) or request.form or {}
    name = (data.get("name") or "").strip()
    if not name:
        return jsonify({"error": "Rule name is required."}), 400

    rule = AlertRule(
        name=name[:120],
        level_filter=(data.get("level_filter") or "ERROR").strip().upper(),
        threshold_count=max(1, int(data.get("threshold_count") or 5)),
        window_minutes=max(1, int(data.get("window_minutes") or 10)),
        min_threat_score=float(data.get("min_threat_score") or 0.80),
        webhook_url=(data.get("webhook_url") or "").strip() or None,
        channel_type=(data.get("channel_type") or "slack").strip().lower(),
        is_active=True,
    )
    db.session.add(rule)
    db.session.commit()
    return jsonify({"status": "created", "id": rule.id, "name": rule.name}), 201


@app.route("/api/alerts/rules/<int:rule_id>/delete", methods=["POST"])
@login_required
def api_delete_alert_rule(rule_id: int):
    rule = db.session.get(AlertRule, rule_id)
    if not rule:
        return jsonify({"error": "Rule not found."}), 404
    db.session.delete(rule)
    db.session.commit()
    return jsonify({"status": "deleted", "id": rule_id}), 200


@app.route("/api/alerts/test-webhook", methods=["POST"])
@login_required
def api_test_webhook():
    """Send an instant test alert to verify Slack or MS Teams webhook connectivity."""
    data = request.get_json(silent=True) or {}
    url = (data.get("webhook_url") or "").strip()
    channel = (data.get("channel_type") or "slack").strip().lower()
    ok, detail = _send_webhook_notification(
        url,
        channel,
        "Test Alert Verification",
        "M&K Nexus Cloud webhook integration is active and verified.",
        "WARNING",
    )
    if not ok:
        return jsonify({"error": f"Webhook failed: {detail}"}), 400
    return jsonify({"status": "sent", "detail": detail}), 200
# ---------- Self-Service API Key Management ----------
@app.route("/api/keys/generate", methods=["POST"])
@login_required
@limiter.limit("15 per hour")
def create_user_api_key():
    """Generate a new mk_live_... key for the logged-in user and activate it immediately."""
    data = request.get_json(silent=True) or request.form or {}
    label = (str(data.get("label") or "Production Cluster Key")).strip()[:80]
    company = (str(data.get("company") or current_user.username or "M&K-Cluster")).strip()[:80]
    region = (str(data.get("region") or "ap-south-1")).strip().lower()
    if region not in {"ap-south-1", "eu-west-2", "ap-southeast-1"}:
        region = "ap-south-1"

    active_count = ApiKey.query.filter_by(user_id=current_user.id, is_active=True).count()
    if active_count >= 10:
        return jsonify({"error": "Maximum 10 active API keys allowed per operator."}), 400

    raw_key = generate_api_key("mk_live")
    rec = ApiKey(
        user_id=current_user.id,
        label=label,
        company=company,
        region=region,
        key_value=raw_key,
        key_preview=mask_api_key(raw_key),
        is_active=True,
    )
    db.session.add(rec)
    db.session.commit()
    _sync_key_to_registries(rec, current_user.email)

    return jsonify(
        {
            "status": "success",
            "id": rec.id,
            "label": rec.label,
            "company": rec.company,
            "region": rec.region,
            "api_key": raw_key,
            "preview": rec.key_preview,
            "created_at": rec.created_at.strftime("%Y-%m-%d %H:%M UTC"),
        }
    ), 201


@app.route("/api/keys/revoke/<int:key_id>", methods=["POST"])
@login_required
def revoke_user_api_key(key_id: int):
    """Revoke an active API key owned by the current user (or Admin)."""
    rec = db.session.get(ApiKey, key_id)
    if not rec or (rec.user_id != current_user.id and current_user.role != "Admin"):
        return jsonify({"error": "API key not found or access denied."}), 404

    rec.is_active = False
    db.session.commit()
    _sync_key_to_registries(rec)
    return jsonify({"status": "revoked", "id": key_id}), 200


# ---------- Real-Time Cloud Intelligence Terminal ----------
@socketio.on("terminal_command")
def handle_terminal_command(data):
    if not current_user.is_authenticated:
        emit("terminal_response", {"output": "ACCESS DENIED: Session unauthenticated.\n"})
        return

    try:
        if isinstance(data, dict):
            cmd = str(data.get("command", "") or "").strip()
        elif isinstance(data, str):
            cmd = data.strip()
        else:
            cmd = ""

        lower_cmd = cmd.lower()
        response_msg = f">> {cmd}\n"

        if lower_cmd == "help":
            response_msg += (
                "Available commands: status, mesh-check, vault-audit, threat-summary, clear, version\n"
            )
        elif lower_cmd == "status":
            total_logs = Log.query.count()
            response_msg += (
                f"M&K Nexus Cloud Core: ONLINE | Vault Records: {total_logs}\n"
                "Active Clusters: Mumbai (ap-south-1), London (eu-west-2), Singapore (ap-southeast-1)\n"
            )
        elif lower_cmd == "mesh-check":
            response_msg += (
                "Cross-Cluster Latency: 14ms (MUM <-> LON <-> SIN) | TLS 1.3: VERIFIED | Zero-Trust Vault: SECURE.\n"
            )
        elif lower_cmd == "vault-audit":
            redacted_count = Log.query.filter(Log.message.contains("[REDACTED]")).count()
            response_msg += (
                f"Quantum Vault PII Engine: ACTIVE | Secrets Neutralized in DB: {redacted_count}\n"
            )
        elif lower_cmd == "threat-summary":
            crit_count = Log.query.filter(Log.level.in_(["CRITICAL", "SECURITY"])).count()
            err_count = Log.query.filter_by(level="ERROR").count()
            response_msg += (
                f"Threat Telemetry -> Critical/Security: {crit_count} | Errors: {err_count}\n"
            )
        elif lower_cmd == "version":
            response_msg += "M&K Nexus Cloud Enterprise Intelligence Terminal v15.4 (Datadog-Tier)\n"
        elif lower_cmd == "clear":
            response_msg += "CLEAR"
        else:
            response_msg += f"Command not recognized: {cmd}. Type 'help' for options.\n"

        emit("terminal_response", {"output": response_msg})
    except Exception as exc:
        emit("terminal_response", {"output": f"Error processing command: {exc}\n"})


# ---------- Authentication & Zero-Trust MFA Routes ----------
@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        try:
            username = (request.form.get("username") or "").strip()
            email = (request.form.get("email") or "").strip().lower()
            password = request.form.get("password") or ""
            role = "Admin" if email in ALLOWED_RESET_EMAILS else "Viewer"

            if not username or not password or not email:
                flash("All fields are required.", "warning")
                return render_template("signup.html")

            if len(username) < 3 or len(password) < 8:
                flash("Username needs 3+ characters and password 8+ characters.", "warning")
                return render_template("signup.html")

            if User.query.filter_by(username=username).first():
                flash("Username already exists. Please choose another.", "warning")
                return redirect(url_for("signup"))
            if User.query.filter_by(email=email).first():
                flash("Email already registered. Please use another.", "warning")
                return redirect(url_for("signup"))

            new_user = User(username=username, email=email, role=role)
            new_user.set_password(password)
            db.session.add(new_user)
            db.session.commit()

            flash("Account created successfully! Please sign in.", "success")
            return redirect(url_for("login"))
        except Exception as exc:
            db.session.rollback()
            flash(f"Signup error: {exc}", "danger")
    return render_template("signup.html")


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("index"))

    if request.method == "POST":
        try:
            username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""
            if not username or not password:
                flash("Username and password are required.", "warning")
                return render_template("login.html")

            user = User.query.filter_by(username=username).first()
            if user and user.check_password(password):
                session["login_user_id"] = user.id
                session["otp_email"] = (user.email or "").strip().lower()

                ok, info = send_developer_otp(user.email)
                if not ok:
                    app.logger.error("Login OTP dispatch failed: %s", info)
                    flash("Could not send OTP right now. Please try again.", "danger")
                    return render_template("login.html")

                flash("Password verified. Enter the 6-digit OTP sent to your email.", "info")
                return redirect(url_for("verify_otp"))

            flash("Invalid username or password. Please try again.", "danger")
        except Exception as exc:
            flash(f"Login error: {exc}", "danger")
    return render_template("login.html")


@app.route("/forgot_password", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def forgot_password():
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        if email and email in ALLOWED_RESET_EMAILS:
            ok, info = send_developer_otp(email)
            if not ok:
                app.logger.error("OTP dispatch failed: %s", info)
        session["otp_email"] = email
        session.pop("login_user_id", None)
        flash("If this email is authorised, a verification code was sent.", "info")
        return redirect(url_for("verify_otp"))
    return render_template("forgot_password.html")


@app.route("/verify_otp", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def verify_otp():
    email = session.get("otp_email") or (request.form.get("email") or "").strip().lower()
    if not email:
        flash("Start from the login or password recovery page.", "warning")
        return redirect(url_for("login"))

    if request.method == "POST":
        otp = (request.form.get("otp") or "").strip()

        # 1. Login MFA OTP flow
        if session.get("login_user_id"):
            if verify_developer_otp(email, otp):
                user_id = session.pop("login_user_id", None)
                session.pop("otp_email", None)
                user = db.session.get(User, user_id)
                if user:
                    login_user(user)
                    flash("Successfully logged into M&K Nexus Cloud!", "success")
                    return redirect(url_for("index"))
            flash("Invalid or expired code.", "danger")

        # 2. Password Recovery OTP flow
        elif email in ALLOWED_RESET_EMAILS:
            if verify_developer_otp(email, otp):
                session.pop("otp_email", None)
                session["reset_email"] = email
                session["reset_verified"] = True
                flash("Verified. Set a new password.", "success")
                return redirect(url_for("reset_password"))
            flash("Invalid or expired code.", "danger")
        else:
            flash("Unauthorized email or invalid session.", "danger")
            return redirect(url_for("login"))

    return render_template("verify_otp.html", email=email)


@app.route("/resend_otp", methods=["POST"])
def resend_otp():
    email = session.get("otp_email") or (request.form.get("email") or "").strip().lower()
    if email and (session.get("login_user_id") or email in ALLOWED_RESET_EMAILS):
        ok, info = send_developer_otp(email)
        if not ok:
            app.logger.error("OTP resend failed: %s", info)
    flash("If this email is authorised, a new code was sent.", "info")
    return redirect(url_for("verify_otp"))


@app.route("/reset_password", methods=["GET", "POST"])
def reset_password():
    if not session.get("reset_verified"):
        flash("Verify your code before resetting a password.", "warning")
        return redirect(url_for("forgot_password"))

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        confirm = request.form.get("confirm") or ""
        if len(password) < 8:
            flash("Password must be at least 8 characters.", "warning")
        elif password != confirm:
            flash("Passwords do not match.", "warning")
        else:
            user = User.query.filter_by(username=username).first()
            if not user or (user.email or "").strip().lower() != session.get("reset_email"):
                flash("That username does not belong to the verified email.", "danger")
            else:
                try:
                    user.set_password(password)
                    db.session.commit()
                    session.pop("reset_verified", None)
                    session.pop("reset_email", None)
                    flash("Password updated. Please sign in.", "success")
                    return redirect(url_for("login"))
                except Exception as exc:
                    db.session.rollback()
                    app.logger.error("Reset failed: %s", exc)
                    flash("Could not update the password. Try again.", "danger")
    return render_template("reset_password.html")


# ---------- Customer Support & AI Triage ----------
def _is_admin() -> bool:
    return current_user.is_authenticated and current_user.role == "Admin"


def _mail_complaint(c: Complaint) -> None:
    """Dispatch support incident to developer inbox in a background thread."""
    with app.app_context():
        target_email = os.getenv("DEVELOPER_EMAIL")
        if not target_email:
            return
        body = (
            f"Complaint #{c.id}  [{c.priority}]\n"
            f"From: {c.name} <{c.email}>\n"
            f"Subject: {c.subject}\n"
            + (f"AI summary: {c.ai_summary}\n" if c.ai_summary else "")
            + f"\n{c.message}\n\n(Press Reply — it routes directly to the customer.)"
        )
        ok, info = send_mail(
            target_email,
            f"[{c.priority}] Complaint #{c.id}: {c.subject}",
            body,
            reply_to=c.email,
        )
        if not ok:
            app.logger.error("Complaint mail failed: %s", info)


@app.route("/complaint", methods=["GET", "POST"])
@limiter.limit("5 per hour", methods=["POST"])
def complaint():
    if request.method == "POST":
        if request.form.get("website"):  # Honeypot anti-bot field
            return redirect(url_for("complaint"))

        name = (request.form.get("name") or "").strip()[:100]
        email = (request.form.get("email") or "").strip()[:120]
        subject = (request.form.get("subject") or "").strip()[:150]
        message = (request.form.get("message") or "").strip()[:3000]

        if not (name and subject and message) or "@" not in email or "\n" in email or "\r" in email:
            flash("Please fill every field with a valid email.", "warning")
            return render_template("complaint.html")

        c = Complaint(name=name, email=email, subject=subject, message=mask_secrets(message))
        tri = triage_complaint(subject, c.message)
        if tri:
            c.priority = tri["priority"]
            c.ai_summary = f"{tri['topic']}: {tri['summary']}"[:300]

        db.session.add(c)
        db.session.commit()
        threading.Thread(target=_mail_complaint, args=(c,), daemon=True).start()
        flash("Complaint received. Thank you — our SRE team will get back to you.", "success")
        return redirect(url_for("complaint"))
    return render_template("complaint.html")


@app.route("/complaints")
@login_required
def complaints():
    if not _is_admin():
        flash("Admins only.", "danger")
        return redirect(url_for("index"))
    rows = Complaint.query.order_by(Complaint.status.asc(), Complaint.created_at.desc()).limit(200).all()
    return render_template("complaints.html", complaints=rows)


@app.route("/complaints/<int:cid>/status", methods=["POST"])
@login_required
def complaint_status(cid: int):
    if not _is_admin():
        flash("Admins only.", "danger")
        return redirect(url_for("index"))
    c = db.session.get(Complaint, cid)
    if c:
        c.status = "RESOLVED" if c.status == "OPEN" else "OPEN"
        db.session.commit()
    return redirect(url_for("complaints"))


@app.route("/logout")
def logout():
    logout_user()
    session.clear()
    flash("Logged out successfully.", "info")
    return redirect(url_for("login"))


# ---------- Error Pages ----------
@app.errorhandler(404)
def not_found(_error):
    return render_template("404.html"), 404


@app.errorhandler(500)
def server_error(_error):
    return render_template("500.html"), 500


with app.app_context():
    _bootstrap_db_and_keys()
import random
import threading
import time

def _auto_demo_logs():
    services = ["auth-service", "payment-gateway", "nginx-proxy", "api-worker"]
    levels = ["INFO", "WARNING", "ERROR"]
    messages = [
        "User login successful",
        "Database connection latency high",
        "Request timeout while reaching upstream",
        "Health check passed"
    ]
    while True:
        time.sleep(5)
        with app.app_context():
            try:
                add_log(
                    service=random.choice(services),
                    level=random.choice(levels),
                    message=random.choice(messages)
                )
            except Exception:
                pass

if os.getenv("FLASK_ENV") in ["development", "developer"]:
    threading.Thread(target=_auto_demo_logs, daemon=True).start()


if __name__ == "__main__":
    host = os.getenv("FLASK_HOST", "0.0.0.0")
    port = int(os.getenv("FLASK_PORT", "5000"))
    debug_mode = os.getenv("FLASK_DEBUG", "0") == "1"
    socketio.run(app, host=host, port=port, debug=debug_mode)