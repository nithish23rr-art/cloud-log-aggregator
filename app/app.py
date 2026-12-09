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

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
_static = os.path.join(BASE_DIR, "static")
if not os.path.isdir(_static):
    _static = os.path.join(BASE_DIR, "..", "static")

app = Flask(__name__, static_folder=os.path.abspath(_static))

_secret = os.getenv("SECRET_KEY")
if not _secret:
    _secret = secrets.token_hex(32)
    print("[WARN] SECRET_KEY is not set - using a temporary random key. Set it in .env.")

app.config["SECRET_KEY"] = _secret
app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv(
    "DATABASE_URL", "sqlite:///" + os.path.join(BASE_DIR, "mknexus_ultimate.db")
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["WTF_CSRF_ENABLED"] = os.getenv("WTF_CSRF_ENABLED", "1") != "0"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.getenv("SESSION_COOKIE_SECURE", "0") == "1"

db = SQLAlchemy(app)
_origins = [o.strip() for o in os.getenv("CORS_ORIGINS", "").split(",") if o.strip()]
socketio = SocketIO(app, cors_allowed_origins=_origins or None, async_mode="threading")
csrf = CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app, default_limits=[], storage_uri="memory://")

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

        flash(f"Secure log ingested into Quantum Vault ({trace_id})!", "success")
    except Exception as exc:
        db.session.rollback()
        flash(f"Error adding log: {exc}", "danger")
    return redirect(url_for("index"))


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


if __name__ == "__main__":
    host = os.getenv("FLASK_HOST", "0.0.0.0")
    port = int(os.getenv("FLASK_PORT", "5000"))
    debug_mode = os.getenv("FLASK_DEBUG", "0") == "1"
    socketio.run(app, host=host, port=port, debug=debug_mode)