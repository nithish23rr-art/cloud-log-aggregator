"""M&K Nexus Cloud — Datadog-Tier Seed Data & Test Fixtures Blueprint."""
from datetime import datetime, timedelta
import random

from flask import Blueprint, current_app, flash, jsonify, redirect, request, url_for
from flask_login import current_user, login_required

from log_parser import parse_line

seed_bp = Blueprint("seed_bp", __name__)

SAMPLE_EVENTS = [
    ("INFO", "Auth-Service", "Operator session verified via TLS 1.3 handshake from ap-south-1"),
    ("INFO", "API-Gateway", "POST /api/v3/hub/ingest 200 OK (18ms) payload=4.2KB"),
    ("INFO", "Vault-Guard", "Zero-trust secret scanner verified batch #8841 cleanly"),
    ("WARNING", "API-Gateway", "Elevated p99 latency (342ms) detected on /v2/enterprise/ingest"),
    ("WARNING", "Redis-Cache", "Rate-limit threshold 82% reached for tenant Company_A"),
    ("ERROR", "Payment-Worker", "ConnectionTimeoutError: upstream settlement gateway timed out after 5000ms"),
    ("ERROR", "DB-Replica-EU", "Deadlock found when trying to get lock; try restarting transaction"),
    ("CRITICAL", "Vault-Guard", "SQLi payload blocked: UNION SELECT password FROM users WHERE id=1"),
    ("SECURITY", "IAM-Shield", "Brute-force login burst blocked: 18 failed attempts from 185.220.101.4"),
    ("INFO", "Auth-Service", "User login password=SuperSecret123! api_key=mk_live_9876543210abcdef"),
]


def run_seed_fixtures(log_count: int = 80) -> dict:
    """Populate realistic multi-day logs, duplicate error bursts, and demo users."""
    db = current_app.extensions["sqlalchemy"]
    # Import models safely from running app module without circular import loops
    import sys
    main_mod = sys.modules.get("app") or sys.modules.get("_main_")
    User = main_mod.User
    Log = main_mod.Log

    db.create_all()

    # 1. Create Demo Operator & Viewer accounts for RBAC testing
    demo_users = [
        ("ops_lead", "ops@mknexus.io", "Operator@123", "Operator"),
        ("auditor_view", "viewer@mknexus.io", "Viewer@123", "Viewer"),
    ]
    created_users = 0
    for uname, email, pwd, role in demo_users:
        if not User.query.filter_by(username=uname).first():
            u = User(username=uname, email=email, role=role)
            u.set_password(pwd)
            db.session.add(u)
            created_users += 1
    db.session.commit()

    # 2. Generate time-distributed logs across the last 24 hours
    now = datetime.utcnow()
    created_logs = 0

    for _ in range(log_count):
        level, tag, raw_msg = random.choice(SAMPLE_EVENTS)
        parsed = parse_line(raw_msg, redact=True)
        ts = now - timedelta(hours=random.uniform(0, 24))

        db.session.add(
            Log(
                timestamp=ts,
                level=level,
                message=parsed["message"][:1000],
                tag=tag,
                trace_id=parsed["trace_id"],
                sentiment="Critical" if level in ("ERROR", "CRITICAL", "SECURITY") else "Neutral",
                threat_score=parsed["threat_score"],
            )
        )
        created_logs += 1

    # 3. Inject a duplicate error burst (15 identical errors for Phase 2 Grouping test)
    burst_msg = "ConnectionTimeoutError: upstream settlement gateway timed out after 5000ms"
    for m in range(15):
        parsed = parse_line(burst_msg, redact=True)
        db.session.add(
            Log(
                timestamp=now - timedelta(minutes=m * 2),
                level="ERROR",
                message=parsed["message"],
                tag="Payment-Worker",
                trace_id=parsed["trace_id"],
                sentiment="Critical",
                threat_score=0.82,
            )
        )
        created_logs += 1

    db.session.commit()
    return {"users_created": created_users, "logs_created": created_logs}


@seed_bp.route("/api/seed", methods=["POST"])
@login_required
def trigger_seed_route():
    """Admin-only endpoint to inject test fixtures from Dashboard or API."""
    if getattr(current_user, "role", "") != "Admin":
        if request.is_json:
            return jsonify({"error": "Admin privileges required to seed data."}), 403
        flash("Admin privileges required to generate seed data.", "danger")
        return redirect(url_for("index"))

    data = request.get_json(silent=True) or request.form or {}
    try:
        count = min(max(int(data.get("count", 80)), 10), 500)
    except (TypeError, ValueError):
        count = 80

    result = run_seed_fixtures(log_count=count)
    if request.is_json:
        return jsonify({"status": "seeded", **result}), 201

    flash(
        f"Seeded {result['logs_created']} telemetry logs & {result['users_created']} demo users!",
        "success",
    )
    return redirect(url_for("index"))


if __name__ == "__main__":
    from app import app
    with app.app_context():
        res = run_seed_fixtures(80)
        print(f"[SEED COMPLETE] Created {res['users_created']} users and {res['logs_created']} logs.")