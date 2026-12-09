"""M&K Nexus Cloud — Comprehensive Application & Security Test Suite (tests/test_app.py)."""
import os
import sys
import tempfile
import time
import unittest

_tmp = tempfile.mkdtemp()
os.environ.update(
    {
        "DATABASE_URL": "sqlite:///" + os.path.join(_tmp, "t.db"),
        "WTF_CSRF_ENABLED": "0",
        "SECRET_KEY": "test_secret_key_for_unit_suite",
        "DEVELOPER_EMAIL": "owner@example.com",
        "NEXUS_DEMO_KEYS": "1",
    }
)
os.environ.pop("ANTHROPIC_API_KEY", None)
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))

import app as nexus  # noqa: E402
from api_keys import ALERT_KEYS, ENTERPRISE_KEYS, HUB_KEYS  # noqa: E402


class AppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        nexus.app.config["RATELIMIT_ENABLED"] = False
        nexus.limiter.enabled = False
        with nexus.app.app_context():
            nexus.db.create_all()

    def setUp(self):
        self.c = nexus.app.test_client()

    def _login_as(self, username: str, email: str, password: str = "StrongPass123!") -> None:
        """Helper to create an operator account and complete MFA login in test client."""
        with nexus.app.app_context():
            user = nexus.User.query.filter_by(username=username).first()
            if not user:
                role = "Admin" if email.lower() in nexus.ALLOWED_RESET_EMAILS else "Viewer"
                user = nexus.User(username=username, email=email.lower(), role=role)
                user.set_password(password)
                nexus.db.session.add(user)
                nexus.db.session.commit()

        nexus.send_developer_otp = lambda target_email: (True, "mocked_otp_dispatched")
        nexus.verify_developer_otp = lambda target_email, code: code == "654321"

        res = self.c.post("/login", data={"username": username, "password": password})
        self.assertEqual(res.status_code, 302)
        res_otp = self.c.post("/verify_otp", data={"otp": "654321"})
        self.assertEqual(res_otp.status_code, 302)

    def test_complaint_saved_and_mailed_with_reply_to(self):
        sent = []
        nexus.send_mail = (
            lambda to, subj, body, reply_to=None: sent.append((to, subj, reply_to)) or (True, "ok")
        )
        r = self.c.post(
            "/complaint",
            data={
                "name": "Ravi",
                "email": "ravi@x.com",
                "subject": "App down",
                "message": "dashboard broken, password=abc",
            },
        )
        self.assertEqual(r.status_code, 302)
        time.sleep(0.3)
        self.assertEqual(sent[0][0], "owner@example.com")
        self.assertEqual(sent[0][2], "ravi@x.com")
        with nexus.app.app_context():
            c = nexus.Complaint.query.first()
            self.assertEqual(c.status, "OPEN")
            self.assertNotIn("abc", c.message)
            self.assertIn("*", c.message)

    def test_honeypot_and_bad_email_rejected(self):
        before = self._count()
        self.c.post(
            "/complaint",
            data={
                "name": "b",
                "email": "b@x.com",
                "subject": "s",
                "message": "m",
                "website": "spam",
            },
        )
        self.c.post(
            "/complaint",
            data={"name": "b", "email": "nope", "subject": "s", "message": "m"},
        )
        self.assertEqual(self._count(), before)

    def _count(self):
        with nexus.app.app_context():
            return nexus.Complaint.query.count()

    def test_signup_cannot_self_assign_admin(self):
        self.c.post(
            "/signup",
            data={
                "username": "mallory",
                "email": "m@x.com",
                "password": "longenough1",
                "role": "Admin",
            },
        )
        with nexus.app.app_context():
            self.assertEqual(nexus.User.query.filter_by(username="mallory").first().role, "Viewer")

    def test_developer_email_gets_admin_and_recovery_list(self):
        self.assertIn("owner@example.com", nexus.ALLOWED_RESET_EMAILS)

    def test_dashboard_and_complaints_need_login(self):
        self.assertEqual(self.c.get("/").status_code, 302)
        self.assertEqual(self.c.get("/complaints").status_code, 302)
        self.assertEqual(self.c.get("/complaint").status_code, 200)
        self.assertEqual(self.c.get("/intro").status_code, 200)

    def test_socket_rejects_anonymous(self):
        sc = nexus.socketio.test_client(nexus.app, flask_test_client=self.c)
        self.assertFalse(sc.is_connected())

    def test_login_mfa_otp_and_dashboard_access(self):
        self._login_as("sre_operator", "owner@example.com")
        dash = self.c.get("/")
        self.assertEqual(dash.status_code, 200)
        self.assertEqual(dash.headers.get("X-Content-Type-Options"), "nosniff")

    def test_add_log_quantum_vault_redaction(self):
        self._login_as("vault_tester", "vault@example.com")
        res = self.c.post(
            "/add_log",
            data={
                "level": "ERROR",
                "tag": "Auth-Service",
                "message": "Login failed password=TopSecret99 token=Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
            },
        )
        self.assertEqual(res.status_code, 302)
        with nexus.app.app_context():
            latest = nexus.Log.query.order_by(nexus.Log.id.desc()).first()
            self.assertIsNotNone(latest)
            self.assertNotIn("TopSecret99", latest.message)
            self.assertIn("[REDACTED]", latest.message)
            self.assertTrue(latest.trace_id.startswith("#MK-TRC-"))

    def test_self_service_api_key_generate_and_revoke(self):
        self._login_as("key_admin", "key_admin@example.com")
        gen = self.c.post(
            "/api/keys/generate",
            json={"label": "CI Pipeline Key", "company": "Acme-Prod", "region": "eu-west-2"},
        )
        self.assertEqual(gen.status_code, 201)
        payload = gen.get_json()
        raw_key = payload["api_key"]
        key_id = payload["id"]

        self.assertTrue(raw_key.startswith("mk_live_"))
        self.assertIn(raw_key, HUB_KEYS)
        self.assertIn(raw_key, ENTERPRISE_KEYS)
        self.assertIn(raw_key, ALERT_KEYS)

        rev = self.c.post(f"/api/keys/revoke/{key_id}")
        self.assertEqual(rev.status_code, 200)
        self.assertNotIn(raw_key, HUB_KEYS)
        self.assertNotIn(raw_key, ENTERPRISE_KEYS)
        self.assertNotIn(raw_key, ALERT_KEYS)


if __name__ == "__main__":
    unittest.main()