"""M&K Nexus Cloud — Zero-Trust Developer MFA & OTP Engine (Enterprise Hardened).

Backward-compatible drop-in replacement for otp_utils.py:
- send_developer_otp(developer_email) -> tuple[bool, str]
- verify_developer_otp(developer_email, entered_otp) -> bool

Security & Architecture Enhancements:
- Cryptographically secure CSPRNG 6-digit OTP generation (secrets.randbelow)
- HMAC-SHA256 salted digest storage (no plaintext OTPs held in RAM or Redis)
- Constant-time verification (hmac.compare_digest) + single-use burn on success
- 10-minute default TTL (OTP_TTL_SECONDS=600, synced with verify_otp.html)
- 5-attempt brute-force lockout & 30-second resend cooldown with exact wait feedback
- Automatic expired-record eviction (Anti-DoS memory cap)
- Optional Redis backend when REDIS_URL is configured for multi-worker deployments
"""
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import threading
import time
from typing import Dict, Optional, Tuple

from mailer import mail_configured, send_mail

logger = logging.getLogger("mknexus.mfa")

# Configurable via environment variables with Enterprise defaults
OTP_TTL_SECONDS: int = int(os.getenv("OTP_TTL_SECONDS", "600"))     # 10 minutes (matches UI timer)
MAX_ATTEMPTS: int = int(os.getenv("OTP_MAX_ATTEMPTS", "5"))         # Burn token after 5 wrong tries
RESEND_COOLDOWN: int = int(os.getenv("OTP_RESEND_COOLDOWN", "30"))  # 30s rate-limit between dispatches
MAX_STORE_SIZE: int = int(os.getenv("OTP_MAX_STORE_SIZE", "10000")) # Memory DoS protection cap

# Ephemeral or configured pepper for hashing OTPs in memory/Redis
_OTP_PEPPER: bytes = (
    os.getenv("SECRET_KEY") or secrets.token_hex(32)
).encode("utf-8")

_EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$")

# In-memory fallback store: email -> dict
DEVELOPER_OTP_STORE: Dict[str, dict] = {}
_lock = threading.Lock()

# Optional Redis client for multi-worker Gunicorn / Kubernetes scaling
_redis_client = None
_redis_url = os.getenv("REDIS_URL", "").strip()
if _redis_url:
    try:
        import redis  # type: ignore
        _redis_client = redis.from_url(_redis_url, decode_responses=True, socket_timeout=2)
        _redis_client.ping()
        logger.info("MFA Engine connected to Redis distributed store.")
    except Exception as exc:
        logger.warning("Redis unavailable for MFA store (%s); falling back to thread-safe memory.", exc)
        _redis_client = None


def _normalize_email(email: Optional[str]) -> str:
    return (email or "").strip().lower()


def _hash_otp(email: str, otp: str) -> str:
    """Compute keyed HMAC-SHA256 digest so plaintext OTPs are never stored."""
    payload = f"{email}:{otp}".encode("utf-8")
    return hmac.new(_OTP_PEPPER, payload, hashlib.sha256).hexdigest()


def _purge_expired_locked(now: float) -> None:
    """Evict expired entries and enforce upper memory cap (must hold _lock)."""
    expired_keys = [
        k for k, v in DEVELOPER_OTP_STORE.items()
        if now > v.get("expires", 0) or v.get("attempts", 0) >= MAX_ATTEMPTS
    ]
    for k in expired_keys:
        DEVELOPER_OTP_STORE.pop(k, None)

    # If still over cap under heavy load, evict oldest entries
    if len(DEVELOPER_OTP_STORE) >= MAX_STORE_SIZE:
        oldest = sorted(DEVELOPER_OTP_STORE.items(), key=lambda item: item[1].get("sent_at", 0))
        for k, _ in oldest[: max(1, len(DEVELOPER_OTP_STORE) - MAX_STORE_SIZE + 100)]:
            DEVELOPER_OTP_STORE.pop(k, None)


def _store_get(email: str) -> Optional[dict]:
    if _redis_client is not None:
        try:
            raw = _redis_client.get(f"mknexus:mfa:{email}")
            return json.loads(raw) if raw else None
        except Exception as exc:
            logger.error("Redis MFA read error: %s", exc)
    with _lock:
        return DEVELOPER_OTP_STORE.get(email)


def _store_set(email: str, record: dict, ttl: int) -> None:
    if _redis_client is not None:
        try:
            _redis_client.setex(f"mknexus:mfa:{email}", max(1, ttl), json.dumps(record))
            return
        except Exception as exc:
            logger.error("Redis MFA write error: %s", exc)
    with _lock:
        _purge_expired_locked(time.time())
        DEVELOPER_OTP_STORE[email] = record


def _store_delete(email: str) -> None:
    if _redis_client is not None:
        try:
            _redis_client.delete(f"mknexus:mfa:{email}")
            return
        except Exception as exc:
            logger.error("Redis MFA delete error: %s", exc)
    with _lock:
        DEVELOPER_OTP_STORE.pop(email, None)


def send_developer_otp(developer_email: str) -> Tuple[bool, str]:
    """Generate and dispatch a single-use 6-digit MFA code to a verified email address."""
    email = _normalize_email(developer_email)
    if not email or not _EMAIL_RE.match(email):
        return False, "A valid developer email address is required."
    if not mail_configured():
        return False, "Mail delivery gateway is not configured."

    now = time.time()
    trace_id = f"#MK-MFA-{secrets.token_hex(3).upper()}"

    # Check resend cooldown atomically
    if _redis_client is None:
        with _lock:
            _purge_expired_locked(now)
            prev = DEVELOPER_OTP_STORE.get(email)
            if prev:
                elapsed = now - prev.get("sent_at", 0)
                if elapsed < RESEND_COOLDOWN:
                    wait_sec = max(1, int(RESEND_COOLDOWN - elapsed))
                    return False, f"Please wait {wait_sec}s before requesting another code."

            otp = f"{secrets.randbelow(900000) + 100000}"  # 100000 - 999999
            DEVELOPER_OTP_STORE[email] = {
                "otp_hash": _hash_otp(email, otp),
                "expires": now + OTP_TTL_SECONDS,
                "attempts": 0,
                "sent_at": now,
                "trace_id": trace_id,
            }
    else:
        prev = _store_get(email)
        if prev:
            elapsed = now - prev.get("sent_at", 0)
            if elapsed < RESEND_COOLDOWN:
                wait_sec = max(1, int(RESEND_COOLDOWN - elapsed))
                return False, f"Please wait {wait_sec}s before requesting another code."
        otp = f"{secrets.randbelow(900000) + 100000}"
        _store_set(
            email,
            {
                "otp_hash": _hash_otp(email, otp),
                "expires": now + OTP_TTL_SECONDS,
                "attempts": 0,
                "sent_at": now,
                "trace_id": trace_id,
            },
            OTP_TTL_SECONDS,
        )

    ttl_mins = max(1, OTP_TTL_SECONDS // 60)
    subject = f"M&K Nexus Cloud — Developer Verification Code ({trace_id})"
    body = (
        f"M&K NEXUS CLOUD — ZERO-TRUST MFA VERIFICATION\n"
        f"=============================================\n\n"
        f"Your 6-digit single-use security code is:\n\n"
        f"    {otp}\n\n"
        f"• Valid for : {ttl_mins} minutes\n"
        f"• Trace ID  : {trace_id}\n"
        f"• Policy    : Locked automatically after {MAX_ATTEMPTS} failed attempts.\n\n"
        f"If you did not initiate this verification request, ignore this message or "
        f"report an incident via the M&K Nexus Cloud Support Console.\n"
    )

    ok, info = send_mail(email, subject, body)
    if not ok:
        _store_delete(email)  # Never retain an undelivered OTP
        logger.warning("MFA dispatch failed for %s (%s): %s", email, trace_id, info)
        return False, info

    logger.info("MFA OTP dispatched to %s (%s)", email, trace_id)
    return True, "Verification OTP dispatched."


def verify_developer_otp(developer_email: str, entered_otp: str) -> bool:
    """Validate a 6-digit OTP in constant time and burn it upon verification or lockout."""
    email = _normalize_email(developer_email)
    code = (entered_otp or "").strip()

    if not email or len(code) != 6 or not code.isdigit():
        return False

    now = time.time()
    candidate_hash = _hash_otp(email, code)

    if _redis_client is None:
        with _lock:
            rec = DEVELOPER_OTP_STORE.get(email)
            if not rec:
                return False
            if now > rec["expires"] or rec["attempts"] >= MAX_ATTEMPTS:
                DEVELOPER_OTP_STORE.pop(email, None)
                return False

            rec["attempts"] += 1
            if hmac.compare_digest(rec["otp_hash"], candidate_hash):
                DEVELOPER_OTP_STORE.pop(email, None)  # Single-use burn
                logger.info("MFA verified successfully for %s (%s)", email, rec.get("trace_id", ""))
                return True

            if rec["attempts"] >= MAX_ATTEMPTS:
                DEVELOPER_OTP_STORE.pop(email, None)
                logger.warning("MFA token burned after %d failed attempts for %s", MAX_ATTEMPTS, email)
            return False

    # Distributed Redis verification path
    rec = _store_get(email)
    if not rec:
        return False
    if now > rec.get("expires", 0) or rec.get("attempts", 0) >= MAX_ATTEMPTS:
        _store_delete(email)
        return False

    rec["attempts"] = int(rec.get("attempts", 0)) + 1
    if hmac.compare_digest(rec.get("otp_hash", ""), candidate_hash):
        _store_delete(email)
        logger.info("MFA verified successfully for %s (%s)", email, rec.get("trace_id", ""))
        return True

    if rec["attempts"] >= MAX_ATTEMPTS:
        _store_delete(email)
        logger.warning("MFA token burned after %d failed attempts for %s", MAX_ATTEMPTS, email)
    else:
        rem_ttl = max(1, int(rec["expires"] - now))
        _store_set(email, rec, rem_ttl)
    return False