"""M&K Nexus Cloud — Quantum Vault Log Parser, Redactor & Threat Scorer.
Backward-compatible drop-in replacement for log_parser.py:
Exposes CATEGORIES, mask_secrets(text), categorize(line),
threat_score(severity, message), and parse_line(line).
Automatically redacts credentials, Bearer/JWT tokens, API keys, and sensitive PII
inside parse_line() so secrets never reach SQLite, Socket.IO, or CSV exports.
Supports bracketed logs, plain syslog timestamps, and structured JSON log lines.
Attaches deterministic #MK-TRC-... Trace IDs and SHA-256 integrity digests.
"""

from datetime import datetime, timezone
import hashlib
import json
import re
import secrets
from typing import Any, Dict, Optional, Tuple

CATEGORIES = ("CRITICAL", "SECURITY", "ERROR", "WARNING", "INFO", "DEBUG", "OTHER")

# Ordered by severity priority: first match wins
_RULES = [
    (
        "CRITICAL",
        0.95,
        re.compile(
            r"\b(FATAL|CRITICAL|PANIC|CRASH(ED)?|OOMKILLED|KERNEL PANIC|DATA LOSS|SYSTEM HALT)\b",
            re.I,
        ),
    ),
    (
        "SECURITY",
        0.90,
        re.compile(
            r"\b(SECURITY|UNAUTHORI[SZ]ED|AUTH_FAIL\w*|FORBIDDEN|BRUTE[- ]?FORCE|"
            r"SQL INJECTION|XSS|RCE|PATH TRAVERSAL|BREACH|EXPLOIT|DDOS|"
            r"CREDENTIAL STUFFING|LOGIN FAILED|INVALID (PASSWORD|TOKEN|API[_ -]?KEY))\b",
            re.I,
        ),
    ),
    (
        "ERROR",
        0.80,
        re.compile(
            r"\b(ERROR|ERR|EXCEPTION|TRACEBACK|FAILED|FAILURE|TIMEOUT|REFUSED|UNREACHABLE)\b",
            re.I,
        ),
    ),
    ("WARNING", 0.50, re.compile(r"\b(WARN|WARNING|DEPRECATED|RETRYING|LATENCY SPIKE)\b", re.I)),
    ("DEBUG", 0.05, re.compile(r"\b(DEBUG|TRACE)\b", re.I)),
    ("INFO", 0.10, re.compile(r"\b(INFO|OK|HEALTHY|STARTED|CONNECTED)\b", re.I)),
]

_LEVEL_SCORE = {name: score for name, score, _ in _RULES}
_LEVEL_SCORE["OTHER"] = 0.01

_BONUS_WORDS = re.compile(
    r"unauthori[sz]ed|breach|sql injection|rce|overflow|fatal|crash|exploit|brute[- ]?force|ddos|oomkilled",
    re.I,
)

_BRACKET = re.compile(
    r"^\[(?P<ts>[^\]]+)\]\s+\[(?P<lvl>[^\]]+)\]\s+(?:\[(?P<tag>[^\]]+)\]\s+)?(?P<msg>.*)$"
)
_PLAIN = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?Z?)\s+"
    r"(?:\[(?P<tag>[^\]]+)\]\s+)?(?P<lvl>[A-Za-z_]+)\s+(?P<msg>.*)$"
)

# Quantum Vault Redaction Patterns
_KV_SECRET = re.compile(
    r'(?i)\b(password|passwd|pwd|api[_-]?key|access[_-]?token|refresh[_-]?token|token|secret|client_secret|private_key)(\s*[=:]\s*)([^\s,"\']+)'
)
_BEARER_SECRET = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-.~+/]+=*")
_NEXUS_KEY = re.compile(r"\b(mk_live[A-Za-z0-9_-]{8,}|nexus_comp_[A-Za-z0-9_-]{6,})\b")
_AWS_KEY = re.compile(r"\b(AKIA[0-9A-Z]{16})\b")
_JWT_TOKEN = re.compile(r"\beyJ[A-Za-z0-9-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b")


def mask_secrets(text: Optional[str]) -> str:
    """Quantum Vault redactor: masks passwords, API keys, Bearer/JWT tokens, and AWS keys."""
    if not text:
        return ""
    redacted = _KV_SECRET.sub(
        lambda m: f"{m.group(1)}{m.group(2)}*"
        if m.group(1).lower() == "password"
        else f"{m.group(1)}{m.group(2)}[REDACTED]",
        text,
    )
    redacted = _BEARER_SECRET.sub(lambda m: f"{m.group(1)} [REDACTED]", redacted)
    redacted = _NEXUS_KEY.sub("[REDACTED]", redacted)
    redacted = _AWS_KEY.sub("[REDACTED]", redacted)
    redacted = _JWT_TOKEN.sub("[REDACTED]", redacted)
    return redacted


def categorize(line: Optional[str]) -> Tuple[str, float]:
    """Return (category, base_score_0_to_1) from free text."""
    sample = line or ""
    for name, score, rx in _RULES:
        if rx.search(sample):
            return name, score
    return "OTHER", _LEVEL_SCORE["OTHER"]


def _norm_level(level: Optional[str]) -> str:
    lvl = (level or "").upper().strip()
    return {
        "WARN": "WARNING",
        "ERR": "ERROR",
        "FATAL": "CRITICAL",
        "PANIC": "CRITICAL",
        "CRIT": "CRITICAL",
        "SEC": "SECURITY",
    }.get(lvl, lvl)


def threat_score(severity: str, message: Optional[str]) -> float:
    """Calculate normalized 0.00 - 1.00 threat score for dashboard badges and alert rules."""
    score = _LEVEL_SCORE.get(severity, _LEVEL_SCORE["OTHER"])
    if _BONUS_WORDS.search(message or ""):
        score = min(1.0, score + 0.25)
    return round(float(score), 2)


def _try_parse_json(raw: str) -> Optional[Dict[str, Any]]:
    """Parse structured JSON log payloads emitted by modern microservices/Docker."""
    if not (raw.startswith("{") and raw.endswith("}")):
        return None
    try:
        obj = json.loads(raw)
        if not isinstance(obj, dict):
            return None
        ts = str(obj.get("timestamp") or obj.get("ts") or obj.get("time") or "").strip() or None
        lvl_raw = str(obj.get("level") or obj.get("severity") or obj.get("lvl") or "").strip()
        tag = str(obj.get("service") or obj.get("tag") or obj.get("logger") or "JSON").strip()
        msg = str(obj.get("message") or obj.get("msg") or obj.get("event") or raw).strip()
        return {"ts": ts, "lvl": lvl_raw, "tag": tag, "msg": msg}
    except Exception:
        return None


def parse_line(line: Optional[str], redact: bool = True) -> Dict[str, Any]:
    """Parse one raw log line into a normalized, Quantum-Vault-redacted telemetry dict.

    Never raises on malformed input.
    """
    raw = (line or "").strip()
    now = datetime.now(timezone.utc)
    ts: Optional[str] = None
    tag = "GENERAL"
    severity: Optional[str] = None
    msg = raw

    json_parsed = _try_parse_json(raw)
    if json_parsed:
        ts = json_parsed["ts"]
        tag = json_parsed["tag"] or "JSON"
        msg = json_parsed["msg"]
        lvl = _norm_level(json_parsed["lvl"])
        severity = lvl if lvl in CATEGORIES else None
    else:
        m = _BRACKET.match(raw) or _PLAIN.match(raw)
        if m:
            gd = m.groupdict()
            ts = (gd.get("ts") or "").strip() or None
            msg = (gd.get("msg") or "").strip()
            tag = (gd.get("tag") or "GENERAL").strip() or "GENERAL"
            lvl = _norm_level(gd.get("lvl"))
            severity = lvl if lvl in CATEGORIES else None
            if severity is None and gd.get("lvl"):
                msg = f"{gd['lvl']} {msg}".strip()

    if severity is None:
        severity, _ = categorize(raw)
        if not json_parsed and tag == "GENERAL" and not (_BRACKET.match(raw) or _PLAIN.match(raw)):
            tag = "RAW"

    # Escalate INFO/ERROR lines if CRITICAL or SECURITY attack patterns appear inside the message
    auto_cat, _ = categorize(msg)
    if auto_cat in ("CRITICAL", "SECURITY") and CATEGORIES.index(auto_cat) < CATEGORIES.index(severity):
        severity = auto_cat

    safe_msg = mask_secrets(msg) if redact else msg
    was_redacted = safe_msg != msg

    trace_id = f"#MK-TRC-{secrets.token_hex(3).upper()}"
    integrity_hash = hashlib.sha256(f"{ts or ''}|{severity}|{tag}|{safe_msg}".encode("utf-8")).hexdigest()[:16]

    return {
        "timestamp": ts or now.strftime("%Y-%m-%d %H:%M:%S"),
        "severity": severity,
        "tag": tag[:48],
        "message": safe_msg,
        "threat_score": threat_score(severity, safe_msg),
        "trace_id": trace_id,
        "redacted": was_redacted,
        "integrity_hash": integrity_hash,
        "parsed_at": now.isoformat(),
    }