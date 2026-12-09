"""M&K Nexus Cloud — Zero-Trust API Key Registry & Scope Guard.

Backward-compatible drop-in replacement for api_keys.py:
- Exposes HUB_KEYS, ENTERPRISE_KEYS, and ALERT_KEYS dictionaries so existing
  blueprints (log_hub.py, enterprise.py, alert_gateway.py) work out of the box.
- Adds constant-time key verification helpers (verify_hub_key, verify_enterprise_key,
  verify_alert_key), key redaction (mask_api_key), CSPRNG key generation
  (generate_api_key), and strict SSRF / path-traversal validation.

Production Setup (via .env):
  NEXUS_HUB_KEYS='{"mk_live_hub_...": {"company": "Acme", "tier": "Enterprise", "region": "ap-south-1"}}'
  NEXUS_ENTERPRISE_KEYS='{"mk_live_ent_...": {"company": "Acme", "rate_limit_remaining": 120}}'
  NEXUS_ALERT_KEYS='{"mk_live_sec_...": {"email": "secops@acme.com", "role": "ADMIN"}}'
"""
import hmac
from ipaddress import ip_address
import json
import logging
import os
import secrets
from typing import Any, Dict, Optional
from urllib.parse import urlparse

logger = logging.getLogger("mknexus.apikeys")

_BASE = os.path.abspath(os.path.dirname(__file__))
_SAFE_LOG_ROOT = os.path.realpath(os.path.join(_BASE, "company_logs"))


def mask_api_key(raw_key: Optional[str]) -> str:
    """Return a redacted preview of an API key (e.g. 'mk_live_...7766') for safe logging."""
    key = (raw_key or "").strip()
    if not key:
        return "<missing>"
    if len(key) <= 10:
        return f"{key[:2]}*{key[-2:]}"
    return f"{key[:8]}...{key[-4:]}"


def generate_api_key(prefix: str = "mk_live") -> str:
    """Generate a cryptographically random 256-bit API key."""
    clean_prefix = (prefix or "mk_live").strip().rstrip("_")
    return f"{clean_prefix}_{secrets.token_urlsafe(32)}"


def _is_safe_log_dir(candidate_path: str) -> bool:
    """Ensure local log_dir stays strictly inside the server's company_logs directory."""
    try:
        resolved = os.path.realpath(candidate_path)
        return os.path.commonpath([_SAFE_LOG_ROOT, resolved]) == _SAFE_LOG_ROOT
    except Exception:
        return False


def _is_safe_source_url(url: str) -> bool:
    """Allow only public HTTPS endpoints to prevent SSRF against internal metadata/loopback IPs."""
    try:
        parsed = urlparse(url)
        if parsed.scheme != "https" or not parsed.hostname:
            return False
        host = parsed.hostname.lower()
        if host in {"localhost", "127.0.0.1", "0.0.0.0", "::1"} or host.endswith(".local"):
            return False
        try:
            ip = ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                return False
        except ValueError:
            pass  # Standard DNS hostname
        return True
    except Exception:
        return False


def _sanitize_registry(registry: Dict[str, Any], env_name: str) -> Dict[str, dict]:
    """Validate and normalize loaded API key records at startup."""
    clean: Dict[str, dict] = {}
    if not isinstance(registry, dict):
        logger.warning("[%s] Expected JSON object mapping keys to metadata; ignoring.", env_name)
        return clean

    for raw_key, meta in registry.items():
        key = str(raw_key or "").strip()
        if len(key) < 8 or not isinstance(meta, dict):
            logger.warning("[%s] Skipping malformed key entry (%s).", env_name, mask_api_key(key))
            continue

        entry = dict(meta)
        entry.setdefault("region", "ap-south-1")
        entry.setdefault("active", True)

        # Validate optional local log_dir against path traversal
        if "log_dir" in entry and entry["log_dir"]:
            if not _is_safe_log_dir(str(entry["log_dir"])):
                logger.error(
                    "[%s] Blocked unsafe log_dir outside company_logs for key %s",
                    env_name,
                    mask_api_key(key),
                )
                entry.pop("log_dir", None)

        # Validate optional remote source_url against SSRF
        if "source_url" in entry and entry["source_url"]:
            if not _is_safe_source_url(str(entry["source_url"])):
                logger.error(
                    "[%s] Blocked non-HTTPS or internal source_url for key %s",
                    env_name,
                    mask_api_key(key),
                )
                entry.pop("source_url", None)

        clean[key] = entry
    return clean


def _load(env_name: str, default: Dict[str, dict]) -> Dict[str, dict]:
    raw = (os.getenv(env_name) or "").strip()
    if raw:
        try:
            parsed = json.loads(raw)
            return _sanitize_registry(parsed, env_name)
        except ValueError:
            logger.warning("[%s] Invalid JSON in environment variable — falling back to defaults.", env_name)
    return _sanitize_registry(default, env_name)


def _constant_time_lookup(registry: Dict[str, dict], provided_key: Optional[str]) -> Optional[dict]:
    """Authenticate an API key in constant time without leaking key existence via timing."""
    candidate = (provided_key or "").strip()
    if not candidate:
        return None

    matched_meta: Optional[dict] = None
    for stored_key, meta in registry.items():
        if hmac.compare_digest(stored_key, candidate):
            matched_meta = meta

    if matched_meta and matched_meta.get("active", True):
        return dict(matched_meta)
    return None


# Demo keys stay disabled unless explicitly enabled via NEXUS_DEMO_KEYS=1
_DEMO = os.getenv("NEXUS_DEMO_KEYS") == "1"

HUB_KEYS: Dict[str, dict] = _load(
    "NEXUS_HUB_KEYS",
    {}
    if not _DEMO
    else {
        "nexus_comp_a_key_123": {
            "company": "Company_A",
            "tier": "Enterprise",
            "region": "ap-south-1",
            "scopes": ["hub:ingest", "hub:pull"],
            "log_dir": os.path.join(_BASE, "company_logs", "Company_A"),
        },
        "nexus_comp_b_key_456": {
            "company": "Company_B",
            "tier": "Standard",
            "region": "eu-west-2",
            "scopes": ["hub:ingest", "hub:pull"],
        },
    },
)

ENTERPRISE_KEYS: Dict[str, dict] = _load(
    "NEXUS_ENTERPRISE_KEYS",
    {}
    if not _DEMO
    else {
        "comp_a_key_12345": {
            "company": "Company_A",
            "tier": "Enterprise",
            "region": "ap-south-1",
            "rate_limit_remaining": 60,
            "scopes": ["v2:ingest", "audit:export"],
        },
        "comp_b_key_67890": {
            "company": "Company_B",
            "tier": "Standard",
            "region": "ap-southeast-1",
            "rate_limit_remaining": 60,
            "scopes": ["v2:ingest"],
        },
    },
)

ALERT_KEYS: Dict[str, dict] = _load(
    "NEXUS_ALERT_KEYS",
    {}
    if not _DEMO
    else {
        "mk_live_sec_99887766": {
            "email": os.getenv("ALERT_DEFAULT_EMAIL", os.getenv("DEVELOPER_EMAIL", "")),
            "role": "ADMIN",
            "region": "ap-south-1",
            "scopes": ["alerts:dispatch"],
        },
    },
)


def verify_hub_key(provided_key: Optional[str]) -> Optional[dict]:
    """Validate a Log Hub X-API-Key in constant time."""
    return _constant_time_lookup(HUB_KEYS, provided_key)


def verify_enterprise_key(provided_key: Optional[str]) -> Optional[dict]:
    """Validate an Enterprise Ingestion X-API-Key in constant time."""
    return _constant_time_lookup(ENTERPRISE_KEYS, provided_key)


def verify_alert_key(provided_key: Optional[str]) -> Optional[dict]:
    """Validate an Alert Gateway X-API-Key in constant time."""
    return _constant_time_lookup(ALERT_KEYS, provided_key)