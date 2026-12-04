"""Self-contained secret and PII sanitization for inferred OpenAPI examples."""
from __future__ import annotations

import re
from typing import Any

_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b")
_BEARER_RE = re.compile(r"\b(Bearer\s+)[A-Za-z0-9._~+/=-]{10,}", re.IGNORECASE)
_API_KEY_RE = re.compile(r"\b(?:sk|pk|rk|ghp|gho|glpat|AKIA)[A-Za-z0-9_-]{12,}\b")
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[-.\s])?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?!\w)"
)

_SECRET_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "client_secret",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "jwt",
        "authorization",
        "api_key",
        "apikey",
        "x-api-key",
        "cookie",
        "set-cookie",
        "session_id",
        "private_key",
        "pin",
        "otp",
        "cvv",
        "cvc",
    }
)
_PII_KEY_REPLACEMENTS = {
    "ssn": "[REDACTED_SSN]",
    "social_security": "[REDACTED_SSN]",
    "social_security_number": "[REDACTED_SSN]",
    "vin": "[REDACTED_VIN]",
    "credit_card": "[REDACTED_CARD]",
    "card_number": "[REDACTED_CARD]",
    "cc_number": "[REDACTED_CARD]",
    "pan": "[REDACTED_CARD]",
    "address": "[REDACTED_ADDRESS]",
    "home_address": "[REDACTED_ADDRESS]",
    "street_address": "[REDACTED_ADDRESS]",
    "phone": "[REDACTED_PHONE]",
    "phone_number": "[REDACTED_PHONE]",
    "mobile": "[REDACTED_PHONE]",
    "email": "[REDACTED_EMAIL]",
    "user_email": "[REDACTED_EMAIL]",
}


def sanitize_text(text: str) -> str:
    """Redact inline tokens, API keys, emails, SSNs, and phones from strings."""
    out = _JWT_RE.sub("[REDACTED_JWT]", text)
    out = _BEARER_RE.sub(r"\1[REDACTED_TOKEN]", out)
    out = _API_KEY_RE.sub("[REDACTED_API_KEY]", out)
    out = _SSN_RE.sub("[REDACTED_SSN]", out)
    out = _EMAIL_RE.sub("[REDACTED_EMAIL]", out)
    out = _PHONE_RE.sub("[REDACTED_PHONE]", out)
    return out


def sanitize_example(
    value: Any,
    *,
    max_depth: int = 6,
    max_keys: int = 20,
    _depth: int = 0,
    _key_hint: str = "",
) -> Any:
    """Return a bounded, secret/PII-safe copy of an observed payload for examples."""
    if _depth >= max_depth:
        return "[TRUNCATED]"

    lower_key = _key_hint.lower().strip()
    if lower_key in _SECRET_KEYS and value is not None:
        return "[REDACTED_SECRET]"
    if lower_key in _PII_KEY_REPLACEMENTS and value is not None:
        return _PII_KEY_REPLACEMENTS[lower_key]

    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for idx, (k, v) in enumerate(sorted(value.items(), key=lambda kv: str(kv[0]))):
            if idx >= max_keys:
                break
            key_str = str(k)
            sanitized[key_str] = sanitize_example(
                v,
                max_depth=max_depth,
                max_keys=max_keys,
                _depth=_depth + 1,
                _key_hint=key_str,
            )
        return sanitized

    if isinstance(value, list):
        return [
            sanitize_example(
                item,
                max_depth=max_depth,
                max_keys=max_keys,
                _depth=_depth + 1,
                _key_hint=lower_key,
            )
            for item in value[:3]
        ]

    if isinstance(value, str):
        return sanitize_text(value[:256])

    return value
