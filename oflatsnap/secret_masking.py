from __future__ import annotations

import re

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# SECRET MASKING
# ═══════════════════════════════════════════════════════════════


_SECRET_KEY_RE = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|"
    r"auth|credential|session|cookie|bearer|client[_-]?secret)", re.I)
_URL_CRED_RE = re.compile(r"([a-z][a-z0-9+.-]*://)([^/@\s:]+):([^/@\s]+)@", re.I)
_LONG_TOKEN_RE = re.compile(r"\b([A-Za-z0-9_\-]{8})[A-Za-z0-9_\-]{24,}\b")

def mask_value(value: str) -> str:
    """Mask a secret value, keeping only a short prefix for identification."""
    v = str(value)
    if not CONFIG.get("mask_secrets", True):
        return v
    if len(v) <= 4:
        return "****"
    return v[:2] + "*" * min(12, len(v) - 2)

def mask_text(text: str) -> str:
    """Mask credentials embedded in URLs and long opaque tokens."""
    if not CONFIG.get("mask_secrets", True):
        return text
    t = _URL_CRED_RE.sub(lambda m: m.group(1) + m.group(2) + ":****@", str(text))
    t = _LONG_TOKEN_RE.sub(lambda m: m.group(1) + "…[masked]", t)
    return t

def is_secret_key(key: str) -> bool:
    return bool(_SECRET_KEY_RE.search(key or ""))
