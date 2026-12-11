"""Freemediabros Security — redaction of secrets in logs and reports."""

import re

_PATTERNS = [
    # WireGuard / base64 keys (44 chars ending in '=')
    (re.compile(r"[A-Za-z0-9+/]{42,43}="), "[clave-oculta]"),
    # long base64/hex blobs (signatures, tokens)
    (re.compile(r"\b[A-Fa-f0-9]{32,}\b"), "[hex-oculto]"),
    (re.compile(r"[A-Za-z0-9+/_-]{60,}={0,2}"), "[dato-oculto]"),
    # credentials inside URIs: scheme://user:pass@host or scheme://secret@host
    (re.compile(r"([a-z0-9+.-]+://)[^/@\s]+@", re.I), r"\1[credencial-oculta]@"),
    # query strings may carry tokens
    (re.compile(r"(https?://[^\s?#]+)\?[^\s#]*", re.I), r"\1?[parámetros-ocultos]"),
    # activation codes
    (re.compile(r"FMB(-[A-Z0-9]{4}){3,}"), "FMB-[código-oculto]"),
    # key = value secrets
    (re.compile(r"(?i)(password|passwd|secret|token|private_?key|privatekey|psk|presharedkey|auth)(\s*[=:]\s*)\S+"),
     r"\1\2[oculto]"),
]


def redact(text: str) -> str:
    if not text:
        return text
    out = str(text)
    for pattern, repl in _PATTERNS:
        out = pattern.sub(repl, out)
    return out


def redact_obj(obj):
    """Recursively redact a JSON-like structure for exported reports."""
    sensitive_keys = {"private_key", "password", "psk", "pre_shared_key", "token", "secret", "auth",
                      "uuid", "cookie", "cookies", "code", "activation_code", "raw", "signature"}
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if str(k).lower() in sensitive_keys:
                out[k] = "[oculto]" if v else v
            else:
                out[k] = redact_obj(v)
        return out
    if isinstance(obj, list):
        return [redact_obj(v) for v in obj]
    if isinstance(obj, str):
        return redact(obj)
    return obj
