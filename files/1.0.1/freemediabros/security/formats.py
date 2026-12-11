"""Freemediabros Security — shared signed-document and sealed-blob formats.

This single module is shared, byte for byte, by Freemediabros Browser,
Freemediabros Admin and Freemediabros Gateway (the build script copies it and
a test checks the copies are identical).

Signed envelope (licenses, revocations, update and config manifests)::

    {"format": "<doc type>", "key_id": "...", "payload": {...},
     "signature": "<base64 Ed25519 over canonical_json(payload)>"}

Sealed blob (activation packages protected by an activation code)::

    {"format": "freemediabros-sealed/1", "kdf": "scrypt", "n": 16384, "r": 8,
     "p": 1, "salt": "...", "nonce": "...", "aead": "chacha20poly1305",
     "ciphertext": "..."}

Only established primitives are used: Ed25519, scrypt, ChaCha20-Poly1305 and
SHA-256, all from the ``cryptography`` package or the Python standard library.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import unicodedata

try:  # audited implementation (bundled with PythonIDE, installed on the admin PC)
    from cryptography.exceptions import InvalidSignature, InvalidTag
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from cryptography.hazmat.primitives import serialization

    HAVE_CRYPTOGRAPHY = True
except Exception:  # pragma: no cover - exercised on hosts without the package
    HAVE_CRYPTOGRAPHY = False

SEALED_FORMAT = "freemediabros-sealed/1"
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O, 1/I/L confusion


class FormatError(ValueError):
    """Raised for malformed, unsigned or tampered documents."""


# ---------------------------------------------------------------- encoding

def canonical_json(obj) -> bytes:
    """Deterministic JSON used for every signature."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    if not isinstance(text, str):
        raise FormatError("base64 value must be text")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:
        raise FormatError("invalid base64") from exc


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def key_fingerprint(public_key_b64: str) -> str:
    """Short human-checkable fingerprint of a public key."""
    digest = hashlib.sha256(b64d(public_key_b64)).hexdigest()[:20].upper()
    return "-".join(digest[i:i + 4] for i in range(0, 20, 4))


# ---------------------------------------------------------------- Ed25519

def verify_raw(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if HAVE_CRYPTOGRAPHY:
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
            return True
        except (InvalidSignature, ValueError):
            return False
    from . import ed25519_ref  # RFC 8032 reference verification only

    return ed25519_ref.verify(public_key, message, signature)


def verify_envelope(envelope, trusted_keys, expected_format=None):
    """Verify a signed envelope against ``{key_id: public_key_b64}``.

    Returns the payload. Raises FormatError on any problem.
    """
    if not isinstance(envelope, dict):
        raise FormatError("document is not an object")
    for field in ("format", "key_id", "payload", "signature"):
        if field not in envelope:
            raise FormatError("missing field: %s" % field)
    if expected_format and envelope["format"] != expected_format:
        raise FormatError("unexpected document type: %s" % envelope["format"])
    payload = envelope["payload"]
    if not isinstance(payload, dict):
        raise FormatError("payload must be an object")
    if payload.get("format") != envelope["format"]:
        raise FormatError("payload format does not match envelope")
    key_b64 = (trusted_keys or {}).get(envelope["key_id"])
    if not key_b64:
        raise FormatError("signed with an unknown key (%s)" % envelope["key_id"])
    signature = b64d(envelope["signature"])
    if not verify_raw(b64d(key_b64), canonical_json(payload), signature):
        raise FormatError("invalid signature")
    return payload


def generate_signing_key():
    """Return (private_key_object, public_key_b64). Admin side only."""
    _require_crypto()
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return priv, b64e(pub)


def public_key_b64(private_key) -> str:
    _require_crypto()
    raw = private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return b64e(raw)


def sign_envelope(private_key, key_id: str, payload: dict) -> dict:
    """Admin side only. Signs canonical_json(payload)."""
    _require_crypto()
    if not isinstance(payload, dict) or "format" not in payload:
        raise FormatError("payload must be an object with a format field")
    sig = private_key.sign(canonical_json(payload))
    return {"format": payload["format"], "key_id": key_id, "payload": payload, "signature": b64e(sig)}


def _require_crypto():
    if not HAVE_CRYPTOGRAPHY:
        raise FormatError("the 'cryptography' package is required for this operation")


# ---------------------------------------------------------------- activation codes

def new_activation_code(groups: int = 5) -> str:
    """FMB-XXXX-XXXX-XXXX-XXXX-XXXX (5x4 chars from 31 symbols ≈ 99 bits)."""
    chars = [secrets.choice(CODE_ALPHABET) for _ in range(groups * 4)]
    return "FMB-" + "-".join("".join(chars[i:i + 4]) for i in range(0, len(chars), 4))


_CODE_IN_TEXT = re.compile(r"FMB[-\s]?((?:[A-Z0-9]{4}[-\s]?){4}[A-Z0-9]{4})(?![A-Z0-9])")


def normalize_code(code: str) -> str:
    text = unicodedata.normalize("NFKC", code or "").upper()
    # pasted with extra text (e.g. "FMB-L-… FMB-XXXX-…"): keep only the access code
    found = [m for m in _CODE_IN_TEXT.finditer(text) if not m.group(1).startswith("L-")]
    if found:
        text = found[-1].group(1)
    text = re.sub(r"[^A-Z0-9]", "", text)
    if text.startswith("FMB"):
        text = text[3:]
    return text


def code_lookup_id(code: str) -> str:
    """Public, non-reversible name of the activation blob for a code."""
    norm = normalize_code(code)
    if len(norm) < 16:
        raise FormatError("activation code is too short")
    return hashlib.sha256(b"freemediabros-lookup/1:" + norm.encode()).hexdigest()[:32]


def _derive(secret: bytes, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(secret, salt=salt, n=n, r=r, p=p, maxmem=64 * 1024 * 1024, dklen=32)


def _code_secret(code: str) -> bytes:
    norm = normalize_code(code)
    if len(norm) < 16:
        raise FormatError("activation code is too short")
    return norm.encode()


def _passphrase_secret(passphrase: str) -> bytes:
    text = unicodedata.normalize("NFKC", passphrase or "")
    if len(text) < 8:
        raise FormatError("passphrase must have at least 8 characters")
    return text.encode("utf-8")


def _seal(secret: bytes, plaintext: bytes, n: int, r: int, p: int) -> dict:
    _require_crypto()
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive(secret, salt, n, r, p)
    ct = ChaCha20Poly1305(key).encrypt(nonce, plaintext, SEALED_FORMAT.encode())
    return {
        "format": SEALED_FORMAT, "kdf": "scrypt", "n": n, "r": r, "p": p,
        "salt": b64e(salt), "nonce": b64e(nonce), "aead": "chacha20poly1305",
        "ciphertext": b64e(ct),
    }


def _open(secret: bytes, blob: dict) -> bytes:
    _require_crypto()
    if not isinstance(blob, dict) or blob.get("format") != SEALED_FORMAT:
        raise FormatError("not a Freemediabros sealed package")
    try:
        n, r, p = int(blob.get("n", 0)), int(blob.get("r", 0)), int(blob.get("p", 0))
    except (TypeError, ValueError) as exc:
        raise FormatError("invalid key-derivation parameters") from exc
    if not (2 ** 12 <= n <= 2 ** 18 and 1 <= r <= 16 and 1 <= p <= 4):
        raise FormatError("unsupported key-derivation parameters")
    key = _derive(secret, b64d(blob.get("salt", "")), n, r, p)
    try:
        return ChaCha20Poly1305(key).decrypt(b64d(blob.get("nonce", "")), b64d(blob.get("ciphertext", "")),
                                             SEALED_FORMAT.encode())
    except InvalidTag as exc:
        raise FormatError("wrong code/passphrase or damaged package") from exc


def seal_with_code(code: str, plaintext: bytes, n: int = 2 ** 14, r: int = 8, p: int = 1) -> dict:
    return _seal(_code_secret(code), plaintext, n, r, p)


def open_with_code(code: str, blob: dict) -> bytes:
    return _open(_code_secret(code), blob)


def seal_with_passphrase(passphrase: str, plaintext: bytes, n: int = 2 ** 15, r: int = 8, p: int = 1) -> dict:
    """Protect backups and profile exports with a user passphrase."""
    return _seal(_passphrase_secret(passphrase), plaintext, n, r, p)


def open_with_passphrase(passphrase: str, blob: dict) -> bytes:
    return _open(_passphrase_secret(passphrase), blob)


def constant_time_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(str(a).encode(), str(b).encode())
