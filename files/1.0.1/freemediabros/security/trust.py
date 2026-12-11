"""Freemediabros Security — trusted public keys.

``trust/trust.json`` lives outside the updatable code and is never written by
Freemediabros Update Center. It can change only by:

* First-time bootstrap (store empty): the administrator's public key is
  imported once, from the package built by Freemediabros Admin or by hand.
* A key-rotation document signed by a key that is already trusted.
"""

import json
import os
import time

from ..core import paths
from ..storage.jsonstore import atomic_write_json
from . import formats

ROTATION_FORMAT = "freemediabros-trust-rotation/1"
PUBLIC_KEY_FORMAT = "freemediabros-public-key/1"


class TrustError(Exception):
    pass


def _empty():
    return {"format": "freemediabros-trust/1", "keys": {}, "sequence": 0}


def load():
    path = paths.trust_file()
    if not os.path.exists(path):
        return _empty()
    try:
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        if not isinstance(doc.get("keys"), dict):
            raise ValueError
        return doc
    except Exception:
        return _empty()


def trusted_keys():
    """``{key_id: public_key_b64}`` of active keys."""
    doc = load()
    return {kid: k["public_key"] for kid, k in doc["keys"].items()
            if isinstance(k, dict) and k.get("public_key") and not k.get("retired")}


def is_configured():
    return bool(trusted_keys())


def fingerprints():
    return [{"key_id": kid, "fingerprint": formats.key_fingerprint(pk)} for kid, pk in trusted_keys().items()]


def _validate_public_key(pk):
    raw = formats.b64d(pk)
    if len(raw) != 32:
        raise TrustError("a public Ed25519 key has 32 bytes")


def bootstrap(public_key_doc):
    """Import the administrator key when no key is trusted yet (TOFU)."""
    if is_configured():
        raise TrustError("a trusted key already exists; use a signed rotation instead")
    if isinstance(public_key_doc, str):
        public_key_doc = json.loads(public_key_doc)
    if public_key_doc.get("format") != PUBLIC_KEY_FORMAT:
        raise TrustError("this is not a Freemediabros Admin public key file")
    kid, pk = public_key_doc.get("key_id"), public_key_doc.get("public_key")
    if not kid or not pk:
        raise TrustError("incomplete public key file")
    _validate_public_key(pk)
    doc = _empty()
    doc["keys"][kid] = {"public_key": pk, "added": time.strftime("%Y-%m-%d"), "source": "bootstrap"}
    os.makedirs(os.path.dirname(paths.trust_file()), exist_ok=True)
    atomic_write_json(paths.trust_file(), doc)
    return kid


def apply_rotation(envelope):
    """Add/retire keys with a document signed by a currently trusted key."""
    payload = formats.verify_envelope(envelope, trusted_keys(), ROTATION_FORMAT)
    doc = load()
    seq = int(payload.get("sequence", 0))
    if seq <= int(doc.get("sequence", 0)):
        raise TrustError("old or repeated rotation document")
    for kid, pk in (payload.get("add") or {}).items():
        _validate_public_key(pk)
        doc["keys"][kid] = {"public_key": pk, "added": time.strftime("%Y-%m-%d"), "source": "rotation"}
    for kid in payload.get("retire") or []:
        if kid in doc["keys"]:
            doc["keys"][kid]["retired"] = True
    if not any(not k.get("retired") for k in doc["keys"].values()):
        raise TrustError("a rotation cannot retire every key")
    doc["sequence"] = seq
    atomic_write_json(paths.trust_file(), doc)
    return payload
