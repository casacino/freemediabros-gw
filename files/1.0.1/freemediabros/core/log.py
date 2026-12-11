"""Freemediabros Core — minimal, privacy-preserving event log.

Only technical events are logged (module, level, short message). URLs,
page titles, cookies, keys and passwords are never written; ``redact`` removes
anything that looks like a secret before a message reaches disk.
"""

import time

from ..security.redact import redact
from ..storage.jsonstore import JsonlLog
from . import paths

_LOG = None


def _log():
    global _LOG
    if _LOG is None:
        _LOG = JsonlLog(paths.data("logs", "freemediabros.log.jsonl"))
    return _LOG


def event(level: str, module: str, message: str, **fields):
    record = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "level": level,
        "module": module,
        "msg": redact(str(message))[:500],
    }
    for k, v in fields.items():
        if isinstance(v, (int, float, bool)) or v is None:
            record[k] = v
        else:
            record[k] = redact(str(v))[:200]
    try:
        _log().append(record)
    except Exception:
        pass  # logging must never break the app


def info(module, message, **fields):
    event("info", module, message, **fields)


def warning(module, message, **fields):
    event("warning", module, message, **fields)


def error(module, message, **fields):
    event("error", module, message, **fields)


def recent(limit=100, level=None):
    items = _log().tail(limit * 3 if level else limit)
    if level:
        items = [r for r in items if r.get("level") == level][-limit:]
    return items


def store_event_hook(kind, detail):
    """Passed to JsonStore so corruption/recovery events are recorded."""
    warning("storage", "%s: %s" % (kind, detail))
