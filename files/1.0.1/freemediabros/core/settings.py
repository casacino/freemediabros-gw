"""Freemediabros Core — configuration.

Three layers, later ones win:
1. ``config/defaults.json`` shipped with the running version (read-only).
2. Signed remote configuration published by Freemediabros Admin
   (only keys listed in ``REMOTE_ALLOWED`` can be changed that way).
3. The user's own settings in ``data/preferences/settings.json``.

``distribution.json`` (written by Freemediabros Admin when it builds the
package) holds the Gateway addresses and update channel.
"""

import copy
import json
import os

from ..storage.jsonstore import JsonStore
from . import log, paths

REMOTE_ALLOWED = {
    "search_engines_extra", "social_platforms_extra", "connect_policy", "min_supported_version",
    "announcement", "revocation_check_hours", "update_check_hours",
}

SETTINGS_SCHEMA = {
    "type": "object",
    "properties": {
        "schema_version": {"type": "integer"},
        "values": {"type": "object"},
    },
    "required": ["values"],
}


def _read_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return copy.deepcopy(default)


def deep_merge(base, override):
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


class Settings:
    def __init__(self):
        self.defaults = _read_json(paths.config_file("defaults.json"), {})
        self.store = JsonStore(paths.data("preferences", "settings.json"),
                               lambda: {"values": {}}, schema=SETTINGS_SCHEMA, version=1,
                               on_event=log.store_event_hook)
        self.remote_store = JsonStore(paths.data("state", "remote_config.json"),
                                      lambda: {"values": {}, "sequence": 0}, version=1,
                                      on_event=log.store_event_hook)
        self._user = self.store.load()["values"]
        self._remote = self.remote_store.load().get("values", {})
        self.distribution = _read_json(paths.distribution_file(), {})

    # -- values
    def effective(self):
        merged = deep_merge(self.defaults, {k: v for k, v in self._remote.items() if k in REMOTE_ALLOWED})
        return deep_merge(merged, self._user)

    def get(self, dotted, default=None):
        node = self.effective()
        for part in dotted.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    def set(self, dotted, value):
        def apply(doc):
            node = doc.setdefault("values", {})
            parts = dotted.split(".")
            for part in parts[:-1]:
                node = node.setdefault(part, {})
                if not isinstance(node, dict):
                    raise ValueError("cannot set inside a non-object")
            node[parts[-1]] = value
        doc = self.store.update(apply)
        self._user = doc["values"]

    def reset(self, dotted=None):
        def apply(doc):
            if dotted is None:
                doc["values"] = {}
                return
            node = doc.setdefault("values", {})
            parts = dotted.split(".")
            for part in parts[:-1]:
                node = node.get(part, {})
            if isinstance(node, dict):
                node.pop(parts[-1], None)
        doc = self.store.update(apply)
        self._user = doc["values"]

    # -- remote configuration (already signature-verified by the caller)
    def apply_remote(self, payload):
        values = {k: v for k, v in (payload.get("values") or {}).items() if k in REMOTE_ALLOWED}
        seq = int(payload.get("sequence", 0))
        current = self.remote_store.load()
        if seq <= int(current.get("sequence", 0)):
            return False
        self.remote_store.save({"values": values, "sequence": seq})
        self._remote = values
        return True

    # -- distribution
    def gateway_bases(self):
        bases = []
        custom = self.get("network.gateway_override")
        if custom:
            bases.append(custom)
        for url in self.distribution.get("gateway_urls", []) or []:
            if url not in bases:
                bases.append(url)
        return [b for b in bases if isinstance(b, str) and b.startswith("https://")]

    def update_channel(self):
        return self.get("updates.channel") or self.distribution.get("channel") or "stable"

    def reload_distribution(self):
        self.distribution = _read_json(paths.distribution_file(), {})


def write_distribution(data):
    from ..storage.jsonstore import atomic_write_json

    atomic_write_json(paths.distribution_file(), data)


def exists_distribution():
    return os.path.exists(paths.distribution_file())
