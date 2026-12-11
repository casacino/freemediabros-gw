"""Freemediabros Social Hub — the social-media centre.

Default platforms come from ``config/social_platforms.json``; the user's order,
pins, hidden items, custom platforms, per-platform preferences and recent use
are stored in ``data/preferences/social_hub.json``.

Logins always happen on each service's own page inside the web engine.
Freemediabros never asks for, reads or stores social-media passwords and does
not rewrite pages through proxies.
"""

import json
import re
import time
import uuid

from ..core import log, paths
from ..security import urls
from ..storage.jsonstore import JsonStore

CATEGORIES = ["Redes", "Vídeo", "Mensajería", "Comunidades", "Profesional", "Otras"]


def _defaults():
    try:
        with open(paths.config_file("social_platforms.json"), "r", encoding="utf-8") as fh:
            return json.load(fh)["platforms"]
    except Exception:
        return []


class SocialHub:
    def __init__(self):
        self.store = JsonStore(paths.data("preferences", "social_hub.json"),
                               lambda: {"order": [], "pinned": [], "hidden": [], "custom": [], "prefs": {}, "recent": []},
                               version=1, on_event=log.store_event_hook)

    def _doc(self):
        return self.store.load()

    def platforms(self, include_hidden=False):
        doc = self._doc()
        items = {p["id"]: dict(p, custom=False) for p in _defaults()}
        for c in doc.get("custom", []):
            items[c["id"]] = dict(c, custom=True)
        for pid, pref in doc.get("prefs", {}).items():
            if pid in items:
                items[pid]["prefs"] = pref
        order = [pid for pid in doc.get("order", []) if pid in items]
        order += [pid for pid in items if pid not in order]
        out = []
        for pid in order:
            p = items[pid]
            p["pinned"] = pid in doc.get("pinned", [])
            p["hidden"] = pid in doc.get("hidden", [])
            p.setdefault("prefs", {})
            if include_hidden or not p["hidden"]:
                out.append(p)
        out.sort(key=lambda p: not p["pinned"])  # stable: pinned first, user order kept
        return out

    def get(self, pid):
        return next((p for p in self.platforms(include_hidden=True) if p["id"] == pid), None)

    def by_category(self):
        groups = {}
        for p in self.platforms():
            groups.setdefault(p.get("category") or "Otras", []).append(p)
        return groups

    def recent(self, limit=6):
        doc = self._doc()
        return [p for pid in doc.get("recent", [])[:limit] for p in [self.get(pid)] if p]

    def touch(self, pid):
        def apply(doc):
            rec = [x for x in doc.get("recent", []) if x != pid]
            doc["recent"] = [pid] + rec[:19]
        self.store.update(apply)

    def toggle(self, pid, field):
        assert field in ("pinned", "hidden")

        def apply(doc):
            lst = doc.setdefault(field, [])
            if pid in lst:
                lst.remove(pid)
            else:
                lst.append(pid)
        self.store.update(apply)

    def move(self, pid, delta):
        ids = [p["id"] for p in self.platforms(include_hidden=True)]
        if pid not in ids:
            return
        i = ids.index(pid)
        j = max(0, min(len(ids) - 1, i + delta))
        ids.insert(j, ids.pop(i))
        self.store.update(lambda d: d.__setitem__("order", ids))

    def set_pref(self, pid, **values):
        allowed = {"desktop": (bool, type(None)), "dedicated_tab": (bool,), "private": (bool,),
                   "group": (str,), "start_url": (str,)}

        def apply(doc):
            entry = doc.setdefault("prefs", {}).setdefault(pid, {})
            for k, v in values.items():
                if k in allowed and isinstance(v, allowed[k]):
                    if k == "start_url" and v:
                        v = urls.normalize_web_url(v)
                    entry[k] = v
        self.store.update(apply)

    def add_custom(self, name, url, category="Otras"):
        url = urls.normalize_web_url(url, allow_http=False)
        name = re.sub(r"\s+", " ", (name or urls.host_of(url))).strip()[:40]
        item = {"id": "c_" + uuid.uuid4().hex[:10], "name": name, "url": url,
                "category": category if category in CATEGORIES else "Otras",
                "symbol": "globe", "color": "#5B6B7F", "monogram": name[:1].upper(), "ua": "auto",
                "added": time.strftime("%Y-%m-%d")}
        self.store.update(lambda d: d.setdefault("custom", []).append(item))
        return item

    def remove(self, pid):
        """Custom platforms are deleted; built-in ones are hidden."""
        def apply(doc):
            before = len(doc.get("custom", []))
            doc["custom"] = [c for c in doc.get("custom", []) if c["id"] != pid]
            if len(doc["custom"]) == before and pid not in doc.setdefault("hidden", []):
                doc["hidden"].append(pid)
            doc["pinned"] = [x for x in doc.get("pinned", []) if x != pid]
        self.store.update(apply)

    def restore_defaults(self):
        self.store.update(lambda d: d.update({"order": [], "hidden": [], "pinned": []}))

    def launch_spec(self, pid):
        """How to open a platform: url, desktop UA, dedicated tab, private."""
        p = self.get(pid)
        if not p:
            raise KeyError(pid)
        prefs = p.get("prefs", {})
        desktop = prefs.get("desktop")
        if desktop is None:
            desktop = {"desktop": True, "mobile": False}.get(p.get("ua"), None)
        return {"url": prefs.get("start_url") or p["url"], "desktop": desktop,
                "dedicated_tab": prefs.get("dedicated_tab", True), "private": prefs.get("private", False),
                "group": prefs.get("group") or "Social", "title": p["name"], "platform": p["id"]}
