"""Freemediabros Browser — tabs, groups, bookmarks, history, downloads and site preferences.

The real page rendering is done by WKWebView through PythonIDE's
``appui.WebView``. This module keeps everything Freemediabros must remember,
in JSON files, so it can be tested without a device.
"""

import os
import shutil
import time
import uuid

from ..core import log, paths
from ..security import urls
from ..storage.jsonstore import JsonStore

UA_DESKTOP = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
              "(KHTML, like Gecko) Version/18.5 Safari/605.1.15")
UA_MOBILE = ("Mozilla/5.0 (iPad; CPU OS 18_5 like Mac OS X) AppleWebKit/605.1.15 "
             "(KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1")

MAX_TABS = 60
MAX_HISTORY = 5000


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _id(prefix):
    return "%s_%s" % (prefix, uuid.uuid4().hex[:12])


# ---------------------------------------------------------------- tabs

class Tabs:
    """Open tabs. Private tabs are kept in memory only and never written."""

    def __init__(self):
        self.store = JsonStore(paths.data("sessions", "tabs.json"),
                               lambda: {"tabs": [], "active": None, "groups": ["General"], "closed": []},
                               version=1, on_event=log.store_event_hook)
        doc = self.store.load()
        self.tabs = [t for t in doc.get("tabs", []) if isinstance(t, dict) and t.get("id")]
        self.groups = doc.get("groups") or ["General"]
        self.closed = doc.get("closed", [])[-20:]
        self.active = doc.get("active") if any(t["id"] == doc.get("active") for t in self.tabs) else None
        self.private_tabs = []

    def _persist(self):
        self.store.save({"tabs": self.tabs[-MAX_TABS:], "active": self.active if not self._is_private(self.active) else None,
                         "groups": self.groups, "closed": self.closed[-20:]})

    def _is_private(self, tid):
        return any(t["id"] == tid for t in self.private_tabs)

    def all(self):
        return self.tabs + self.private_tabs

    def get(self, tid):
        return next((t for t in self.all() if t["id"] == tid), None)

    def open(self, url="", title="", private=False, group=None, platform=None, desktop=None, activate=True):
        tab = {"id": _id("t"), "url": url or "", "title": title or "", "private": bool(private),
               "group": group or "General", "platform": platform, "desktop": desktop,
               "created": _now(), "last_active": _now(), "zoom": 1.0}
        if private:
            self.private_tabs.append(tab)
        else:
            if len(self.tabs) >= MAX_TABS:
                self.tabs.pop(0)
            self.tabs.append(tab)
        if activate:
            self.active = tab["id"]
        self._persist()
        return tab

    def activate(self, tid):
        tab = self.get(tid)
        if tab:
            self.active = tid
            tab["last_active"] = _now()
            self._persist()
        return tab

    def current(self):
        return self.get(self.active) if self.active else None

    def update(self, tid, **fields):
        tab = self.get(tid)
        if not tab:
            return None
        changed = False
        for k, v in fields.items():
            if k in ("url", "title", "group", "desktop", "zoom", "platform") and tab.get(k) != v:
                tab[k] = v
                changed = True
        if changed and not tab.get("private"):
            self._persist()
        return tab

    def close(self, tid):
        tab = self.get(tid)
        if not tab:
            return None
        if tab.get("private"):
            self.private_tabs = [t for t in self.private_tabs if t["id"] != tid]
        else:
            self.tabs = [t for t in self.tabs if t["id"] != tid]
            if tab.get("url"):
                self.closed.append({"url": tab["url"], "title": tab.get("title", ""), "group": tab.get("group")})
        if self.active == tid:
            remaining = self.all()
            self.active = remaining[-1]["id"] if remaining else None
        self._persist()
        return tab

    def reopen_closed(self):
        if not self.closed:
            return None
        last = self.closed.pop()
        return self.open(last["url"], last.get("title", ""), group=last.get("group"))

    def close_private(self):
        ids = [t["id"] for t in self.private_tabs]
        for tid in ids:
            self.close(tid)

    def move(self, tid, delta):
        idx = next((i for i, t in enumerate(self.tabs) if t["id"] == tid), None)
        if idx is None:
            return
        new = max(0, min(len(self.tabs) - 1, idx + delta))
        self.tabs.insert(new, self.tabs.pop(idx))
        self._persist()

    def add_group(self, name):
        name = (name or "").strip()[:40]
        if name and name not in self.groups:
            self.groups.append(name)
            self._persist()
        return name

    def remove_group(self, name):
        if name == "General":
            return
        self.groups = [g for g in self.groups if g != name]
        for t in self.all():
            if t.get("group") == name:
                t["group"] = "General"
        self._persist()

    def by_group(self):
        out = {g: [] for g in self.groups}
        for t in self.all():
            out.setdefault(t.get("group") or "General", []).append(t)
        return out

    def live_set(self, limit):
        """Tabs that keep a live web view (most recently used first)."""
        ordered = sorted(self.all(), key=lambda t: t.get("last_active", ""), reverse=True)
        live = [t for t in ordered if t.get("url")][:max(1, limit)]
        cur = self.current()
        if cur and cur.get("url") and cur not in live:
            live = [cur] + live[:-1]
        return live


# ---------------------------------------------------------------- bookmarks

class Bookmarks:
    def __init__(self):
        self.store = JsonStore(paths.data("bookmarks", "bookmarks.json"),
                               lambda: {"folders": [{"id": "root", "name": "Marcadores", "parent": None}], "items": []},
                               version=1, on_event=log.store_event_hook)

    def doc(self):
        return self.store.load()

    def add(self, url, title, folder="root"):
        url = urls.normalize_web_url(url)
        item = {"id": _id("b"), "url": url, "title": (title or url)[:200], "folder": folder or "root", "created": _now()}

        def apply(doc):
            if not any(f["id"] == item["folder"] for f in doc["folders"]):
                item["folder"] = "root"
            if not any(b["url"] == url and b["folder"] == item["folder"] for b in doc["items"]):
                doc["items"].append(item)
        self.store.update(apply)
        return item

    def remove(self, bid):
        self.store.update(lambda d: d.__setitem__("items", [b for b in d["items"] if b["id"] != bid]))

    def rename(self, bid, title):
        def apply(doc):
            for b in doc["items"]:
                if b["id"] == bid:
                    b["title"] = (title or b["url"])[:200]
        self.store.update(apply)

    def move(self, bid, folder):
        def apply(doc):
            if any(f["id"] == folder for f in doc["folders"]):
                for b in doc["items"]:
                    if b["id"] == bid:
                        b["folder"] = folder
        self.store.update(apply)

    def add_folder(self, name, parent="root"):
        folder = {"id": _id("f"), "name": (name or "Carpeta")[:60], "parent": parent or "root"}
        self.store.update(lambda d: d["folders"].append(folder))
        return folder

    def remove_folder(self, fid):
        if fid == "root":
            return

        def apply(doc):
            doc["folders"] = [f for f in doc["folders"] if f["id"] != fid]
            for f in doc["folders"]:
                if f.get("parent") == fid:
                    f["parent"] = "root"
            for b in doc["items"]:
                if b["folder"] == fid:
                    b["folder"] = "root"
        self.store.update(apply)

    def is_bookmarked(self, url):
        return any(b["url"] == url for b in self.doc()["items"])

    def search(self, text, limit=20):
        t = (text or "").lower()
        return [b for b in self.doc()["items"] if t in b["url"].lower() or t in b["title"].lower()][:limit]


# ---------------------------------------------------------------- history

class History:
    def __init__(self):
        self.store = JsonStore(paths.data("sessions", "history.json"), lambda: {"entries": []},
                               version=1, on_event=log.store_event_hook)

    def add(self, url, title, private=False, enabled=True):
        if private or not enabled or not url or not url.startswith(("https://", "http://")):
            return

        def apply(doc):
            entries = doc["entries"]
            if entries and entries[-1]["url"] == url:
                entries[-1]["title"] = title or entries[-1]["title"]
                entries[-1]["ts"] = _now()
            else:
                entries.append({"url": url, "title": (title or "")[:200], "ts": _now()})
            doc["entries"] = entries[-MAX_HISTORY:]
        self.store.update(apply)

    def entries(self, text="", limit=200):
        items = list(reversed(self.store.load()["entries"]))
        if text:
            t = text.lower()
            items = [e for e in items if t in e["url"].lower() or t in e["title"].lower()]
        return items[:limit]

    def delete_entry(self, url, ts):
        self.store.update(lambda d: d.__setitem__(
            "entries", [e for e in d["entries"] if not (e["url"] == url and e["ts"] == ts)]))

    def delete_host(self, host):
        self.store.update(lambda d: d.__setitem__(
            "entries", [e for e in d["entries"] if not urls.host_matches(urls.host_of(e["url"]), host)]))

    def delete_since(self, seconds):
        cutoff = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - seconds))
        self.store.update(lambda d: d.__setitem__("entries", [e for e in d["entries"] if e["ts"] < cutoff]))

    def clear(self):
        self.store.save({"entries": []})


# ---------------------------------------------------------------- downloads

class Downloads:
    def __init__(self):
        self.folder = paths.ensure_dir(paths.data("downloads"))
        self.store = JsonStore(paths.data("downloads", "index.json"), lambda: {"items": []},
                               version=1, on_event=log.store_event_hook)

    def keep(self, temp_path, source_url="", max_bytes=1024 * 1024 * 1024):
        """Move a finished WKWebView download out of the session's temp area."""
        if not temp_path or not os.path.isfile(temp_path):
            raise FileNotFoundError("download not found")
        size = os.path.getsize(temp_path)
        if size > max_bytes:
            raise ValueError("download too large")
        name = urls.safe_filename(os.path.basename(temp_path), "descarga")
        target = os.path.join(self.folder, name)
        stem, ext = os.path.splitext(name)
        n = 1
        while os.path.exists(target):
            target = os.path.join(self.folder, "%s (%d)%s" % (stem, n, ext))
            n += 1
        if not paths.is_inside(self.folder, target):
            raise ValueError("invalid download path")
        shutil.copy2(temp_path, target)
        item = {"id": _id("d"), "name": os.path.basename(target), "path": target, "size": size,
                "source_host": urls.host_of(source_url), "ts": _now()}
        self.store.update(lambda d: d["items"].append(item))
        return item

    def items(self):
        return [i for i in reversed(self.store.load()["items"]) if os.path.exists(i["path"])]

    def delete(self, did):
        doc = self.store.load()
        for i in doc["items"]:
            if i["id"] == did and paths.is_inside(self.folder, i["path"]):
                try:
                    os.unlink(i["path"])
                except OSError:
                    pass
        self.store.update(lambda d: d.__setitem__("items", [i for i in d["items"] if i["id"] != did]))


# ---------------------------------------------------------------- per-site preferences

class SitePrefs:
    FIELDS = {"desktop": (bool, type(None)), "zoom": (int, float), "javascript": (bool,), "private_default": (bool,)}

    def __init__(self):
        self.store = JsonStore(paths.data("preferences", "sites.json"), lambda: {"sites": {}},
                               version=1, on_event=log.store_event_hook)

    def get(self, url_or_host):
        key = urls.site_key(url_or_host) if "://" in (url_or_host or "") else (url_or_host or "").lower()
        return dict(self.store.load()["sites"].get(key, {}))

    def set(self, host, **values):
        key = host.lower()[4:] if host.lower().startswith("www.") else host.lower()

        def apply(doc):
            entry = doc["sites"].setdefault(key, {})
            for k, v in values.items():
                if k in self.FIELDS and isinstance(v, self.FIELDS[k]):
                    entry[k] = v
            if not entry:
                doc["sites"].pop(key, None)
        self.store.update(apply)

    def clear(self, host=None):
        if host is None:
            self.store.save({"sites": {}})
        else:
            self.store.update(lambda d: d["sites"].pop(host, None))

    def all(self):
        return self.store.load()["sites"]


def user_agent_for(desktop):
    if desktop is True:
        return UA_DESKTOP
    if desktop is False:
        return UA_MOBILE
    # Seen on a real iPad: the engine default omits "Version/… Safari/…", which some sites
    # (WhatsApp Web, Snapchat Web) reject. iPadOS Safari sends the full desktop string.
    return UA_DESKTOP


# ---------------------------------------------------------------- page helpers (run inside the page)

def js_find(text, backwards=False):
    import json

    return "(function(){try{return window.find(%s,false,%s,true,false,false,false)}catch(e){return false}})()" % (
        json.dumps(text), "true" if backwards else "false")


def js_zoom(level):
    level = max(0.5, min(3.0, float(level)))
    return "(function(){document.documentElement.style.zoom='%s';return '%s'})()" % (level, level)


JS_PAGE_INFO = "JSON.stringify({title:document.title,url:location.href})"
