"""Freemediabros interface controller: every user action lives here.

The view functions (``views.py``) only read state and call these methods.
Network work runs in background threads so the interface never freezes.
"""

import base64
import functools
import json
import os
import threading
import time

import appui

from ..browser import model as bmodel
from ..connect import exporters, netcheck, verify
from ..connect.profiles import ProfileError
from ..core import log, paths
from ..diagnostics import checks as diag
from ..licensing.manager import LicenseError
from ..recovery import backup
from ..security import trust, urls
from ..updater.center import UpdateError

FINISHED_PHASES = ("finished", "finish", "did_finish", "loaded", "complete", "completed", "idle", "done")
FAILED_PHASES = ("failed", "fail", "error")


def _first_string(obj, keys=("value", "result", "payload", "text", "string", "data")):
    """Find the useful value inside a result dict whose exact shape is not documented."""
    if isinstance(obj, str):
        return obj
    if isinstance(obj, dict):
        for k in keys:
            if k in obj and obj[k] is not None and not isinstance(obj[k], (dict, list)):
                return obj[k]
        for v in obj.values():
            found = _first_string(v, keys)
            if found is not None:
                return found
    if isinstance(obj, list):
        for v in obj:
            found = _first_string(v, keys)
            if found is not None:
                return found
    return None


_REFUSED = ("unsupported", "not supported", "unknown op", "unknown command", "invalid op", "not ready",
            "no web view", "no webview", "webview unavailable")


def _engine_refused(detail):
    text = (detail or "").lower()
    return any(word in text for word in _REFUSED)


class Controller:
    def __init__(self, ctx, on_first_render=None):
        self.ctx = ctx
        self.on_first_render = on_first_render
        self.commands = {}       # tab id -> current command dict (stable id = executes once)
        self.origin = {}         # tab id -> URL the live web view was created with
        self.gen = {}            # tab id -> generation (bumped to recreate a web view)
        self.nav = {}            # tab id -> navigation info
        self._slots = []         # fixed positions of the live web views (see web_slots)
        self._cmd_seq = 0
        self._pending_find = {}
        self.diag_results = []
        self.auto_rank = []
        self.last_net_type = None
        self.verify_seq = 0
        s = ctx.settings
        self.state = appui.State(
            persist=False,
            rev=0, sheet=None, sheet_page=None, address="", toast="", toast_kind="info",
            columns="all" if s.get("appearance.show_sidebar", True) else "detail",
            immersive=False, find_open=False, find_text="", busy="", progress=0.0,
            code_input="", code_for_package="", paste_text="", passphrase="", import_purpose="profiles",
            license_msg="", update_msg="", update_info=None, update_progress="", diag_running=False,
            recovery_msg="", restore_target=None, restore_parts=[], connect_msg="", verifying=False,
            verify_key=0, selected_profile=None, new_profile={}, platform_edit=None, new_platform={"name": "", "url": ""},
            history_query="", bookmark_folder="root", confirm=None, qr_html="", export_path="", share_paths=[],
            hub_filter="", backup_pass="", restore_pass="", show_matrix=False, manual_platform="instagram",
        )
        self._cleanup_exports()
        if s.get("browser.restore_tabs", True) is False:
            for t in list(ctx.tabs.tabs):
                ctx.tabs.close(t["id"])

    # ------------------------------------------------------------ generic helpers
    def refresh(self):
        self.state.rev = self.state.rev + 1

    def toast(self, text, kind="info", seconds=4.0):
        self.state.batch_update(toast=text, toast_kind=kind)

        def clear():
            if self.state.toast == text:
                self.state.toast = ""
        appui.Timer(interval=seconds, repeats=False, action=clear).start()

    def run_bg(self, label, fn, done=None):
        self.state.busy = label

        def worker():
            try:
                result = fn()
                err = None
            except Exception as exc:  # reported, never silently swallowed
                result, err = None, exc
                log.error("ui", "%s failed: %s" % (label, exc))
            self.state.busy = ""
            if done:
                try:
                    done(result, err)
                except Exception as exc:
                    log.error("ui", "callback failed: %s" % exc)
            self.refresh()
        threading.Thread(target=worker, daemon=True).start()

    def first_render(self):
        if self.on_first_render:
            cb, self.on_first_render = self.on_first_render, None
            try:
                cb()
            except Exception as exc:
                log.error("ui", "boot mark failed: %s" % exc)

    def open_sheet(self, name, page=None):
        self.state.batch_update(sheet=name, sheet_page=page)

    def close_sheet(self):
        self.state.batch_update(sheet=None, sheet_page=None, qr_html="", confirm=None)

    def set_page(self, page):
        self.state.sheet_page = page

    def ask(self, key, title, message):
        self.state.confirm = {"key": key, "title": title, "message": message}

    def answer(self, yes):
        c = self.state.confirm
        self.state.confirm = None
        if yes and c:
            getattr(self, "_confirmed_" + c["key"].split(":")[0])(c["key"])

    # ------------------------------------------------------------ licence gate
    def license_status(self):
        return self.ctx.licenses.status()

    def can(self, feature):
        return self.ctx.licenses.allowed(feature)

    # ------------------------------------------------------------ tabs and navigation
    def current_tab(self):
        return self.ctx.tabs.current()

    def search_template(self):
        return self.ctx.search_template()

    def submit_address(self, text=None):
        text = text if isinstance(text, str) else self.state.address
        try:
            kind, url = urls.parse_omnibox(text, self.search_template(),
                                           prefer_https=self.ctx.settings.get("browser.prefer_https", True))
        except urls.UrlError as exc:
            self.toast("Dirección no válida: %s" % exc, "error")
            return
        if url.startswith("http://") and not self.ctx.settings.get("browser.allow_http", True):
            self.toast("Las páginas http:// están desactivadas en Ajustes.", "error")
            return
        self.open_url(url)

    def set_address(self, value):
        self.state.address = value

    def open_url(self, url, new_tab=False, private=None, desktop=None, title="", platform=None, group=None):
        if not self.can("browser"):
            self.open_sheet("license")
            return
        tab = self.current_tab()
        if new_tab or tab is None:
            if private is None:
                private = False
            if group:
                self.ctx.tabs.add_group(group)
            site = self.ctx.sites.get(url)
            if desktop is None:
                desktop = site.get("desktop", self.ctx.settings.get("browser.default_desktop"))
            tab = self.ctx.tabs.open(url, title, private=private, group=group, platform=platform, desktop=desktop)
            self.origin[tab["id"]] = url
        elif tab["id"] in self.origin and tab.get("url"):
            self.ctx.tabs.update(tab["id"], url=url)
            self.send(tab["id"], "load_url", url=url)
        else:
            self.ctx.tabs.update(tab["id"], url=url, title=title or tab.get("title", ""))
            self.recreate_web(tab["id"], url)
        self.state.batch_update(address=url, rev=self.state.rev + 1)

    def open_platform(self, pid):
        if not self.can("social_hub"):
            self.toast("Tu licencia no incluye Freemediabros Social Hub.", "error")
            return
        spec = self.ctx.social.launch_spec(pid)
        self.ctx.social.touch(pid)
        if not spec["dedicated_tab"]:
            self.open_url(spec["url"], desktop=spec["desktop"])
            return
        existing = next((t for t in self.ctx.tabs.all() if t.get("platform") == pid
                         and bool(t.get("private")) == bool(spec["private"])), None)
        if existing:
            self.select_tab(existing["id"])
        else:
            self.open_url(spec["url"], new_tab=True, private=spec["private"], desktop=spec["desktop"],
                          title=spec["title"], platform=pid, group=spec["group"])

    def new_tab(self, private=False):
        tab = self.ctx.tabs.open("", "", private=private)
        self.state.batch_update(address="", rev=self.state.rev + 1)
        return tab

    def select_tab(self, tid):
        tab = self.ctx.tabs.activate(tid)
        if tab and tab.get("url") and tid not in self.origin:
            self.origin[tid] = tab["url"]
        self.state.batch_update(address=(tab or {}).get("url", ""), rev=self.state.rev + 1)

    def close_tab(self, tid):
        self.ctx.tabs.close(tid)
        for d in (self.origin, self.commands, self.nav, self.gen):
            d.pop(tid, None)
        cur = self.current_tab()
        self.state.batch_update(address=(cur or {}).get("url", ""), rev=self.state.rev + 1)

    def reopen_closed(self):
        tab = self.ctx.tabs.reopen_closed()
        if tab:
            self.origin[tab["id"]] = tab["url"]
            self.refresh()

    def live_tabs(self):
        limit = int(self.ctx.settings.get("performance.live_tabs", 3))
        if self.ctx.settings.get("performance.low_power", False):
            limit = 1
        live = self.ctx.tabs.live_set(limit)
        for t in live:
            self.origin.setdefault(t["id"], t["url"])
        return live

    def web_key(self, tid):
        return "%s-%d" % (tid, self.gen.get(tid, 0))

    def recreate_web(self, tid, url):
        """Start a new web view for this tab at ``url`` (only when really needed)."""
        self.origin[tid] = url
        self.gen[tid] = self.gen.get(tid, 0) + 1
        self.commands.pop(tid, None)  # a new view must not replay an old command

    def web_slots(self):
        """Live tabs in fixed positions.

        Seen on a real iPad: when a web view changes position among its siblings,
        AppUI builds a new one and the page reloads. A tab keeps its slot while it
        stays live; a free slot is left empty instead of moving the others.
        """
        live = {t["id"]: t for t in self.live_tabs()}
        slots = [tid if tid in live else None for tid in self._slots]
        for tid in live:
            if tid not in slots:
                if None in slots:
                    slots[slots.index(None)] = tid
                else:
                    slots.append(tid)
        self._slots = slots
        return [(tid, live.get(tid)) for tid in slots]

    # commands to WKWebView ------------------------------------------------
    def send(self, tid, op, **extra):
        self._cmd_seq += 1
        cmd = {"id": "%s-%s-%d" % (op, tid, self._cmd_seq), "op": op}
        cmd.update(extra)
        self.commands[tid] = cmd
        self.refresh()
        return cmd["id"]

    def command_for(self, tid):
        return self.commands.get(tid)

    def back(self):
        tab = self.current_tab()
        if tab:
            self.send(tab["id"], "go_back")

    def forward(self):
        tab = self.current_tab()
        if tab:
            self.send(tab["id"], "go_forward")

    def reload(self):
        tab = self.current_tab()
        if not tab:
            return
        info = self.nav.get(tab["id"], {})
        self.send(tab["id"], "stop" if info.get("loading") else "reload")

    def on_nav(self, tid, info):
        info = info or {}
        phase = str(info.get("phase") or "").lower()
        progress = float(info.get("progress") or 0.0)
        loading = not (phase in FINISHED_PHASES or phase in FAILED_PHASES or progress >= 1.0)
        prev = self.nav.get(tid, {})
        cur = {"url": info.get("url") or prev.get("url"), "title": info.get("title") or prev.get("title", ""),
               "progress": progress, "loading": loading, "phase": phase,
               "can_back": bool(info.get("can_go_back")), "can_fwd": bool(info.get("can_go_forward"))}
        self.nav[tid] = cur
        tab = self.ctx.tabs.get(tid)
        if tab and cur["url"] and cur["url"].startswith(("https://", "http://")):
            changed = tab.get("url") != cur["url"] or tab.get("title") != cur["title"]
            if changed:
                self.ctx.tabs.update(tid, url=cur["url"], title=cur["title"] or tab.get("title", ""))
            if not loading and changed:
                self.ctx.history.add(cur["url"], cur["title"], private=tab.get("private"),
                                     enabled=self.ctx.settings.get("browser.history_enabled", True))
                zoom = self.ctx.sites.get(cur["url"]).get("zoom")
                if zoom and abs(float(zoom) - 1.0) > 0.01:
                    self.send(tid, "evaluate_javascript", script=bmodel.js_zoom(zoom))
            if tid == self.ctx.tabs.active and (not loading or changed):
                self.state.address = cur["url"]
        if prev.get("loading") != loading or prev.get("can_back") != cur["can_back"] or \
                prev.get("can_fwd") != cur["can_fwd"] or abs(prev.get("progress", 0) - progress) > 0.2 or \
                prev.get("title") != cur["title"]:
            self.refresh()

    def on_web_error(self, tid, info):
        msg = _first_string(info, ("message", "description", "localized_description", "error", "code")) or "error"
        self.nav.setdefault(tid, {})["error"] = str(msg)[:200]
        self.nav[tid]["loading"] = False
        log.warning("browser", "page error", detail=str(msg)[:120])
        self.refresh()

    def dismiss_error(self):
        tab = self.current_tab()
        if tab:
            self.nav.get(tab["id"], {}).pop("error", None)
            self.refresh()

    def on_command_result(self, tid, result):
        cmd_id = (result or {}).get("id", "") if isinstance(result, dict) else ""
        value = _first_string(result)
        if isinstance(result, dict) and (result.get("ok") is False or result.get("error")):
            detail = str(_first_string(result, ("error", "message", "description", "code")) or "")
            log.warning("browser", "command failed", detail=("%s %s" % (cmd_id.split("-")[0], detail))[:160])
            # Only when the engine could not run the command at all do we start a new
            # web view. A cancelled or failed navigation is normal (redirects, a new
            # search typed quickly) and rebuilding the view would reload the page.
            if cmd_id.startswith("load_url") and _engine_refused(detail):
                tab = self.ctx.tabs.get(tid)
                if tab:
                    self.recreate_web(tid, tab["url"])
                    self.refresh()
            return
        if cmd_id.startswith("evaluate_javascript") and cmd_id in self._pending_find:
            self._pending_find.pop(cmd_id)
            if str(value).lower() in ("false", "0", "none", ""):
                self.toast("No se ha encontrado «%s»." % self.state.find_text)
        elif isinstance(result, dict) and result.get("cookies") is not None:
            self._delete_cookies(tid, result.get("cookies"))

    def on_download(self, tid, path):
        try:
            item = self.ctx.downloads.keep(path, (self.ctx.tabs.get(tid) or {}).get("url", ""),
                                           int(self.ctx.settings.get("browser.max_download_mb", 1024)) * 1024 * 1024)
            self.toast("Descargado: %s" % item["name"], "success")
        except Exception as exc:
            self.toast("No se pudo guardar la descarga: %s" % exc, "error")
        self.refresh()

    def on_download_error(self, tid, info):
        self.toast("Descarga cancelada: %s" % (_first_string(info, ("message", "error", "code")) or "error"), "error")

    # page tools --------------------------------------------------------------
    def toggle_find(self):
        self.state.batch_update(find_open=not self.state.find_open)

    def set_find_text(self, value):
        self.state.find_text = value

    def find(self, backwards=False):
        tab = self.current_tab()
        if tab and self.state.find_text:
            cid = self.send(tab["id"], "evaluate_javascript", script=bmodel.js_find(self.state.find_text, backwards))
            self._pending_find[cid] = True

    def zoom(self, delta):
        tab = self.current_tab()
        if not tab or not tab.get("url"):
            return
        host = urls.site_key(tab["url"])
        level = round(float(self.ctx.sites.get(host).get("zoom", 1.0)) + delta, 2)
        level = 1.0 if delta == 0 else max(0.5, min(3.0, level))
        self.ctx.sites.set(host, zoom=level)
        self.send(tab["id"], "evaluate_javascript", script=bmodel.js_zoom(level))
        self.toast("Zoom %d %%" % round(level * 100))

    def toggle_desktop(self):
        tab = self.current_tab()
        if not tab or not tab.get("url"):
            return
        new = not bool(tab.get("desktop"))
        self.ctx.tabs.update(tab["id"], desktop=new)
        self.ctx.sites.set(urls.site_key(tab["url"]), desktop=new)
        self.recreate_web(tab["id"], tab["url"])
        self.toast("Vista de %s" % ("escritorio" if new else "móvil"))
        self.refresh()

    def toggle_immersive(self):
        im = not self.state.immersive
        self.state.batch_update(immersive=im, columns="detail" if im else "all")

    def set_columns(self, value):
        self.state.columns = value

    def toggle_sidebar(self):
        self.state.columns = "detail" if self.state.columns != "detail" else "all"

    def bookmark_current(self):
        tab = self.current_tab()
        if not tab or not tab.get("url"):
            return
        try:
            self.ctx.bookmarks.add(tab["url"], tab.get("title") or tab["url"], self.state.bookmark_folder)
            self.toast("Añadido a marcadores", "success")
        except urls.UrlError as exc:
            self.toast(str(exc), "error")
        self.refresh()

    def clear_site_cookies(self):
        tab = self.current_tab()
        if tab and tab.get("url"):
            self.send(tab["id"], "get_cookies")

    def _delete_cookies(self, tid, cookies):
        tab = self.ctx.tabs.get(tid) or {}
        host = urls.site_key(tab.get("url", ""))
        n = 0
        for c in cookies or []:
            domain = (c.get("domain") or "").lstrip(".") if isinstance(c, dict) else ""
            if domain and (urls.host_matches(domain, host) or urls.host_matches(host, domain)):
                self.send(tid, "delete_cookie", name=c.get("name"), domain=c.get("domain"), path=c.get("path", "/"))
                n += 1
        self.toast("Cookies de %s borradas: %d" % (host, n))

    def clear_website_data(self, kinds=None):
        for tab in self.live_tabs():
            cmd = {"data_types": kinds} if kinds else {}
            self.send(tab["id"], "clear_website_data", **cmd)
            break
        self.toast("Datos de navegación borrados", "success")

    # ------------------------------------------------------------ Social Hub management
    def hub_toggle(self, pid, field):
        self.ctx.social.toggle(pid, field)
        self.refresh()

    def hub_move(self, pid, delta):
        self.ctx.social.move(pid, delta)
        self.refresh()

    def hub_remove(self, pid):
        self.ctx.social.remove(pid)
        self.refresh()

    def hub_pref(self, pid, **values):
        self.ctx.social.set_pref(pid, **values)
        self.refresh()

    def set_new_platform(self, field, value):
        d = dict(self.state.new_platform)
        d[field] = value
        self.state.new_platform = d

    def hub_add(self):
        d = self.state.new_platform
        try:
            item = self.ctx.social.add_custom(d.get("name"), d.get("url"), d.get("category") or "Otras")
            self.state.new_platform = {"name": "", "url": ""}
            self.toast("Añadida: %s" % item["name"], "success")
        except urls.UrlError as exc:
            self.toast("URL no válida: %s" % exc, "error")
        self.refresh()

    # ------------------------------------------------------------ Connect
    def connect_mode(self, mode):
        self.ctx.connect.set_mode(mode)
        self.refresh()

    def connect_select(self, pid):
        self.ctx.connect.select_profile(pid or None)
        self.refresh()

    def connect_require(self, value):
        self.ctx.connect.set_require_protection(value)
        self.refresh()

    def connect_shortcut(self, connect=True):
        ok, msg = self.ctx.connect.run_shortcut(self.ctx.connect.active_profile(), connect)
        self.state.connect_msg = msg
        self.toast(msg, "success" if ok else "error")

    def start_verification(self):
        self.verify_seq += 1
        self.state.batch_update(verifying=True, verify_key=self.verify_seq, connect_msg="Comprobando desde el motor web…")

    def open_verify(self):
        self.open_sheet("connect")
        self.start_verification()

    def verifier_nav(self, info):
        phase = str((info or {}).get("phase") or "").lower()
        if phase in FINISHED_PHASES or float((info or {}).get("progress") or 0) >= 1.0:
            self.send("__verifier__", "evaluate_javascript", script=verify.TRACE_JS)
        elif phase in FAILED_PHASES:
            self.verifier_done(None)

    def verifier_result(self, result):
        self.verifier_done(_first_string(result))

    def verifier_done(self, text):
        if not self.state.verifying:
            return
        verdict = self.ctx.connect.record_trace(text or "")
        self.state.batch_update(verifying=False, connect_msg="%s — %s" % (verdict["label"], verdict.get("reason", "")))
        self.commands.pop("__verifier__", None)
        self.refresh()

    def record_baseline(self):
        v = self.ctx.connect.state().get("verdict") or {}
        if not v.get("ip"):
            self.toast("Primero pulsa «Verificar ahora» sin la VPN activa.", "error")
            return
        self.ctx.connect.record_baseline(v["ip"])
        self.toast("IP directa registrada: %s" % v["ip"], "success")
        self.refresh()

    def auto_select(self, restricted=False):
        def work():
            return self.ctx.connect.automatic_choice(self.can("managed_profiles"), restricted)

        def done(res, err):
            if err:
                self.toast("No se pudo medir: %s" % err, "error")
                return
            ranked, _m = res
            self.auto_rank = [(score, p["id"], ", ".join(r)) for score, p, r in ranked]
            if ranked:
                self.ctx.connect.select_profile(ranked[0][1]["id"])
                self.state.connect_msg = "Elegido «%s». Conéctalo con su atajo y verifica." % ranked[0][1]["name"]
            else:
                self.state.connect_msg = "No hay perfiles compatibles con este modo."
        self.run_bg("Midiendo perfiles…", work, done)

    def probe(self, pid):
        prof = self.ctx.connect.profiles.get(pid)

        def done(res, err):
            self.toast(("%s" % err) if err else res["note"] + (" (%s ms)" % res["latency_ms"] if res.get("latency_ms") else ""),
                       "error" if err or res.get("reachable") is False else "info")
        self.run_bg("Probando servidor…", lambda: netcheck.probe_profile(prof), done)

    def profile_action(self, pid, action):
        store = self.ctx.connect.profiles
        try:
            if action == "favorite":
                store.toggle_favorite(pid)
            elif action == "duplicate":
                store.duplicate(pid)
                self.toast("Perfil duplicado", "success")
            elif action == "delete":
                self.ask("delete_profile:" + pid, "¿Eliminar el perfil?", "Se borrarán también sus claves del llavero.")
            elif action == "activate":
                self.ctx.connect.select_profile(pid)
                self.toast("Perfil activo cambiado. Conéctalo con su atajo y pulsa Verificar.")
        except ProfileError as exc:
            self.toast(str(exc), "error")
        self.refresh()

    def _confirmed_delete_profile(self, key):
        pid = key.split(":", 1)[1]
        self.ctx.connect.profiles.delete(pid)
        if self.ctx.connect.state().get("active_profile") == pid:
            self.ctx.connect.select_profile(None)
        self.state.selected_profile = None
        self.refresh()

    def profile_set(self, pid, field, value):
        try:
            if field in ("expected_egress", "dns"):
                value = [v.strip() for v in str(value).replace("\n", ",").split(",") if v.strip()]
            self.ctx.connect.profiles.update(pid, {field: value})
        except ProfileError as exc:
            self.toast(str(exc), "error")
        self.refresh()

    def set_encapsulation(self, pid, via_pid):
        store = self.ctx.connect.profiles
        prof = store.get(pid)
        options = dict(prof.get("options") or {})
        try:
            if via_pid:
                options["via_profile"] = via_pid
                store.update(pid, {"transport": "encapsulated", "options": options})
                self.toast("WireGuard irá dentro del túnel TCP. Expórtalo para sing-box.", "success")
            else:
                options.pop("via_profile", None)
                store.update(pid, {"transport": "udp", "options": options})
        except ProfileError as exc:
            self.toast(str(exc), "error", 6)
        self.refresh()

    def set_new_profile(self, field, value):
        d = dict(self.state.new_profile)
        d[field] = value
        self.state.new_profile = d

    def create_manual(self):
        d = dict(self.state.new_profile)
        proto = d.get("protocol") or "ikev2"
        try:
            port = int(d.get("port") or {"ikev2": 500, "socks5": 1080, "https_proxy": 443}.get(proto, 443))
            fields = {"name": d.get("name") or proto.upper(), "protocol": proto, "server": (d.get("server") or "").strip(),
                      "port": port, "category": d.get("category") or ""}
            if not urls.valid_host(fields["server"]):
                raise ProfileError("Escribe un servidor válido.")
            if proto == "ikev2":
                fields["options"] = {"remote_id": (d.get("remote_id") or fields["server"]).strip(),
                                     "local_id": (d.get("local_id") or "").strip()}
            secrets = {k: d.get(k) for k in ("username", "password") if d.get(k)}
            prof = self.ctx.connect.profiles.create(fields, secrets)
            self.state.batch_update(new_profile={}, sheet_page="profile:" + prof["id"])
            self.toast("Perfil creado. Las credenciales están en el llavero.", "success")
        except (ProfileError, ValueError) as exc:
            self.toast(str(exc), "error", 6)
        self.refresh()

    def set_paste(self, value):
        self.state.paste_text = value

    def import_paste(self):
        self._import_profiles_text(self.state.paste_text, "")
        self.state.paste_text = ""

    def _import_profiles_text(self, text, filename):
        if not self.can("connect"):
            self.toast("Tu licencia no incluye Freemediabros Connect.", "error")
            return
        try:
            created = self.ctx.connect.profiles.import_text(text, filename)
            warnings = [w for p in created for w in p.get("warnings", [])]
            self.toast("Importados %d perfil(es).%s" % (len(created), (" Aviso: " + warnings[0]) if warnings else ""),
                       "success" if not warnings else "info", 6)
        except Exception as exc:
            self.toast("No se pudo importar: %s" % exc, "error", 6)
        self.refresh()

    def export_profile(self, pid, client_id):
        store = self.ctx.connect.profiles
        prof = store.get(pid)
        if prof.get("managed") and not self.can("managed_profiles"):
            self.toast("Tu licencia no permite usar perfiles gestionados.", "error")
            return
        via = store.get((prof.get("options") or {}).get("via_profile")) if prof.get("transport") == "encapsulated" else None
        try:
            name, data, _mime = exporters.export_for_client(prof, store.secret_values(prof), client_id, via,
                                                            store.secret_values(via) if via else None)
        except Exception as exc:
            self.toast("No se puede exportar: %s" % exc, "error", 6)
            return
        folder = paths.ensure_dir(paths.data("exports"))
        path = os.path.join(folder, urls.safe_filename(name))
        with open(path, "wb") as fh:
            fh.write(data)
        self.state.batch_update(export_path=path)
        self.toast("Archivo listo: compártelo con la app %s y luego bórralo." % client_id.replace("_", " "), "info", 6)

    def delete_export(self):
        p = self.state.export_path
        if p and paths.is_inside(paths.data("exports"), p) and os.path.exists(p):
            os.unlink(p)
        self.state.export_path = ""

    def _cleanup_exports(self, max_age=3600):
        folder = paths.data("exports")
        if not os.path.isdir(folder):
            return
        for name in os.listdir(folder):
            full = os.path.join(folder, name)
            try:
                if time.time() - os.path.getmtime(full) > max_age:
                    os.unlink(full)
            except OSError:
                pass

    def show_qr(self, text):
        try:
            import qrcode  # PythonIDE module

            b64 = qrcode.generate_base64(text, 512)
        except Exception as exc:
            self.toast("No se pudo generar el QR: %s" % exc, "error")
            return
        self.state.qr_html = ("<html><body style='margin:0;display:flex;align-items:center;justify-content:center;"
                              "background:#fff;height:100vh'><img style='width:92vmin;height:92vmin;image-rendering:pixelated'"
                              " src='data:image/png;base64,%s'></body></html>" % b64)

    def profile_qr(self, pid):
        store = self.ctx.connect.profiles
        prof = store.get(pid)
        try:
            sec = store.secret_values(prof)
            text = exporters.wireguard_conf(prof, sec) if prof["protocol"] in ("wireguard", "amneziawg") \
                else exporters.share_uri(prof, sec)
        except Exception as exc:
            self.toast(str(exc), "error")
            return
        self.show_qr(text)

    def scanned_image(self, payload):
        """CameraPicker callback → read QR with PythonIDE vision_helper."""
        path = payload if isinstance(payload, str) else _first_string(payload, ("path", "file", "url"))
        if not path:
            self.toast("No se recibió la foto.", "error")
            return
        try:
            import vision_helper

            with open(path.replace("file://", ""), "rb") as fh:
                result = vision_helper.detect_barcodes(base64.b64encode(fh.read()).decode())
            text = _first_string(result, ("payload", "payload_string", "value", "text", "string"))
        except Exception as exc:
            self.toast("No se pudo leer el código: %s" % exc, "error")
            return
        if not text:
            self.toast("No se encontró ningún código QR en la foto.", "error")
            return
        if self.state.import_purpose == "license" or str(text).upper().startswith("FMB-"):
            self.state.code_input = str(text).strip()
            self.toast("Código leído. Pulsa «Activar».", "success")
        else:
            self._import_profiles_text(str(text), "")

    def files_picked(self, paths_list):
        purpose = self.state.import_purpose
        for p in paths_list or []:
            path = p if isinstance(p, str) else _first_string(p, ("path", "url"))
            if not path:
                continue
            path = path.replace("file://", "")
            try:
                with open(path, "rb") as fh:
                    raw = fh.read(8 * 1024 * 1024)
            except OSError as exc:
                self.toast("No se pudo leer el archivo: %s" % exc, "error")
                continue
            name = os.path.basename(path)
            text = raw.decode("utf-8", errors="replace")
            if purpose == "license":
                self._license_document(text)
            elif purpose == "trust":
                self._trust_document(text)
            elif purpose == "protected_profiles":
                try:
                    created = self.ctx.connect.profiles.import_protected(json.loads(text), self.state.passphrase)
                    self.toast("Importados %d perfiles." % len(created), "success")
                except Exception as exc:
                    self.toast("No se pudo abrir: %s" % exc, "error")
            elif purpose == "backup":
                target = os.path.join(paths.backups_dir(), urls.safe_filename(name))
                with open(target, "wb") as fh:
                    fh.write(raw)
                self.state.restore_target = target
                self.toast("Copia importada. Elige qué restaurar.", "success")
            else:
                self._import_profiles_text(text, name)
        self.refresh()

    def set_purpose(self, purpose):
        self.state.import_purpose = purpose

    # ------------------------------------------------------------ licence
    def set_code(self, value):
        self.state.code_input = value

    def activate_code(self):
        code = self.state.code_input.strip()
        if not code:
            self.state.license_msg = "Escribe primero tu código FMB-…"
            return
        if not self.ctx.settings.gateway_bases():
            self.state.license_msg = ("Este Freemediabros no tiene Gateway configurado, así que el código solo no basta. "
                                      "Deja el código escrito y pulsa «Importar licencia o paquete de activación» "
                                      "para elegir el archivo .fmbactivation que te dio el administrador.")
            return

        def done(res, err):
            if err:
                self.state.license_msg = str(err)
                self.toast(str(err), "error", 6)
            else:
                self.state.batch_update(code_input="", license_msg="Licencia activada. Perfiles gestionados: %d" % res["profiles"])
                self.toast("¡Freemediabros activado!", "success")
        self.run_bg("Activando…", lambda: self.ctx.licenses.activate_with_code(code, self.ctx.settings.gateway_bases()), done)

    def _license_document(self, text):
        try:
            doc = json.loads(text)
        except ValueError:
            self.toast("El archivo no es un documento de Freemediabros.", "error")
            return
        try:
            res = self.ctx.licenses.activate_from_document(doc, self.state.code_input.strip() or None)
            self.state.batch_update(code_input="", license_msg="Licencia instalada (%s)." % res["license"]["type"])
            self.toast("Licencia instalada", "success")
        except LicenseError as exc:
            self.state.license_msg = str(exc)
            self.toast(str(exc), "error", 6)

    def license_check_online(self):
        def done(res, err):
            msg = str(err) if err else ("Comprobada (manifiesto %s)." % res["sequence"] if res["ok"]
                                        else "Sin conexión con el Gateway: " + "; ".join(res["errors"])[:200])
            self.state.license_msg = msg
        self.run_bg("Comprobando licencia…", lambda: self.ctx.licenses.online_check(self.ctx.settings.gateway_bases()), done)

    def license_remove(self):
        self.ask("remove_license", "¿Quitar la licencia de este iPad?", "Necesitarás tu código o archivo para volver a activar.")

    def _confirmed_remove_license(self, _key):
        self.ctx.licenses.deactivate()
        self.ctx.connect.profiles.remove_managed()
        self.refresh()

    def _trust_document(self, text):
        try:
            kid = trust.bootstrap(text)
            self.toast("Clave de confianza importada: %s" % kid, "success")
        except Exception as exc:
            self.toast("No se pudo importar la clave: %s" % exc, "error", 6)
        self.refresh()

    def trust_from_paste(self):
        self._trust_document(self.state.paste_text)
        self.state.paste_text = ""

    # ------------------------------------------------------------ updates
    def check_updates(self, silent=False):
        def done(res, err):
            if err:
                self.state.update_msg = str(err)
                if not silent:
                    self.toast("No se pudo comprobar: %s" % str(err)[:120], "error")
                return
            self.state.update_info = res
            if res["update_available"]:
                self.state.update_msg = "Nueva versión %s disponible%s." % (res["version"], " (crítica)" if res["critical"] else "")
                self.toast(self.state.update_msg, "info", 6)
            else:
                self.state.update_msg = "Freemediabros está al día (v%s)." % res["running"]
        self.run_bg("" if silent else "Buscando actualizaciones…", lambda: self.ctx.updates.check(), done)

    def install_update(self):
        def progress(done_n, total, msg):
            self.state.update_progress = "%d/%d · %s" % (done_n, total, msg[:60])

        def done(res, err):
            self.state.update_progress = ""
            if err:
                self.state.update_msg = "Instalación cancelada: %s" % err
                self.toast(self.state.update_msg, "error", 6)
            else:
                self.state.update_msg = "Instalada v%s. Cierra Freemediabros y vuelve a abrirlo." % res["installed"]
                self.toast(self.state.update_msg, "success", 8)
        self.run_bg("Instalando actualización…", lambda: self.ctx.updates.install_available(progress), done)

    def rollback(self, target=None, allow_retired=False):
        try:
            to = self.ctx.updates.rollback(target, allow_retired)
            self.state.update_msg = "Se usará %s al volver a abrir Freemediabros." % ("la versión de fábrica" if to == "factory" else "v" + to)
        except UpdateError as exc:
            self.state.update_msg = str(exc)
        self.refresh()

    def set_channel(self, channel):
        self.ctx.settings.set("updates.channel", channel)
        self.refresh()

    def restart_app(self):
        try:
            appui.dismiss()
        except Exception:
            pass

    # ------------------------------------------------------------ diagnostics
    def run_diagnostics(self, quick=False):
        self.state.diag_running = True

        def done(res, err):
            self.diag_results = res or [{"id": "x", "group": "Diagnóstico", "label": "Error", "status": "fail",
                                         "detail": str(err)}]
            self.state.diag_running = False
        self.run_bg("Diagnóstico en curso…", lambda: diag.run_all(self.ctx, quick), done)

    def export_diagnostics(self):
        if not self.diag_results:
            self.toast("Ejecuta antes el diagnóstico.", "error")
            return
        json_path, txt_path = diag.export_report(self.ctx, self.diag_results)
        self.state.share_paths = [txt_path, json_path]
        self.toast("Informe creado (sin contraseñas ni claves).", "success")

    def manual_check(self, pid, feature, value):
        diag.ManualChecks().set(pid, feature, value)
        self.refresh()

    # ------------------------------------------------------------ recovery
    def make_backup(self, encrypted=False):
        pw = self.state.backup_pass if encrypted else None
        if encrypted and len(pw or "") < 8:
            self.toast("La contraseña necesita al menos 8 caracteres.", "error")
            return

        def done(res, err):
            self.state.batch_update(recovery_msg=("Error: %s" % err) if err else "Copia creada: %s" % os.path.basename(res),
                                    backup_pass="")
        self.run_bg("Creando copia…", lambda: backup.create_backup("manual", passphrase=pw), done)

    def choose_restore(self, path):
        self.state.batch_update(restore_target=path, restore_parts=list(backup.PARTS))

    def toggle_restore_part(self, part, value):
        parts = [p for p in self.state.restore_parts if p != part]
        if value:
            parts.append(part)
        self.state.restore_parts = parts

    def do_restore(self):
        try:
            done = backup.restore(self.state.restore_target, self.state.restore_parts, self.state.restore_pass or None)
            self.state.batch_update(recovery_msg="Restaurados %d archivos. Vuelve a abrir Freemediabros." % len(done),
                                    restore_target=None, restore_pass="")
        except Exception as exc:
            self.state.recovery_msg = "No se pudo restaurar: %s" % exc
        self.refresh()

    def repair(self):
        fixed = backup.repair_data()
        self.state.recovery_msg = ("Reparados: " + ", ".join("%s (%s)" % (f["file"], f["action"]) for f in fixed)) if fixed \
            else "No hay archivos dañados."
        self.refresh()

    def reset_prefs(self):
        self.ask("reset_prefs", "¿Restablecer preferencias?", "Se guarda una copia antes. Marcadores, perfiles y licencia no cambian.")

    def _confirmed_reset_prefs(self, _key):
        backup.reset_preferences()
        self.state.recovery_msg = "Preferencias restablecidas. Vuelve a abrir Freemediabros."

    def safe_mode(self, value):
        backup.set_safe_mode(value)
        self.state.recovery_msg = "Modo seguro %s para el próximo inicio." % ("activado" if value else "desactivado")

    # ------------------------------------------------------------ settings
    def set_setting(self, key, value):
        self.ctx.settings.set(key, value)
        self.refresh()

    def clear_history(self):
        self.ctx.history.clear()
        self.toast("Historial borrado", "success")
        self.refresh()

    # ------------------------------------------------------------ library helpers
    def _bm_remove(self, bid):
        self.ctx.bookmarks.remove(bid)
        self.refresh()

    def _bm_move(self, bid, folder):
        self.ctx.bookmarks.move(bid, folder)
        self.refresh()

    def _bm_remove_folder(self, fid):
        self.ctx.bookmarks.remove_folder(fid)
        self.refresh()

    def _bm_add_folder(self, name=None):
        name = name if isinstance(name, str) else self.state.paste_text
        if name and name.strip():
            self.ctx.bookmarks.add_folder(name.strip())
        self.state.paste_text = ""
        self.refresh()

    def _hist_delete(self, url, ts):
        self.ctx.history.delete_entry(url, ts)
        self.refresh()

    def _hist_host(self, url):
        self.ctx.history.delete_host(urls.site_key(url))
        self.refresh()

    def _hist_since(self, seconds):
        self.ctx.history.delete_since(seconds)
        self.toast("Historial borrado", "success")
        self.refresh()

    def _dl_delete(self, did):
        self.ctx.downloads.delete(did)
        self.refresh()

    def _tab_group(self, tid, group):
        self.ctx.tabs.update(tid, group=group)
        self.refresh()

    def _tab_add_group(self, name=None):
        name = name if isinstance(name, str) else self.state.paste_text
        self.ctx.tabs.add_group(name)
        self.state.paste_text = ""
        self.refresh()

    def _site_clear(self, host):
        self.ctx.sites.clear(host)
        self.refresh()

    def _hub_restore(self):
        self.ctx.social.restore_defaults()
        self.refresh()

    # ------------------------------------------------------------ periodic work
    def tick(self):
        try:
            info = netcheck.connection_info()
            t = info.get("type")
            if self.last_net_type is not None and t != self.last_net_type:
                self.ctx.connect.store.update(lambda d: d.__setitem__("verdict", None))
                self.toast("La red ha cambiado. Verifica de nuevo la conexión privada.", "info", 6)
            self.last_net_type = t
        except Exception:
            pass
        self.refresh()

    def background_checks(self):
        s = self.ctx.settings
        if s.get("updates.auto_check", True) and s.gateway_bases():
            self.check_updates(silent=True)
        if s.gateway_bases() and self.ctx.licenses.status().state not in ("missing", "untrusted"):
            def work():
                self.ctx.updates.fetch_remote_config()
                return self.ctx.licenses.online_check(s.gateway_bases())
            self.run_bg("", work, lambda r, e: None)

    def handle_launch_request(self):
        try:
            import miniapp_runtime

            req = miniapp_runtime.launch_request()
        except Exception:
            return
        if not req:
            return
        item = getattr(req, "first", None)
        if item is None:
            return
        url = getattr(item, "url", None)
        if url and str(url).startswith(("https://", "http://")):
            self.open_url(str(url), new_tab=True)
            return
        try:
            with item.open("rb") as fh:
                raw = fh.read(8 * 1024 * 1024)
        except Exception:
            return
        name = (getattr(item, "name", "") or "").lower()
        text = raw.decode("utf-8", errors="replace")
        if name.endswith((".fmblicense", ".fmbactivation")):
            self.state.import_purpose = "license"
            self._license_document(text)
            self.open_sheet("license")
        elif name.endswith(".fmbbackup") or (name.startswith("freemediabros-backup") and name.endswith(".zip")):
            self.state.import_purpose = "backup"
            self.files_picked([getattr(item, "path", "")])
            self.open_sheet("recovery")
        else:
            self._import_profiles_text(text, name)
            self.open_sheet("connect")


def partial(fn, *args):
    return functools.partial(fn, *args)
