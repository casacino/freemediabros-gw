"""Freemediabros Connect — connection state machine used by the interface."""

import time

from ..core import log, paths
from ..storage.jsonstore import JsonStore
from . import modes, netcheck, verify
from .profiles import ProfileStore

STATE_SCHEMA = {
    "type": "object",
    "properties": {
        "mode": {"enum": list(modes.MODES)},
        "active_profile": {"type": ["string", "null"]},
        "require_protection": {"type": "boolean"},
        "baseline_direct_ip": {"type": ["string", "null"]},
        "verdict": {"type": ["object", "null"]},
        "recheck_minutes": {"type": "integer", "minimum": 1, "maximum": 240},
    },
}


class ConnectService:
    def __init__(self, profiles=None):
        self.profiles = profiles or ProfileStore()
        self.store = JsonStore(paths.data("state", "connect.json"), self._default, schema=STATE_SCHEMA,
                               version=1, on_event=log.store_event_hook)

    @staticmethod
    def _default():
        return {"mode": "direct", "active_profile": None, "require_protection": False,
                "baseline_direct_ip": None, "verdict": None, "recheck_minutes": 5}

    def state(self):
        return self.store.load()

    def active_profile(self):
        pid = self.state().get("active_profile")
        return self.profiles.get(pid) if pid else None

    def set_mode(self, mode):
        if mode not in modes.MODES:
            raise ValueError("unknown mode")

        def apply(doc):
            doc["mode"] = mode
            doc["verdict"] = None
            if mode == "direct":
                doc["active_profile"] = None
        self.store.update(apply)

    def select_profile(self, pid):
        if pid and not self.profiles.get(pid):
            raise ValueError("unknown profile")
        self.store.update(lambda d: d.update({"active_profile": pid, "verdict": None}))

    def set_require_protection(self, value):
        self.store.update(lambda d: d.__setitem__("require_protection", bool(value)))

    def set_recheck_minutes(self, minutes):
        self.store.update(lambda d: d.__setitem__("recheck_minutes", max(1, min(240, int(minutes)))))

    def record_baseline(self, ip):
        """User confirms they are connected *without* VPN; remembers that IP."""
        self.store.update(lambda d: d.__setitem__("baseline_direct_ip", ip))

    # -- the user's own Shortcut (Set VPN / client action)
    def run_shortcut(self, profile, connect=True):
        name = (profile or {}).get("shortcut_connect" if connect else "shortcut_disconnect")
        if not name:
            return False, "Este perfil no tiene atajo configurado."
        try:
            import shortcuts  # PythonIDE module

            ok = bool(shortcuts.run_shortcut(name))
        except Exception as exc:
            return False, "No se pudo abrir Atajos: %s" % exc
        self.store.update(lambda d: d.__setitem__("verdict", None))
        log.info("connect", "shortcut launched", connect=connect)
        return ok, ("Atajo «%s» iniciado. Vuelve a Freemediabros y pulsa Verificar." % name) if ok else \
            "Atajos no encontró «%s». Revisa el nombre exacto." % name

    # -- verification from the web engine
    def record_trace(self, trace_text):
        st = self.state()
        verdict = verify.evaluate(verify.parse_trace(trace_text), st["mode"], self.active_profile(),
                                  st.get("baseline_direct_ip"))
        self.store.update(lambda d: d.__setitem__("verdict", verdict))
        return verdict

    def verdict(self):
        st = self.state()
        v = st.get("verdict")
        if v and verify.is_stale(v, st.get("recheck_minutes", 5) * 60):
            v = dict(v, state=verify.UNKNOWN, label=verify.LABELS[verify.UNKNOWN],
                     reason="La última verificación ha caducado.")
        return v

    def browsing_allowed(self):
        st = self.state()
        return verify.browsing_allowed(st.get("require_protection"), self.verdict())

    # -- automatic selection
    def measure(self, profiles=None):
        out = {}
        for p in profiles or self.profiles.all():
            out[p["id"]] = netcheck.probe_profile(p)
        return out

    def automatic_choice(self, license_allows_managed=True, prefer_restricted=False, measurements=None):
        pool = self.profiles.all()
        measurements = measurements if measurements is not None else self.measure(pool)
        ranked = modes.rank("automatic", pool, measurements, prefer_restricted, license_allows_managed)
        return ranked, measurements

    def status_line(self):
        st = self.state()
        v = self.verdict()
        prof = self.active_profile()
        return {
            "mode": modes.MODES[st["mode"]]["name"],
            "profile": prof["name"] if prof else None,
            "state": (v or {}).get("state", verify.UNKNOWN if st["mode"] != "direct" else verify.DIRECT),
            "label": (v or {}).get("label", verify.LABELS[verify.UNKNOWN if st["mode"] != "direct" else verify.DIRECT]),
            "ip": (v or {}).get("ip"),
            "require_protection": st.get("require_protection", False),
            "at": time.strftime("%H:%M"),
        }
