"""Freemediabros License Manager.

* Licenses are Ed25519-signed documents issued by Freemediabros Admin. The app
  only holds public keys (``trust/trust.json``).
* Works offline for the authorised period; revocations arrive through a signed
  manifest with an anti-rollback sequence number.
* Honest limits: anyone who can edit the source can remove these checks, a
  local clock can be moved, and instant revocation needs a connection. The
  design gives the strongest control that is realistic inside an editable
  PythonIDE project, nothing more is promised.
"""

import calendar
import json
import os
import secrets
import time
import uuid

from ..core import log, paths
from ..net import http
from ..security import formats, trust
from ..storage import secrets as secret_store
from ..storage.jsonstore import JsonStore

LICENSE_FORMAT = "freemediabros-license/1"
REVOCATION_FORMAT = "freemediabros-revocations/1"
PACKAGE_FORMAT = "freemediabros-activation/1"

FEATURES = ("browser", "social_hub", "connect", "managed_profiles", "advanced", "beta")
ALWAYS_ALLOWED = ("license", "diagnostics", "recovery", "updates", "about", "settings_basic")

LICENSE_SCHEMA = {
    "type": "object",
    "required": ["format", "license_id", "issued_at", "type", "permissions", "holder"],
    "properties": {
        "format": {"enum": [LICENSE_FORMAT]},
        "license_id": {"type": "string", "pattern": r"^FMB-L-[A-Z0-9]{6,32}$"},
        "issued_at": {"type": "string"},
        "not_before": {"type": ["string", "null"]},
        "expires_at": {"type": ["string", "null"]},
        "type": {"enum": ["permanent", "temporary", "trial"]},
        "install_id": {"type": ["string", "null"]},
        "max_devices": {"type": "integer", "minimum": 1, "maximum": 100},
        "grace_days": {"type": "integer", "minimum": 0, "maximum": 90},
        "check_every_days": {"type": "integer", "minimum": 0, "maximum": 365},
        "role": {"type": "string", "maxLength": 40},
        "holder": {"type": "object", "properties": {"user_id": {"type": "string"},
                                                     "display_name": {"type": "string", "maxLength": 80}}},
        "permissions": {"type": "object"},
        "channels": {"type": "array", "items": {"type": "string"}},
    },
}

STATE_LABELS = {
    "active": "Activa",
    "grace": "Periodo de gracia",
    "expired": "Caducada",
    "revoked": "Revocada",
    "suspended": "Suspendida",
    "invalid": "No válida",
    "missing": "Sin activar",
    "not_yet_valid": "Todavía no válida",
    "wrong_device": "Pertenece a otro dispositivo",
    "check_required": "Necesita comprobación en línea",
    "untrusted": "Falta la clave de confianza",
}


class LicenseError(Exception):
    pass


def parse_ts(text):
    if not text:
        return None
    try:
        return calendar.timegm(time.strptime(text.replace("Z", "")[:19], "%Y-%m-%dT%H:%M:%S"))
    except ValueError:
        try:
            return calendar.timegm(time.strptime(text[:10], "%Y-%m-%d"))
        except ValueError:
            return None


def iso(ts=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts if ts is not None else time.time()))


class Status:
    def __init__(self, state, message="", payload=None, days_left=None, permissions=None, warnings=None):
        self.state = state
        self.message = message
        self.payload = payload or {}
        self.days_left = days_left
        self.permissions = permissions or {}
        self.warnings = warnings or []

    @property
    def usable(self):
        return self.state in ("active", "grace")

    @property
    def label(self):
        return STATE_LABELS.get(self.state, self.state)

    def to_dict(self):
        return {"state": self.state, "label": self.label, "message": self.message,
                "license_id": self.payload.get("license_id"), "type": self.payload.get("type"),
                "expires_at": self.payload.get("expires_at"), "days_left": self.days_left,
                "permissions": self.permissions, "warnings": self.warnings,
                "holder": (self.payload.get("holder") or {}).get("display_name")}


class LicenseManager:
    def __init__(self, clock=time.time):
        self.clock = clock
        self.store = JsonStore(paths.data("licenses", "license.json"), self._default, version=1,
                               on_event=log.store_event_hook)
        self.identity_store = JsonStore(paths.data("licenses", "install.json"), dict, version=1,
                                        on_event=log.store_event_hook)

    @staticmethod
    def _default():
        return {"envelope": None, "activated_at": None, "last_online_check": None,
                "revocation_sequence": 0, "revoked": {}, "suspended": {}, "time_high_water": 0,
                "notices": []}

    # ------------------------------------------------------------ identity
    def install_id(self):
        doc = self.identity_store.load()
        iid = doc.get("install_id")
        store = secret_store.get_store()
        kc = None
        try:
            kc = store.get("install_id") if store.protected else None
        except Exception:
            kc = None
        if kc and kc != iid:
            iid = kc  # the Keychain copy survives a re-import of the project
            self.identity_store.save({"install_id": iid, "created": doc.get("created") or iid and iso()})
        if not iid:
            iid = "FMB-I-" + uuid.uuid4().hex[:20].upper()
            self.identity_store.save({"install_id": iid, "created": iso()})
            try:
                store.set("install_id", iid)
            except Exception:
                pass
        return iid

    def activation_request(self):
        """Text the user sends to the administrator to get a device-bound license."""
        return "FREEMEDIABROS-ACTIVATION-REQUEST\ninstall_id=%s\napp=Freemediabros" % self.install_id()

    # ------------------------------------------------------------ status
    def _stamp(self):
        out = []
        for p in (self.store.path, paths.trust_file(), self.identity_store.path):
            try:
                st = os.stat(p)
                out.append((st.st_mtime_ns, st.st_size))
            except OSError:
                out.append(None)
        return tuple(out) + (int(self.clock() // 30),)

    def status(self):
        """Cached for up to 30 s (the interface asks many times per redraw)."""
        stamp = self._stamp()
        cache = getattr(self, "_cache", None)
        if cache and cache[0] == stamp:
            return cache[1]
        st = self._compute_status()
        self._cache = (self._stamp(), st)
        return st

    def _compute_status(self):
        keys = trust.trusted_keys()
        doc = self.store.load()
        now = self.clock()
        if not keys:
            return Status("untrusted", "Importa la clave pública de Freemediabros Admin.")
        if not doc.get("envelope"):
            return Status("missing", "Introduce un código de acceso o importa un archivo de licencia.")
        try:
            payload = self._verify(doc["envelope"], keys)
        except LicenseError as exc:
            return Status("invalid", str(exc))
        perms = self._permissions(payload)
        warnings = []
        lid = payload["license_id"]
        if lid in doc.get("revoked", {}):
            return Status("revoked", "Esta licencia ha sido revocada por el administrador.", payload)
        if lid in doc.get("suspended", {}):
            return Status("suspended", "Licencia suspendida temporalmente por el administrador.", payload)
        bound = payload.get("install_id")
        if bound and bound != self.install_id():
            return Status("wrong_device", "Esta licencia está vinculada a otra instalación.", payload)
        nb = parse_ts(payload.get("not_before"))
        if nb and now < nb:
            return Status("not_yet_valid", "La licencia empieza a valer el %s." % payload["not_before"][:10], payload)
        grace = int(payload.get("grace_days", 7))
        high = float(doc.get("time_high_water") or 0)
        if high and now < high - 86400:
            return Status("check_required",
                          "La hora del dispositivo parece haber retrocedido. Conéctate para comprobar la licencia.",
                          payload, permissions=perms)
        exp = parse_ts(payload.get("expires_at"))
        days_left = None
        state = "active"
        if exp:
            days_left = int((exp - now) // 86400)
            if now > exp:
                if now <= exp + grace * 86400:
                    state = "grace"
                    warnings.append("La licencia caducó el %s. Quedan %d días de gracia." %
                                    (payload["expires_at"][:10], int((exp + grace * 86400 - now) // 86400) + 1))
                else:
                    return Status("expired", "La licencia caducó el %s." % payload["expires_at"][:10], payload)
            elif days_left <= 7:
                warnings.append("La licencia caduca en %d días." % max(days_left, 0))
        every = int(payload.get("check_every_days", 0))
        if every:
            last = parse_ts(doc.get("last_online_check")) or parse_ts(doc.get("activated_at")) or now
            overdue = now - (last + every * 86400)
            if overdue > grace * 86400:
                return Status("check_required",
                              "Hace demasiado que no se comprueba la licencia. Conéctate a Internet.",
                              payload, permissions=perms)
            if overdue > 0:
                state = "grace"
                warnings.append("Conéctate pronto para comprobar la licencia (periodo de gracia).")
        self._bump_high_water(now, doc)
        return Status(state, "Licencia válida." if state == "active" else "Licencia en periodo de gracia.",
                      payload, days_left, perms, warnings)

    def _bump_high_water(self, now, doc):
        if now > float(doc.get("time_high_water") or 0) + 3600:
            try:
                self.store.update(lambda d: d.__setitem__("time_high_water", now))
            except Exception:
                pass

    def allowed(self, feature):
        if feature in ALWAYS_ALLOWED:
            return True
        st = self.status()
        return st.usable and bool(st.permissions.get(feature))

    @staticmethod
    def _permissions(payload):
        perms = {f: False for f in FEATURES}
        perms.update({k: bool(v) for k, v in (payload.get("permissions") or {}).items() if k in FEATURES})
        perms["channels"] = list(payload.get("channels") or ["stable"])
        return perms

    @staticmethod
    def _verify(envelope, keys):
        try:
            payload = formats.verify_envelope(envelope, keys, LICENSE_FORMAT)
        except formats.FormatError as exc:
            raise LicenseError("Firma no válida: %s" % exc)
        from ..storage.schema import validate

        problems = validate(payload, LICENSE_SCHEMA)
        if problems:
            raise LicenseError("Licencia mal formada: %s" % problems[0])
        return payload

    # ------------------------------------------------------------ activation
    def install_envelope(self, envelope, source="file"):
        keys = trust.trusted_keys()
        if not keys:
            raise LicenseError("Primero importa la clave pública de Freemediabros Admin.")
        payload = self._verify(envelope, keys)
        bound = payload.get("install_id")
        if bound and bound != self.install_id():
            raise LicenseError("Esta licencia pertenece a otra instalación (%s)." % bound)

        def apply(doc):
            doc["envelope"] = envelope
            doc["activated_at"] = iso(self.clock())
            doc["activation_source"] = source
            doc.setdefault("revoked", {})
            doc.setdefault("suspended", {})
        self.store.update(apply)
        log.info("license", "license installed", source=source, type=payload.get("type"))
        return payload

    def activate_from_text(self, text, code=None):
        """Accepts a signed license JSON or a sealed activation package (+code)."""
        try:
            doc = json.loads(text)
        except ValueError:
            raise LicenseError("El archivo no es un documento de Freemediabros.")
        return self.activate_from_document(doc, code)

    def activate_from_document(self, doc, code=None):
        if isinstance(doc, dict) and doc.get("format") == formats.SEALED_FORMAT:
            if not code:
                raise LicenseError("Este paquete está protegido: escribe tu código de acceso.")
            try:
                inner = json.loads(formats.open_with_code(code, doc).decode("utf-8"))
            except formats.FormatError as exc:
                raise LicenseError("Código incorrecto o paquete dañado.") from exc
            return self._install_package(inner)
        if isinstance(doc, dict) and doc.get("format") == PACKAGE_FORMAT:
            return self._install_package(doc)
        if isinstance(doc, dict) and doc.get("format") == LICENSE_FORMAT:
            payload = self.install_envelope(doc, "file")
            return {"license": payload, "profiles": 0}
        raise LicenseError("Documento no reconocido.")

    def _install_package(self, package):
        if package.get("format") != PACKAGE_FORMAT:
            raise LicenseError("Paquete de activación no reconocido.")
        payload = self.install_envelope(package.get("license"), "package")
        imported = 0
        managed = package.get("managed_profiles")
        if managed:
            from ..connect.profiles import ProfileStore

            imported = ProfileStore().import_managed(managed, trust.trusted_keys(), payload)
        return {"license": payload, "profiles": imported}

    def activate_with_code(self, code, gateway_bases):
        try:
            lookup = formats.code_lookup_id(code)
        except formats.FormatError:
            raise LicenseError("El código no tiene el formato FMB-XXXX-XXXX-…")
        last_error = None
        for base in gateway_bases:
            try:
                blob = http.get_json(http.join(base, "activations/%s.json" % lookup), timeout=20)
                result = self.activate_from_document(blob, code)
                self._register_activation(base, result["license"])
                try:  # kept in the Keychain so renewals and profile changes arrive automatically
                    secret_store.get_store().set("activation_code", code)
                except Exception:
                    pass
                return result
            except LicenseError:
                raise
            except Exception as exc:
                last_error = exc
        if not gateway_bases:
            raise LicenseError("No hay ningún Gateway configurado. Importa el archivo de activación.")
        raise LicenseError("No se pudo descargar la activación: %s" % last_error)

    def _register_activation(self, base, payload):
        """Optional dynamic Freemediabros Gateway: enforces device limits."""
        try:
            resp = http.post_json(http.join(base, "v1/activate"),
                                  {"license_id": payload["license_id"], "install_id": self.install_id(),
                                   "license": self.store.load().get("envelope")},
                                  timeout=15)
        except Exception:
            return None  # static hosting: no activation registry
        if resp.status == 404:
            return None
        if resp.status == 409:
            self.deactivate()
            raise LicenseError("Se ha alcanzado el límite de dispositivos de esta licencia.")
        if resp.status == 403:
            self.deactivate()
            raise LicenseError("El Gateway ha rechazado la activación (licencia revocada o de otro dispositivo).")
        return resp.ok

    def deactivate(self):
        self.store.update(lambda d: d.update({"envelope": None, "activated_at": None}))

    # ------------------------------------------------------------ online checks
    def apply_revocations(self, envelope):
        payload = formats.verify_envelope(envelope, trust.trusted_keys(), REVOCATION_FORMAT)
        seq = int(payload.get("sequence", 0))
        result = {"applied": False, "sequence": seq}

        def apply(doc):
            if seq < int(doc.get("revocation_sequence", 0)):
                raise LicenseError("Manifiesto de revocaciones antiguo (posible ataque de repetición).")
            doc["revocation_sequence"] = seq
            doc["revoked"] = {r["license_id"]: r.get("at") for r in payload.get("revoked", [])
                              if isinstance(r, dict) and r.get("license_id")}
            doc["suspended"] = {r["license_id"]: r.get("at") for r in payload.get("suspended", [])
                                if isinstance(r, dict) and r.get("license_id")}
            doc["last_online_check"] = iso(self.clock())
            doc["time_high_water"] = max(float(doc.get("time_high_water") or 0), self.clock())
            result["applied"] = True
        self.store.update(apply)
        return result

    def online_check(self, gateway_bases):
        """Download the signed revocation manifest (and renewals). Returns a short report."""
        errors = []
        for base in gateway_bases:
            try:
                self._apply_trust_rotation(base)
                env = http.get_json(http.join(base, "manifests/revocations.json"), timeout=20)
                res = self.apply_revocations(env)
                report = {"ok": True, "sequence": res["sequence"], "source": base}
                report["renewed"] = self._refresh_from_code(base)
                return report
            except Exception as exc:
                errors.append(str(exc)[:160])
        return {"ok": False, "errors": errors or ["No hay ningún Gateway configurado."]}

    def _apply_trust_rotation(self, base):
        """New signing keys announced by the administrator, signed with a key we already trust."""
        try:
            env = http.get_json(http.join(base, "manifests/trust-rotation.json"), timeout=15)
        except Exception:
            return False
        try:
            trust.apply_rotation(env)
            log.info("license", "trusted keys rotated")
            self._cache = None
            return True
        except Exception:
            return False  # old/replayed or not signed by a trusted key: ignored

    def _refresh_from_code(self, base):
        """Pick up a renewed licence / updated managed profiles published for our code."""
        try:
            code = secret_store.get_store().get("activation_code")
        except Exception:
            code = None
        current = self.store.load().get("envelope")
        if not code or not current:
            return False
        try:
            blob = http.get_json(http.join(base, "activations/%s.json" % formats.code_lookup_id(code)), timeout=20)
            inner = json.loads(formats.open_with_code(code, blob).decode("utf-8"))
            new = formats.verify_envelope(inner.get("license"), trust.trusted_keys(), LICENSE_FORMAT)
        except Exception:
            return False
        old = current.get("payload", {})
        if new.get("license_id") != old.get("license_id") or new.get("issued_at", "") <= old.get("issued_at", ""):
            return False
        self._install_package(inner)
        log.info("license", "licence refreshed from Gateway")
        return True

    def summary_for_diagnostics(self):
        st = self.status()
        doc = self.store.load()
        return {"state": st.state, "label": st.label, "type": st.payload.get("type"),
                "expires_at": st.payload.get("expires_at"), "last_online_check": doc.get("last_online_check"),
                "revocation_sequence": doc.get("revocation_sequence"), "install_id": self.install_id(),
                "trusted_keys": trust.fingerprints()}


def random_suffix(n=10):
    alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(n))


def exists():
    return os.path.exists(paths.data("licenses", "license.json"))
