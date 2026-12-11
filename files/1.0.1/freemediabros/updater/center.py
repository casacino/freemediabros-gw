"""Freemediabros Update Center.

Safe update pipeline:
1. Download ``updates/<channel>.json`` and verify its Ed25519 signature.
2. Reject old manifests (sequence) and downgrades (semantic version).
3. Download only changed files (delta) or the signed ZIP package.
4. Check every file against the SHA-256 list inside the signed manifest; reject
   unexpected files, absolute paths, ``..`` and links.
5. Back up user data, install into ``versions/<x.y.z>/`` and switch the
   launcher pointer. The previous version stays available for rollback.

Updates can never modify ``trust/``, ``data/`` or the launcher files, so they
cannot replace trusted keys or switch off security checks.
"""

import hashlib
import io
import json
import os
import shutil
import time
import zipfile

from ..core import log, paths, version as ver
from ..net import http
from ..security import formats, trust
from ..storage.jsonstore import JsonStore, atomic_write_json

UPDATE_FORMAT = "freemediabros-update/1"
CONFIG_FORMAT = "freemediabros-config/1"
INSTALLED_MARK = ".fmb-installed.json"
FACTORY_MANIFEST = ".fmb-manifest.json"
MAX_FILES = 2000
MAX_PACKAGE = 80 * 1024 * 1024
ALLOWED_TOP = ("freemediabros", "config", "assets", "ui", "docs", "tests", "version.json", FACTORY_MANIFEST)


class UpdateError(Exception):
    pass


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def tree_hashes(folder):
    out = {}
    for base, dirs, files in os.walk(folder):
        dirs[:] = [d for d in dirs if d != "__pycache__" and not d.startswith(".")]
        for name in files:
            if name.startswith(".") or name.endswith((".pyc", ".pyo")):
                continue
            full = os.path.join(base, name)
            rel = os.path.relpath(full, folder).replace(os.sep, "/")
            out[rel] = sha256_file(full)
    return out


def safe_relpath(rel):
    if not isinstance(rel, str) or not rel or rel.startswith(("/", "\\")) or "\\" in rel or ":" in rel:
        return False
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return False
    return parts[0] in ALLOWED_TOP


class LauncherState:
    """Shared with launcher.py (same file and keys)."""

    def __init__(self):
        self.store = JsonStore(paths.data("state", "launcher.json"),
                               lambda: {"active": None, "previous": None, "pending_boot": None,
                                        "history": [], "safe_mode": False}, version=1)

    def load(self):
        return self.store.load()

    def switch_to(self, new_version, reason):
        def apply(doc):
            current = doc.get("active") or "factory"
            doc["previous"] = current if current != new_version else doc.get("previous")
            doc["active"] = new_version
            doc["pending_boot"] = {"version": new_version, "attempts": 0, "since": time.time()}
            doc.setdefault("history", []).append({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                                  "from": current, "to": new_version, "reason": reason})
            doc["history"] = doc["history"][-30:]
        return self.store.update(apply)

    def mark_boot_ok(self):
        doc = self.load()
        if doc.get("pending_boot"):
            self.store.update(lambda d: d.__setitem__("pending_boot", None))


class UpdateCenter:
    def __init__(self, settings, license_manager=None):
        self.settings = settings
        self.licenses = license_manager
        self.state_store = JsonStore(paths.data("state", "updates.json"),
                                     lambda: {"last_check": None, "sequence": {}, "available": None,
                                              "retired": [], "min_supported": None, "last_error": None},
                                     version=1, on_event=log.store_event_hook)
        self.launcher = LauncherState()

    # ------------------------------------------------------------ versions
    def running_version(self):
        try:
            with open(os.path.join(paths.code_dir(), "version.json"), "r", encoding="utf-8") as fh:
                return json.load(fh)["version"]
        except Exception:
            return ver.APP_VERSION

    def installed_versions(self):
        out = []
        vdir = paths.versions_dir()
        if os.path.isdir(vdir):
            for name in os.listdir(vdir):
                if ver.is_valid(name) and os.path.exists(os.path.join(vdir, name, INSTALLED_MARK)):
                    out.append(name)
        out.sort(key=ver.key)
        return out

    def factory_version(self):
        try:
            with open(os.path.join(paths.root(), "app", "version.json"), "r", encoding="utf-8") as fh:
                return json.load(fh)["version"]
        except Exception:
            return None

    # ------------------------------------------------------------ check
    def allowed_channels(self):
        if self.licenses is None:
            return ["stable"]
        st = self.licenses.status()
        chans = list(st.permissions.get("channels") or ["stable"])
        if st.permissions.get("beta") and "beta" not in chans:
            chans.append("beta")
        return chans

    def verify_manifest(self, envelope, channel):
        payload = formats.verify_envelope(envelope, trust.trusted_keys(), UPDATE_FORMAT)
        if payload.get("channel") != channel:
            raise UpdateError("el manifiesto es de otro canal")
        if not ver.is_valid(payload.get("version", "")):
            raise UpdateError("versión no válida en el manifiesto")
        files = payload.get("files") or {}
        if not isinstance(files, dict) or not files or len(files) > MAX_FILES:
            raise UpdateError("lista de archivos no válida")
        for rel, digest in files.items():
            if not safe_relpath(rel) or not isinstance(digest, str) or len(digest) != 64:
                raise UpdateError("ruta o hash no válido en el manifiesto: %s" % rel)
        if "version.json" not in files:
            raise UpdateError("el paquete no contiene version.json")
        return payload

    def check(self, channel=None):
        channel = channel or self.settings.update_channel()
        if channel not in self.allowed_channels():
            raise UpdateError("tu licencia no incluye el canal «%s»" % channel)
        errors = []
        for base in self.settings.gateway_bases():
            try:
                env = http.get_json(http.join(base, "updates/%s.json" % channel), timeout=20)
                payload = self.verify_manifest(env, channel)
                return self._record_check(base, channel, env, payload)
            except Exception as exc:
                errors.append("%s: %s" % (base, str(exc)[:160]))
        msg = "; ".join(errors) if errors else "No hay ningún Gateway configurado."
        self.state_store.update(lambda d: d.update({"last_error": msg, "last_check": _iso()}))
        raise UpdateError(msg)

    def _record_check(self, base, channel, env, payload):
        seq = int(payload.get("sequence", 0))
        state = self.state_store.load()
        last_seq = int(state.get("sequence", {}).get(channel, 0))
        if seq < last_seq:
            raise UpdateError("manifiesto más antiguo que el último visto (posible repetición)")
        running = self.running_version()
        newer = ver.compare(payload["version"], running) > 0

        def apply(doc):
            doc.setdefault("sequence", {})[channel] = seq
            doc["last_check"] = _iso()
            doc["last_error"] = None
            doc["retired"] = list(payload.get("retired") or [])
            doc["min_supported"] = payload.get("min_supported_version")
            doc["available"] = {"base": base, "channel": channel, "envelope": env} if newer else None
        self.state_store.update(apply)
        return {"update_available": newer, "version": payload["version"], "running": running,
                "critical": bool(payload.get("critical")), "notes": payload.get("notes", ""),
                "retired_running": running in (payload.get("retired") or []),
                "below_minimum": bool(payload.get("min_supported_version")) and
                ver.compare(running, payload["min_supported_version"]) < 0}

    def status(self):
        st = self.state_store.load()
        avail = st.get("available")
        version_avail = None
        if avail:
            version_avail = (avail.get("envelope") or {}).get("payload", {}).get("version")
        running = self.running_version()
        return {"running": running, "factory": self.factory_version(), "installed": self.installed_versions(),
                "available": version_avail, "last_check": st.get("last_check"), "last_error": st.get("last_error"),
                "channel": self.settings.update_channel(), "launcher": self.launcher.load(),
                "running_retired": running in (st.get("retired") or []),
                "below_minimum": bool(st.get("min_supported")) and ver.is_valid(st["min_supported"]) and
                ver.compare(running, st["min_supported"]) < 0}

    # ------------------------------------------------------------ install
    def install_available(self, progress=lambda done, total, msg: None):
        st = self.state_store.load()
        avail = st.get("available")
        if not avail:
            raise UpdateError("no hay ninguna actualización pendiente")
        payload = self.verify_manifest(avail["envelope"], avail["channel"])
        if ver.compare(payload["version"], self.running_version()) <= 0:
            raise UpdateError("la versión del manifiesto no es más nueva")
        return self._install(payload, avail["envelope"], avail["base"], progress)

    def _install(self, payload, envelope, base, progress):
        target_version = payload["version"]
        vdir = paths.ensure_dir(paths.versions_dir())
        staging = os.path.join(vdir, ".staging-%s" % target_version)
        final = os.path.join(vdir, target_version)
        if os.path.exists(staging):
            shutil.rmtree(staging)
        os.makedirs(staging)
        try:
            files = payload["files"]
            if payload.get("files_base"):
                self._delta_download(files, payload["files_base"], base, staging, progress)
            else:
                self._zip_download(payload, base, staging, progress)
            progress(len(files), len(files), "Comprobando integridad…")
            self._verify_tree(staging, files)
            with open(os.path.join(staging, "version.json"), "r", encoding="utf-8") as fh:
                if json.load(fh).get("version") != target_version:
                    raise UpdateError("version.json no coincide con el manifiesto")
            atomic_write_json(os.path.join(staging, INSTALLED_MARK),
                              {"envelope": envelope, "installed_at": _iso()}, keep_backup=False)
            from ..recovery.backup import create_backup

            create_backup(reason="pre-update-%s" % target_version)
            if os.path.exists(final):
                shutil.rmtree(final)
            os.replace(staging, final)
            self.launcher.switch_to(target_version, "update")
            self.state_store.update(lambda d: d.__setitem__("available", None))
            self._prune()
            log.info("updater", "installed", version=target_version)
            return {"installed": target_version, "restart_required": True}
        except Exception:
            shutil.rmtree(staging, ignore_errors=True)
            raise

    def _delta_download(self, files, files_base, base, staging, progress):
        local = {}
        current_dir = paths.code_dir()
        try:
            local = tree_hashes(current_dir)
        except OSError:
            pass
        total = len(files)
        for i, (rel, digest) in enumerate(sorted(files.items()), 1):
            dest = os.path.join(staging, *rel.split("/"))
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            if local.get(rel) == digest:
                shutil.copy2(os.path.join(current_dir, *rel.split("/")), dest)
                progress(i, total, "Reutilizando %s" % rel)
                continue
            resp = http.get(http.join(http.join(base, files_base), rel), timeout=30)
            if not resp.ok:
                raise UpdateError("no se pudo descargar %s (HTTP %s)" % (rel, resp.status))
            if hashlib.sha256(resp.body).hexdigest() != digest:
                raise UpdateError("hash incorrecto en %s" % rel)
            with open(dest, "wb") as fh:
                fh.write(resp.body)
            progress(i, total, "Descargado %s" % rel)

    def _zip_download(self, payload, base, staging, progress):
        pkg = payload.get("package") or {}
        if not pkg.get("url") or not pkg.get("sha256"):
            raise UpdateError("el manifiesto no indica paquete")
        progress(0, 1, "Descargando paquete…")
        url = pkg["url"] if pkg["url"].startswith("https://") else http.join(base, pkg["url"])
        resp = http.get(url, timeout=120)
        if not resp.ok:
            raise UpdateError("descarga fallida (HTTP %s)" % resp.status)
        if len(resp.body) > MAX_PACKAGE:
            raise UpdateError("paquete demasiado grande")
        if hashlib.sha256(resp.body).hexdigest() != pkg["sha256"]:
            raise UpdateError("el paquete no coincide con su hash firmado")
        extract_zip_safely(resp.body, staging, set(payload["files"]))

    @staticmethod
    def _verify_tree(folder, files):
        found = tree_hashes(folder)
        extra = set(found) - set(files)
        if extra:
            raise UpdateError("archivos no declarados en el paquete: %s" % ", ".join(sorted(extra)[:3]))
        for rel, digest in files.items():
            if found.get(rel) != digest:
                raise UpdateError("archivo ausente o modificado: %s" % rel)

    def _prune(self, keep=3):
        installed = self.installed_versions()
        state = self.launcher.load()
        protect = {state.get("active"), state.get("previous")}
        for v in installed[:-keep]:
            if v not in protect:
                shutil.rmtree(os.path.join(paths.versions_dir(), v), ignore_errors=True)

    # ------------------------------------------------------------ rollback
    def rollback(self, target=None, allow_retired=False):
        state = self.launcher.load()
        target = target or state.get("previous")
        if not target:
            raise UpdateError("no hay versión anterior")
        retired = self.state_store.load().get("retired") or []
        if target in retired and not allow_retired:
            raise UpdateError("la versión %s fue retirada por el administrador (posible fallo de seguridad)" % target)
        if target != "factory" and target not in self.installed_versions():
            if target != self.factory_version():
                raise UpdateError("la versión %s no está instalada" % target)
            target = "factory"
        self.launcher.switch_to(target, "rollback")
        self.launcher.mark_boot_ok()
        log.warning("updater", "rollback", to=target)
        return target

    # ------------------------------------------------------------ remote configuration
    def fetch_remote_config(self):
        for base in self.settings.gateway_bases():
            try:
                env = http.get_json(http.join(base, "manifests/config.json"), timeout=20)
                payload = formats.verify_envelope(env, trust.trusted_keys(), CONFIG_FORMAT)
                return self.settings.apply_remote(payload)
            except Exception:
                continue
        return False

    # ------------------------------------------------------------ integrity of the running code
    def integrity_report(self):
        code = paths.code_dir()
        expected = None
        mark = os.path.join(code, INSTALLED_MARK)
        fact = os.path.join(code, FACTORY_MANIFEST)
        source = None
        try:
            if os.path.exists(mark):
                with open(mark, "r", encoding="utf-8") as fh:
                    env = json.load(fh)["envelope"]
                expected = formats.verify_envelope(env, trust.trusted_keys(), UPDATE_FORMAT)["files"]
                source = "manifiesto firmado"
            elif os.path.exists(fact):
                with open(fact, "r", encoding="utf-8") as fh:
                    expected = json.load(fh)["files"]
                source = "manifiesto de fábrica"
        except Exception as exc:
            return {"ok": False, "detail": "No se pudo leer el manifiesto: %s" % exc}
        if not expected:
            return {"ok": None, "detail": "Esta instalación no tiene manifiesto de archivos."}
        found = tree_hashes(code)
        missing = [r for r in expected if r not in found]
        changed = [r for r in expected if r in found and found[r] != expected[r]]
        extra = [r for r in found if r not in expected and r not in (INSTALLED_MARK, FACTORY_MANIFEST)]
        ok = not (missing or changed)
        return {"ok": ok, "source": source, "checked": len(expected), "missing": missing[:20],
                "changed": changed[:20], "extra": extra[:20]}


def extract_zip_safely(data, dest, allowed):
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_FILES + 50:
            raise UpdateError("demasiados archivos en el paquete")
        total = 0
        for info in infos:
            name = info.filename
            if info.is_dir():
                continue
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise UpdateError("el paquete contiene enlaces simbólicos")
            if not safe_relpath(name):
                raise UpdateError("ruta no permitida en el paquete: %s" % name)
            if name not in allowed:
                raise UpdateError("archivo no declarado en el manifiesto: %s" % name)
            total += info.file_size
            if total > MAX_PACKAGE * 3:
                raise UpdateError("paquete demasiado grande al descomprimir")
            target = os.path.join(dest, *name.split("/"))
            if not paths.is_inside(dest, target):
                raise UpdateError("ruta fuera del destino")
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)


def _iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
