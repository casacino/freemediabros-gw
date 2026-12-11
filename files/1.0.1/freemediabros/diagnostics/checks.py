"""Freemediabros Diagnostics — technical checks and privacy-safe reports.

Status values: ok, warn, fail, info, pending (needs a check on the device).
Exported reports never include passwords, keys, cookies, codes or URLs with
parameters (see ``security.redact``).
"""

import importlib
import json
import os
import platform
import sys
import time

from ..core import log, paths, version as ver
from ..security import redact, trust
from ..storage import secrets as secret_store
from ..storage.jsonstore import JsonStore, atomic_write_json

MODULES = [
    ("appui", "Interfaz nativa AppUI (necesaria)", True),
    ("network", "Red nativa de PythonIDE", False),
    ("keychain", "Llavero de iOS para secretos", False),
    ("shortcuts", "Atajos y apertura de URLs", False),
    ("qrcode", "Generar códigos QR", False),
    ("vision_helper", "Leer códigos QR con la cámara", False),
    ("cryptography", "Criptografía auditada (Ed25519, ChaCha20)", False),
    ("ssl", "TLS de Python", True),
    ("hashlib", "Hashes y scrypt", True),
    ("fcntl", "Bloqueo de archivos", False),
]

SOCIAL_FEATURES = ["login", "mfa", "session_persist", "video", "upload", "messages", "fullscreen",
                   "notifications", "webrtc_calls"]
FEATURE_LABELS = {
    "login": "Inicio de sesión", "mfa": "Verificación en dos pasos", "session_persist": "Sesión conservada",
    "video": "Vídeo / Reels / Shorts", "upload": "Subir fotos o vídeos", "messages": "Mensajes",
    "fullscreen": "Pantalla completa", "notifications": "Notificaciones web", "webrtc_calls": "Llamadas (WebRTC)",
}


def _check(cid, group, label, status, detail=""):
    return {"id": cid, "group": group, "label": label, "status": status, "detail": redact.redact(str(detail))[:400]}


def environment():
    env = {k: v for k, v in os.environ.items() if k.startswith("PYTHONIDE_") and "TOKEN" not in k and "TICKET" not in k}
    return {"python": sys.version.split()[0], "implementation": platform.python_implementation(),
            "platform": sys.platform, "machine": platform.machine(), "pythonide_env": env,
            "freemediabros": ver.APP_VERSION, "root": paths.root(), "code": paths.code_dir()}


def module_checks():
    out = []
    for name, label, required in MODULES:
        try:
            mod = importlib.import_module(name)
            detail = getattr(mod, "__version__", "") or "disponible"
            out.append(_check("mod_" + name, "Entorno", label, "ok", detail))
        except Exception as exc:
            out.append(_check("mod_" + name, "Entorno", label, "fail" if required else "warn",
                              "no disponible (%s)" % exc.__class__.__name__))
    return out


def appui_checks():
    try:
        import appui
    except Exception:
        return [_check("webview", "Motor web", "appui.WebView", "fail", "AppUI no está disponible")]
    has = hasattr(appui, "WebView")
    out = [_check("webview", "Motor web", "Componente WebView (WKWebView)", "ok" if has else "fail",
                  "presente" if has else "ausente")]
    try:
        feats = appui.runtime_features()
        keys = sorted(feats)[:30] if isinstance(feats, dict) else []
        out.append(_check("appui_features", "Motor web", "Funciones de AppUI", "info", ", ".join(keys)))
    except Exception as exc:
        out.append(_check("appui_features", "Motor web", "Funciones de AppUI", "info", "no se pudo consultar: %s" % exc))
    out.append(_check("webview_media", "Motor web", "Vídeo en línea, pantalla completa y cámara en páginas",
                      "pending", "Usa la Prueba guiada del Social Hub para confirmarlo en este iPad."))
    out.append(_check("keyboard_shortcuts", "Motor web", "Atajos de teclado del navegador", "info",
                      "AppUI no documenta atajos de teclado propios; el teclado físico funciona en campos de texto."))
    return out


def storage_checks():
    out = []
    probe = paths.data("state", ".write-test")
    try:
        atomic_write_json(probe, {"ok": True, "ts": time.time()}, keep_backup=False)
        with open(probe, "r", encoding="utf-8") as fh:
            ok = json.load(fh)["ok"]
        os.unlink(probe)
        out.append(_check("storage_rw", "Almacenamiento", "Escritura atómica en data/", "ok" if ok else "fail"))
    except Exception as exc:
        out.append(_check("storage_rw", "Almacenamiento", "Escritura atómica en data/", "fail", exc))
    store = secret_store.get_store()
    out.append(_check("secrets", "Seguridad", "Almacén de secretos", "ok" if store.protected else "warn",
                      store.backend + ("" if store.protected else " — los secretos no están protegidos por el llavero")))
    from ..recovery.backup import check_data

    problems = check_data()
    out.append(_check("data_json", "Almacenamiento", "Archivos de datos válidos", "ok" if not problems else "fail",
                      "todos correctos" if not problems else "; ".join(p["file"] for p in problems[:5])))
    try:
        st = os.statvfs(paths.root())
        free_mb = st.f_bavail * st.f_frsize // (1024 * 1024)
        out.append(_check("disk", "Almacenamiento", "Espacio libre", "ok" if free_mb > 200 else "warn", "%d MB" % free_mb))
    except Exception:
        pass
    return out


def trust_checks():
    fps = trust.fingerprints()
    return [_check("trust", "Seguridad", "Clave de confianza de Freemediabros Admin", "ok" if fps else "fail",
                   ", ".join("%s (%s)" % (f["key_id"], f["fingerprint"]) for f in fps) or "sin configurar")]


def network_checks(settings, quick=False):
    from ..connect import netcheck

    out = []
    info = netcheck.connection_info()
    out.append(_check("net_type", "Conectividad", "Tipo de conexión", "info",
                      "%s%s" % (info.get("type"), " (datos limitados)" if info.get("constrained") else "")))
    ips = netcheck.resolve("www.cloudflare.com")
    out.append(_check("dns", "Conectividad", "Resolución DNS", "ok" if ips else "fail", ", ".join(ips[:3]) or "sin respuesta"))
    if quick:
        return out
    trace = netcheck.python_public_ip()
    out.append(_check("ip_python", "Conectividad", "IP pública (ruta Python)", "ok" if trace.get("ip") else "warn",
                      ("%s · %s · vía %s" % (trace.get("ip"), trace.get("loc"), trace.get("via"))) if trace.get("ip") else "no disponible"))
    resolver = netcheck.resolver_egress_ip()
    out.append(_check("dns_resolver", "Conectividad", "Servidor DNS visto desde Internet (ruta Python)", "info",
                      resolver or "no disponible"))
    for base in settings.gateway_bases():
        from ..net import http

        try:
            resp = http.get(http.join(base, "manifests/revocations.json"), timeout=10)
            out.append(_check("gw_" + str(abs(hash(base)) % 10000), "Freemediabros Gateway", base,
                              "ok" if resp.ok else "warn", "HTTP %s" % resp.status))
        except Exception as exc:
            out.append(_check("gw_" + str(abs(hash(base)) % 10000), "Freemediabros Gateway", base, "fail", exc))
    if not settings.gateway_bases():
        out.append(_check("gw_none", "Freemediabros Gateway", "Gateway configurado", "warn", "ninguno"))
    return out


def run_all(ctx, quick=False):
    results = []
    results += module_checks()
    results += appui_checks()
    results += storage_checks()
    results += trust_checks()
    try:
        lic = ctx.licenses.summary_for_diagnostics()
        results.append(_check("license", "Licencia", "Estado de licencia",
                              "ok" if lic["state"] in ("active",) else ("warn" if lic["state"] == "grace" else "fail"),
                              "%s · última comprobación %s" % (lic["label"], lic.get("last_online_check") or "nunca")))
    except Exception as exc:
        results.append(_check("license", "Licencia", "Estado de licencia", "fail", exc))
    try:
        up = ctx.updates.status()
        results.append(_check("updates", "Freemediabros Update Center", "Versión en uso",
                              "warn" if up["running_retired"] or up["below_minimum"] else "ok",
                              "v%s · canal %s · última comprobación %s" % (up["running"], up["channel"], up["last_check"] or "nunca")))
        integ = ctx.updates.integrity_report()
        status = "ok" if integ.get("ok") else ("info" if integ.get("ok") is None else "fail")
        results.append(_check("integrity", "Freemediabros Update Center", "Integridad de archivos", status,
                              integ.get("detail") or "%s archivos · cambiados: %s · faltan: %s" % (
                                  integ.get("checked"), len(integ.get("changed", [])), len(integ.get("missing", [])))))
        results.append(_check("rollback", "Freemediabros Recovery", "Capacidad de restauración",
                              "ok" if (up["launcher"].get("previous") or up["factory"]) else "warn",
                              "versión anterior: %s · fábrica: %s" % (up["launcher"].get("previous") or "—", up["factory"] or "—")))
    except Exception as exc:
        results.append(_check("updates", "Freemediabros Update Center", "Estado", "fail", exc))
    try:
        st = ctx.connect.status_line()
        results.append(_check("connect", "Freemediabros Connect", "Conexión privada", "info",
                              "%s · %s%s" % (st["mode"], st["label"], (" · IP " + st["ip"]) if st.get("ip") else "")))
        from ..connect.clients import clients_for

        for p in ctx.connect.profiles.all():
            supported = bool(clients_for(p["protocol"]))
            results.append(_check("profile_" + p["id"], "Freemediabros Connect", "Perfil «%s»" % p["name"],
                                  "ok" if supported else "warn",
                                  "%s/%s · app: %s" % (p["protocol"], p["transport"], p.get("client") or "—")))
    except Exception as exc:
        results.append(_check("connect", "Freemediabros Connect", "Estado", "fail", exc))
    results += network_checks(ctx.settings, quick=quick)
    errors = log.recent(10, level="error")
    results.append(_check("errors", "Registros", "Errores recientes", "ok" if not errors else "warn",
                          "; ".join("%s %s" % (e.get("ts", "")[:16], e.get("msg", "")) for e in errors[-3:]) or "ninguno"))
    return results


def export_report(ctx, results):
    report = {"product": "Freemediabros Diagnostics", "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "environment": environment(), "checks": results,
              "manual_checks": ManualChecks().all(), "recent_log": log.recent(40)}
    report = redact.redact_obj(report)
    folder = paths.ensure_dir(paths.data("reports"))
    path = os.path.join(folder, "Freemediabros-diagnostico-%s.json" % time.strftime("%Y%m%d-%H%M%S"))
    atomic_write_json(path, report, keep_backup=False)
    lines = ["Freemediabros Diagnostics — %s" % report["generated"], ""]
    for r in results:
        lines.append("[%s] %s · %s: %s" % (r["status"].upper(), r["group"], r["label"], r["detail"]))
    txt = path[:-5] + ".txt"
    with open(txt, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return path, txt


class ManualChecks:
    """Results of the guided Social Hub test the user performs on the iPad."""

    def __init__(self):
        self.store = JsonStore(paths.data("state", "manual_checks.json"), lambda: {"results": {}}, version=1,
                               on_event=log.store_event_hook)

    def all(self):
        return self.store.load()["results"]

    def set(self, platform_id, feature, value):
        if feature not in SOCIAL_FEATURES or value not in ("ok", "fail", "untested"):
            raise ValueError("invalid manual check")

        def apply(doc):
            doc["results"].setdefault(platform_id, {})[feature] = {
                "value": value, "ts": time.strftime("%Y-%m-%d")}
        self.store.update(apply)
