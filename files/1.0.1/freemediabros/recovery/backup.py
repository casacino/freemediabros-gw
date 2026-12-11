"""Freemediabros Recovery — backups, selective restore and repair.

Backups are ZIP files in ``backups/`` with a ``backup.json`` index of SHA-256
hashes. They never contain Keychain secrets unless the user creates a
passphrase-protected backup (sealed with scrypt + ChaCha20-Poly1305).
Freemediabros Admin backups are separate (see Freemediabros Admin).
"""

import hashlib
import io
import json
import os
import time
import zipfile

from ..core import log, paths
from ..core.version import APP_VERSION
from ..security import formats
from ..storage import secrets as secret_store
from ..storage.jsonstore import atomic_write_bytes

PARTS = {
    "preferences": ["preferences/settings.json", "preferences/sites.json"],
    "social_hub": ["preferences/social_hub.json"],
    "bookmarks": ["bookmarks/bookmarks.json"],
    "sessions": ["sessions/tabs.json"],
    "history": ["sessions/history.json"],
    "profiles": ["profiles/profiles.json"],
    "licenses": ["licenses/license.json", "licenses/install.json"],
    "connect_state": ["state/connect.json"],
}
PART_LABELS = {
    "preferences": "Preferencias", "social_hub": "Social Hub", "bookmarks": "Marcadores",
    "sessions": "Pestañas abiertas", "history": "Historial", "profiles": "Perfiles de conexión",
    "licenses": "Licencia", "connect_state": "Estado de Connect",
}
MAX_BACKUPS = 15


class RecoveryError(Exception):
    pass


def _stamp():
    return time.strftime("%Y%m%d-%H%M%S")


def _collect(parts):
    files = {}
    for part in parts:
        for rel in PARTS[part]:
            full = paths.data(*rel.split("/"))
            if os.path.exists(full):
                with open(full, "rb") as fh:
                    files["data/" + rel] = fh.read()
    return files


def _profile_secrets():
    out = {}
    try:
        with open(paths.data("profiles", "profiles.json"), "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        store = secret_store.get_store()
        for p in doc.get("profiles", []):
            for ref in (p.get("secrets") or {}).values():
                if secret_store.is_ref(ref):
                    value = store.get(ref["$secret"])
                    if value is not None:
                        out[ref["$secret"]] = value
    except Exception:
        pass
    return out


def create_backup(reason="manual", parts=None, passphrase=None):
    parts = list(parts or PARTS)
    for p in parts:
        if p not in PARTS:
            raise RecoveryError("unknown part %s" % p)
    files = _collect(parts)
    index = {"format": "freemediabros-backup/1", "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
             "reason": reason, "app_version": APP_VERSION, "parts": parts,
             "files": {k: hashlib.sha256(v).hexdigest() for k, v in files.items()},
             "contains_secrets": bool(passphrase)}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("backup.json", json.dumps(index, indent=1))
        for name, data in files.items():
            zf.writestr(name, data)
        if passphrase and "profiles" in parts:
            zf.writestr("secrets.json", json.dumps(_profile_secrets()))
    raw = buf.getvalue()
    folder = paths.backups_dir()
    safe_reason = "".join(c for c in reason if c.isalnum() or c in "-_.")[:40] or "backup"
    if passphrase:
        sealed = formats.seal_with_passphrase(passphrase, raw)
        path = os.path.join(folder, "Freemediabros-backup-%s-%s.fmbbackup" % (_stamp(), safe_reason))
        atomic_write_bytes(path, json.dumps(sealed).encode("utf-8"), keep_backup=False)
    else:
        path = os.path.join(folder, "Freemediabros-backup-%s-%s.zip" % (_stamp(), safe_reason))
        atomic_write_bytes(path, raw, keep_backup=False)
    _prune()
    log.info("recovery", "backup created", reason=safe_reason, encrypted=bool(passphrase))
    return path


def _prune():
    items = list_backups()
    auto = [b for b in items if b["reason"].startswith(("pre-update", "pre-restore", "auto"))]
    for b in auto[MAX_BACKUPS:]:
        try:
            os.unlink(b["path"])
        except OSError:
            pass


def list_backups():
    folder = paths.backups_dir()
    out = []
    for name in sorted(os.listdir(folder), reverse=True):
        if not name.startswith("Freemediabros-backup-"):
            continue
        full = os.path.join(folder, name)
        stem = name[:-len(".fmbbackup")] if name.endswith(".fmbbackup") else name[:-len(".zip")]
        pieces = stem.split("-", 4)
        out.append({"name": name, "path": full, "encrypted": name.endswith(".fmbbackup"),
                    "size": os.path.getsize(full), "reason": pieces[4] if len(pieces) > 4 else "",
                    "created": "%s-%s" % (pieces[2], pieces[3]) if len(pieces) > 3 else ""})
    return out


def _open(path, passphrase=None):
    if not paths.is_inside(paths.backups_dir(), path) and not os.path.isfile(path):
        raise RecoveryError("backup not found")
    with open(path, "rb") as fh:
        raw = fh.read()
    if path.endswith(".fmbbackup"):
        if not passphrase:
            raise RecoveryError("Esta copia está cifrada: escribe la contraseña.")
        try:
            raw = formats.open_with_passphrase(passphrase, json.loads(raw.decode("utf-8")))
        except formats.FormatError as exc:
            raise RecoveryError("Contraseña incorrecta o copia dañada.") from exc
    zf = zipfile.ZipFile(io.BytesIO(raw))
    index = json.loads(zf.read("backup.json"))
    if index.get("format") != "freemediabros-backup/1":
        raise RecoveryError("no es una copia de Freemediabros")
    for name, digest in index["files"].items():
        if not name.startswith("data/") or ".." in name.split("/"):
            raise RecoveryError("ruta no permitida en la copia")
        if hashlib.sha256(zf.read(name)).hexdigest() != digest:
            raise RecoveryError("la copia está dañada (%s)" % name)
    return zf, index


def inspect(path, passphrase=None):
    zf, index = _open(path, passphrase)
    return {"parts": index["parts"], "created": index["created"], "reason": index["reason"],
            "app_version": index.get("app_version"), "contains_secrets": index.get("contains_secrets")}


def restore(path, parts=None, passphrase=None):
    zf, index = _open(path, passphrase)
    parts = [p for p in (parts or index["parts"]) if p in index["parts"]]
    if not parts:
        raise RecoveryError("nada que restaurar")
    create_backup(reason="pre-restore", parts=parts)
    restored = []
    for part in parts:
        for rel in PARTS[part]:
            name = "data/" + rel
            if name in index["files"]:
                target = paths.data(*rel.split("/"))
                atomic_write_bytes(target, zf.read(name))
                restored.append(rel)
    if "profiles" in parts and index.get("contains_secrets") and "secrets.json" in zf.namelist():
        store = secret_store.get_store()
        for name, value in json.loads(zf.read("secrets.json")).items():
            if name.startswith("profile:"):
                store.set(name, value)
    log.info("recovery", "restored", parts=",".join(parts))
    return restored


def check_data():
    """Validate every JSON file under data/. Returns list of problems."""
    problems = []
    root = paths.data()
    if not os.path.isdir(root):
        return problems
    for base, _dirs, files in os.walk(root):
        for name in files:
            if not name.endswith(".json"):
                continue
            full = os.path.join(base, name)
            try:
                with open(full, "r", encoding="utf-8") as fh:
                    json.load(fh)
            except Exception as exc:
                problems.append({"file": os.path.relpath(full, root), "error": str(exc)[:120],
                                 "has_backup": os.path.exists(full + ".bak")})
    return problems


def repair_data():
    """Restore each damaged JSON file from its .bak copy (or quarantine it)."""
    fixed = []
    for p in check_data():
        full = paths.data(*p["file"].split(os.sep))
        bak = full + ".bak"
        target = "%s.corrupt-%s" % (full, _stamp())
        os.replace(full, target)
        if os.path.exists(bak):
            try:
                with open(bak, "r", encoding="utf-8") as fh:
                    json.load(fh)
                with open(bak, "rb") as fh:
                    atomic_write_bytes(full, fh.read(), keep_backup=False)
                fixed.append({"file": p["file"], "action": "restaurado desde copia"})
                continue
            except Exception:
                pass
        fixed.append({"file": p["file"], "action": "apartado; se usarán valores por defecto"})
    return fixed


def reset_preferences():
    """Factory settings without touching bookmarks, profiles or the license."""
    create_backup(reason="pre-reset", parts=["preferences", "social_hub"])
    for rel in PARTS["preferences"] + PARTS["social_hub"]:
        full = paths.data(*rel.split("/"))
        if os.path.exists(full):
            os.replace(full, full + ".reset-%s" % _stamp())
    return True


def set_safe_mode(enabled):
    from ..updater.center import LauncherState

    LauncherState().store.update(lambda d: d.__setitem__("safe_mode", bool(enabled)))
