"""Freemediabros Core — file storage without databases.

* Atomic writes: temp file + fsync + os.replace, previous version kept as ``.bak``.
* Locking: ``fcntl.flock`` when available, otherwise an exclusive lock file.
* Corruption recovery: unreadable files are quarantined and the ``.bak`` copy
  (or the defaults) is restored; the event is logged.
* Versioning and migrations: every document carries ``schema_version``.
* Validation: a small JSON-Schema subset (see ``schema.py``).
"""

import contextlib
import copy
import json
import os
import tempfile
import time

from . import schema as _schema

try:
    import fcntl  # noqa: F401
    _HAVE_FCNTL = True
except Exception:  # pragma: no cover
    _HAVE_FCNTL = False


class StoreError(Exception):
    pass


def atomic_write_bytes(path: str, data: bytes, keep_backup: bool = True):
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=folder)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if keep_backup and os.path.exists(path):
            bak = path + ".bak"
            try:
                with open(path, "rb") as src:
                    current = src.read()
                # only keep a backup of content that is itself valid JSON (or non-JSON files)
                if not path.endswith(".json") or _is_json(current):
                    with open(bak + ".tmp", "wb") as fh:
                        fh.write(current)
                        fh.flush()
                        os.fsync(fh.fileno())
                    os.replace(bak + ".tmp", bak)
            except OSError:
                pass
        os.replace(tmp, path)
        _fsync_dir(folder)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def atomic_write_json(path: str, obj, keep_backup: bool = True):
    data = json.dumps(obj, ensure_ascii=False, indent=1, sort_keys=False).encode("utf-8")
    atomic_write_bytes(path, data, keep_backup)


def _is_json(raw: bytes) -> bool:
    try:
        json.loads(raw.decode("utf-8"))
        return True
    except Exception:
        return False


def _fsync_dir(folder):
    if not hasattr(os, "O_DIRECTORY"):
        return
    try:
        fd = os.open(folder, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


@contextlib.contextmanager
def file_lock(path: str, timeout: float = 10.0):
    """Inter-process lock tied to ``path + '.lock'``."""
    lock_path = path + ".lock"
    os.makedirs(os.path.dirname(os.path.abspath(lock_path)), exist_ok=True)
    if _HAVE_FCNTL:
        import fcntl

        fh = open(lock_path, "a+")
        deadline = time.time() + timeout
        while True:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.time() > deadline:
                    fh.close()
                    raise StoreError("could not lock %s" % os.path.basename(path))
                time.sleep(0.05)
        try:
            yield
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            fh.close()
    else:  # pragma: no cover
        deadline = time.time() + timeout
        while True:
            try:
                fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.close(fd)
                break
            except FileExistsError:
                with contextlib.suppress(OSError):
                    if time.time() - os.path.getmtime(lock_path) > 60:
                        os.unlink(lock_path)
                        continue
                if time.time() > deadline:
                    raise StoreError("could not lock %s" % os.path.basename(path))
                time.sleep(0.05)
        try:
            yield
        finally:
            with contextlib.suppress(OSError):
                os.unlink(lock_path)


class JsonStore:
    """One JSON document on disk with schema, migrations and recovery."""

    def __init__(self, path, default_factory, schema=None, version=1, migrations=None, on_event=None):
        self.path = path
        self.default_factory = default_factory
        self.schema = schema
        self.version = version
        self.migrations = migrations or {}  # {from_version: fn(doc) -> doc}
        self.on_event = on_event or (lambda kind, detail: None)

    # -- reading
    def _read_file(self, path):
        with open(path, "rb") as fh:
            return json.loads(fh.read().decode("utf-8"))

    def _valid(self, doc):
        if not isinstance(doc, dict):
            return ["document is not an object"]
        if self.schema is None:
            return []
        return _schema.validate(doc, self.schema)

    def load(self):
        doc = None
        if os.path.exists(self.path):
            try:
                doc = self._read_file(self.path)
                doc = self._migrate(doc)
                problems = self._valid(doc)
                if problems:
                    raise StoreError("; ".join(problems[:3]))
            except Exception as exc:
                self._quarantine(exc)
                doc = None
                bak = self.path + ".bak"
                if os.path.exists(bak):
                    try:
                        candidate = self._migrate(self._read_file(bak))
                        if not self._valid(candidate):
                            doc = candidate
                            atomic_write_json(self.path, doc, keep_backup=False)
                            self.on_event("restored_backup", os.path.basename(self.path))
                    except Exception:
                        doc = None
        if doc is None:
            doc = self.default_factory()
            doc.setdefault("schema_version", self.version)
        return doc

    def _quarantine(self, exc):
        stamp = time.strftime("%Y%m%d-%H%M%S")
        target = "%s.corrupt-%s" % (self.path, stamp)
        with contextlib.suppress(OSError):
            os.replace(self.path, target)
        self.on_event("corrupt_file", "%s: %s" % (os.path.basename(self.path), str(exc)[:200]))

    def _migrate(self, doc):
        if not isinstance(doc, dict):
            raise StoreError("document is not an object")
        current = int(doc.get("schema_version", 1))
        if current > self.version:
            raise StoreError("document is newer (v%s) than this version supports (v%s)" % (current, self.version))
        while current < self.version:
            fn = self.migrations.get(current)
            if fn is None:
                raise StoreError("no migration from v%s" % current)
            doc = fn(copy.deepcopy(doc))
            current += 1
            doc["schema_version"] = current
        return doc

    # -- writing
    def save(self, doc):
        doc = dict(doc)
        doc["schema_version"] = self.version
        problems = self._valid(doc)
        if problems:
            raise StoreError("refusing to save invalid data: " + "; ".join(problems[:3]))
        with file_lock(self.path):
            atomic_write_json(self.path, doc)
        return doc

    def update(self, fn):
        """Locked read-modify-write. ``fn`` mutates and/or returns the document."""
        with file_lock(self.path):
            doc = self.load()
            result = fn(doc)
            if isinstance(result, dict):
                doc = result
            doc["schema_version"] = self.version
            problems = self._valid(doc)
            if problems:
                raise StoreError("refusing to save invalid data: " + "; ".join(problems[:3]))
            atomic_write_json(self.path, doc)
            return doc

    def check(self):
        """Integrity check without side effects: returns (ok, message)."""
        if not os.path.exists(self.path):
            return True, "not created yet"
        try:
            doc = self._migrate(self._read_file(self.path))
        except Exception as exc:
            return False, str(exc)[:200]
        problems = self._valid(doc)
        return (not problems), ("ok" if not problems else "; ".join(problems[:3]))


class JsonlLog:
    """Append-only JSON Lines file with size-based rotation."""

    def __init__(self, path, max_bytes=512 * 1024, keep=3):
        self.path = path
        self.max_bytes = max_bytes
        self.keep = keep

    def append(self, record: dict):
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        line = (json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
        with file_lock(self.path):
            self._rotate_if_needed()
            with open(self.path, "ab+") as fh:
                fh.seek(0, os.SEEK_END)
                if fh.tell() > 0:
                    fh.seek(-1, os.SEEK_END)
                    if fh.read(1) != b"\n":
                        line = b"\n" + line  # close a line torn by a crash
                fh.seek(0, os.SEEK_END)
                fh.write(line)
                fh.flush()
                with contextlib.suppress(OSError):
                    os.fsync(fh.fileno())

    def _rotate_if_needed(self):
        try:
            if os.path.getsize(self.path) < self.max_bytes:
                return
        except OSError:
            return
        for i in range(self.keep - 1, 0, -1):
            src = "%s.%d" % (self.path, i)
            if os.path.exists(src):
                os.replace(src, "%s.%d" % (self.path, i + 1))
        os.replace(self.path, self.path + ".1")

    def tail(self, limit=100):
        if not os.path.exists(self.path):
            return []
        out = []
        with open(self.path, "rb") as fh:
            for raw in fh.read().splitlines()[-(limit + 5):]:
                try:
                    out.append(json.loads(raw.decode("utf-8")))
                except Exception:
                    continue  # skip a torn line
        return out[-limit:]
