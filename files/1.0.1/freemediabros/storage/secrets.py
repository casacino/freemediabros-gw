"""Freemediabros Security — secret storage.

Secrets (VPN private keys, proxy passwords, OpenVPN key material) never go into
the JSON files. They are stored in the iOS Keychain through PythonIDE's
documented ``keychain`` module. Profiles only keep a reference such as
``{"$secret": "profile:<id>:private_key"}``.

When the Keychain is not available (development on a computer, tests), an
in-memory or file backend is used and Freemediabros Diagnostics reports it as
"not protected".
"""

import json
import os
import threading

SERVICE = "freemediabros"


class SecretStore:
    backend = "none"
    protected = False

    def get(self, name):
        raise NotImplementedError

    def set(self, name, value):
        raise NotImplementedError

    def delete(self, name):
        raise NotImplementedError

    def names(self):
        raise NotImplementedError


class KeychainSecretStore(SecretStore):
    backend = "ios-keychain"
    protected = True

    def __init__(self, keychain_module):
        self._kc = keychain_module

    def get(self, name):
        return self._kc.get_password(SERVICE, name)

    def set(self, name, value):
        if value is None or value == "":
            return self.delete(name)
        return bool(self._kc.set_password(SERVICE, name, value))

    def delete(self, name):
        return bool(self._kc.delete_password(SERVICE, name))

    def names(self):
        try:
            return [acct for svc, acct in self._kc.get_services() if svc == SERVICE]
        except Exception:
            return []


class MemorySecretStore(SecretStore):
    backend = "memory"
    protected = False

    def __init__(self):
        self._data = {}
        self._lock = threading.Lock()

    def get(self, name):
        return self._data.get(name)

    def set(self, name, value):
        with self._lock:
            if value is None or value == "":
                self._data.pop(name, None)
            else:
                self._data[name] = value
        return True

    def delete(self, name):
        with self._lock:
            return self._data.pop(name, None) is not None

    def names(self):
        return list(self._data)


class FileSecretStore(MemorySecretStore):
    """Development-only fallback (plain file with 0600 permissions)."""

    backend = "file-unprotected"
    protected = False

    def __init__(self, path):
        super().__init__()
        self.path = path
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    self._data = json.load(fh)
            except Exception:
                self._data = {}

    def _flush(self):
        from .jsonstore import atomic_write_json

        atomic_write_json(self.path, self._data, keep_backup=False)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def set(self, name, value):
        super().set(name, value)
        self._flush()
        return True

    def delete(self, name):
        ok = super().delete(name)
        self._flush()
        return ok


_STORE = None


def get_store(dev_path=None):
    """Return the best available store (Keychain on the iPad)."""
    global _STORE
    if _STORE is not None:
        return _STORE
    try:
        import keychain  # PythonIDE module (iOS Keychain)

        if hasattr(keychain, "get_password") and hasattr(keychain, "set_password"):
            _STORE = KeychainSecretStore(keychain)
            return _STORE
    except Exception:
        pass
    _STORE = FileSecretStore(dev_path) if dev_path else MemorySecretStore()
    return _STORE


def set_store(store):
    """Used by tests and by Freemediabros Recovery."""
    global _STORE
    _STORE = store


def secret_ref(name):
    return {"$secret": name}


def is_ref(value):
    return isinstance(value, dict) and set(value) == {"$secret"}
