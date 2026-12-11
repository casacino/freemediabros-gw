"""Freemediabros Core — filesystem layout.

Layout of an installation (the folder imported into PythonIDE)::

    Freemediabros/
      main.py, launcher.py, recovery.py   ← Freemediabros Launcher (never auto-updated)
      trust/trust.json                    ← public keys (never touched by updates)
      distribution.json                   ← gateway / channel written by Freemediabros Admin
      app/                                ← factory copy of the updatable code
      versions/<x.y.z>/                   ← versions installed by Freemediabros Update Center
      data/                               ← user data, never touched by updates
      backups/                            ← Freemediabros Recovery archives
"""

import os

_ROOT = None
_CODE = None


def configure(root: str, code_dir: str = None):
    """Called by Freemediabros Launcher before anything else."""
    global _ROOT, _CODE
    _ROOT = os.path.abspath(root)
    _CODE = os.path.abspath(code_dir) if code_dir else os.path.join(_ROOT, "app")
    for sub in ("data", "backups"):
        os.makedirs(os.path.join(_ROOT, sub), exist_ok=True)


def _guess_root():
    here = os.path.dirname(os.path.abspath(__file__))           # .../freemediabros/core
    code = os.path.dirname(os.path.dirname(here))                # .../app  or .../versions/x
    parent = os.path.dirname(code)
    if os.path.basename(parent) == "versions":
        return os.path.dirname(parent), code
    return parent, code


def root() -> str:
    if _ROOT is None:
        configure(*_guess_root())
    return _ROOT


def code_dir() -> str:
    root()
    return _CODE


def data(*parts) -> str:
    path = os.path.join(root(), "data", *parts)
    return path


def ensure_dir(path: str) -> str:
    os.makedirs(path, exist_ok=True)
    return path


def config_file(name: str) -> str:
    """Read-only defaults shipped with the running code version."""
    return os.path.join(code_dir(), "config", name)


def asset(*parts) -> str:
    return os.path.join(code_dir(), "assets", *parts)


def trust_file() -> str:
    return os.path.join(root(), "trust", "trust.json")


def distribution_file() -> str:
    return os.path.join(root(), "distribution.json")


def versions_dir() -> str:
    return os.path.join(root(), "versions")


def backups_dir() -> str:
    return ensure_dir(os.path.join(root(), "backups"))


def is_inside(base: str, candidate: str) -> bool:
    """Path-traversal guard: True only if candidate resolves inside base."""
    base_real = os.path.realpath(base)
    cand_real = os.path.realpath(candidate)
    return cand_real == base_real or cand_real.startswith(base_real + os.sep)
