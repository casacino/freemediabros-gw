"""Freemediabros Core — product identity and semantic versioning."""

import re

PRODUCT = "Freemediabros"
TECH_ID = "freemediabros"
APP_VERSION = "1.0.1"
LAUNCHER_API = 1  # bumped only when launcher <-> app contract changes

_SEMVER = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?$")


def parse(version: str):
    m = _SEMVER.match(str(version or "").strip())
    if not m:
        raise ValueError("invalid version: %r" % version)
    major, minor, patch, pre = m.groups()
    pre_key = ()
    if pre:
        parts = []
        for item in pre.split("."):
            parts.append((0, int(item), "") if item.isdigit() else (1, 0, item))
        pre_key = tuple(parts)
    return int(major), int(minor), int(patch), pre_key


def key(version: str):
    major, minor, patch, pre = parse(version)
    # a release (no pre-release) sorts after its pre-releases
    return (major, minor, patch, 0 if pre else 1, pre)


def compare(a: str, b: str) -> int:
    ka, kb = key(a), key(b)
    return (ka > kb) - (ka < kb)


def is_valid(version: str) -> bool:
    try:
        parse(version)
        return True
    except ValueError:
        return False


def display(version: str = APP_VERSION) -> str:
    return "%s v%s" % (PRODUCT, version)
