"""Freemediabros Core — HTTPS client used by Python code (not by the web engine).

Order of preference:
1. PythonIDE's documented ``network`` module (native URLSession, system TLS trust).
2. ``urllib`` with certificate verification (certifi bundle when available).

TLS verification is never disabled.
"""

import json
import ssl
import time
import urllib.error
import urllib.request

from ..core.version import APP_VERSION

USER_AGENT = "Freemediabros/%s (+updates; no-telemetry)" % APP_VERSION
MAX_BYTES = 64 * 1024 * 1024


class HttpError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class Response:
    def __init__(self, status, body, headers=None, via="urllib"):
        self.status = int(status or 0)
        self.body = body if isinstance(body, (bytes, bytearray)) else (body or "").encode("utf-8")
        self.headers = headers or {}
        self.via = via

    @property
    def ok(self):
        return 200 <= self.status < 300

    @property
    def text(self):
        return self.body.decode("utf-8", errors="replace")

    def json(self):
        return json.loads(self.text)


def _ssl_context():
    ctx = ssl.create_default_context()
    try:
        import certifi

        ctx.load_verify_locations(certifi.where())
    except Exception:
        pass
    return ctx


def _native():
    try:
        import network  # PythonIDE module

        if hasattr(network, "request"):
            return network
    except Exception:
        pass
    return None


def request(method, url, body=None, headers=None, timeout=20.0, prefer_native=True):
    if not url.lower().startswith("https://") and not url.lower().startswith("http://127.0.0.1"):
        raise HttpError("only HTTPS is allowed")
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json, */*"}
    hdrs.update(headers or {})
    data = body
    if isinstance(body, (dict, list)):
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    net = _native() if prefer_native else None
    if net is not None:
        try:
            resp = net.request(method, url, headers=hdrs, body=data, timeout=timeout, follow_redirects=True)
            raw = resp.body
            if isinstance(raw, str):
                raw = raw.encode("utf-8")
            return Response(resp.status, raw or b"", getattr(resp, "headers", {}) or {}, via="pythonide-network")
        except Exception as exc:  # fall back to urllib
            last = exc
        else:  # pragma: no cover
            last = None
    else:
        last = None
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context()) as resp:
            raw = resp.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise HttpError("response too large")
            return Response(resp.status, raw, dict(resp.headers), via="urllib")
    except urllib.error.HTTPError as exc:
        return Response(exc.code, exc.read(1024 * 1024) if exc.fp else b"", dict(exc.headers or {}), via="urllib")
    except (urllib.error.URLError, OSError, ssl.SSLError) as exc:
        detail = str(getattr(exc, "reason", exc))
        if last is not None:
            detail = "%s | native: %s" % (detail, last)
        raise HttpError("network error: %s" % detail[:300])


def get(url, **kw):
    return request("GET", url, **kw)


def post_json(url, payload, **kw):
    return request("POST", url, body=payload, **kw)


def fresh(url):
    """Ask for the newest copy of a small signed document.

    Static hosts such as GitHub Pages and the iPad's own URL cache keep copies for
    about ten minutes; without this, a version just published would not be seen.
    The query is ignored by the server; integrity comes from the signature.
    """
    return url + ("&" if "?" in url else "?") + "fmb=%d" % (int(time.time()) // 60)


def get_json(url, fresh_copy=True, **kw):
    if fresh_copy:
        url = fresh(url)
        headers = dict(kw.pop("headers", None) or {})
        headers.setdefault("Cache-Control", "no-cache")
        kw["headers"] = headers
    resp = get(url, **kw)
    if not resp.ok:
        raise HttpError("HTTP %s" % resp.status, resp.status)
    try:
        return resp.json()
    except ValueError as exc:
        raise HttpError("invalid JSON response") from exc


def join(base, path):
    return base.rstrip("/") + "/" + path.lstrip("/")
