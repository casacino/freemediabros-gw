"""Freemediabros Security — strict URL handling for the address bar and imports."""

import ipaddress
import re
import unicodedata
from urllib.parse import quote, urlsplit, urlunsplit

WEB_SCHEMES = ("https", "http")
BLOCKED_SCHEMES = ("javascript", "data", "file", "vbscript", "blob", "about", "chrome", "webkit")
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$", re.I)
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


class UrlError(ValueError):
    pass


def _idna(host: str) -> str:
    try:
        return host.encode("idna").decode("ascii")
    except Exception as exc:
        raise UrlError("invalid host") from exc


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def valid_host(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    if is_ip(host):
        return True
    try:
        ascii_host = _idna(host.rstrip("."))
    except UrlError:
        return False
    labels = ascii_host.split(".")
    return all(_LABEL.match(lbl) for lbl in labels) and len(labels) >= 1


def normalize_web_url(raw: str, allow_http: bool = True) -> str:
    """Validate and normalise a web URL. Raises UrlError."""
    text = unicodedata.normalize("NFKC", (raw or "").strip())
    if not text or _CTRL.search(text):
        raise UrlError("empty or invalid URL")
    parts = urlsplit(text)
    scheme = parts.scheme.lower()
    if scheme in BLOCKED_SCHEMES:
        raise UrlError("scheme not allowed")
    if scheme not in WEB_SCHEMES:
        raise UrlError("only https:// and http:// pages can be opened")
    if scheme == "http" and not allow_http:
        raise UrlError("insecure http is disabled")
    host = parts.hostname or ""
    if not valid_host(host):
        raise UrlError("invalid host")
    if parts.username or parts.password:
        raise UrlError("URLs with embedded credentials are blocked")
    netloc = _idna(host) if not is_ip(host) else (("[%s]" % host) if ":" in host else host)
    if parts.port:
        netloc += ":%d" % parts.port
    path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
    return urlunsplit((scheme, netloc.lower(), path, parts.query, parts.fragment))


_DOMAINISH = re.compile(r"^[^\s/]+\.[a-z\u00a1-\uffff]{2,}(:\d{1,5})?(/.*)?$", re.I)
_HOSTPORT = re.compile(r"^(localhost|\d{1,3}(\.\d{1,3}){3}|\[[0-9a-f:]+\])(:\d{1,5})?(/.*)?$", re.I)


def parse_omnibox(text: str, search_template: str, prefer_https: bool = True):
    """Return ("url", url) or ("search", url) for what the user typed."""
    query = (text or "").strip()
    if not query:
        raise UrlError("empty")
    lowered = query.lower()
    if lowered.split(":", 1)[0] in BLOCKED_SCHEMES and ":" in lowered:
        raise UrlError("scheme not allowed")
    if re.match(r"^[a-z][a-z0-9+.-]*://", lowered):
        return "url", normalize_web_url(query)
    if " " not in query and (_DOMAINISH.match(query) or _HOSTPORT.match(query)):
        scheme = "https" if prefer_https else "http"
        if _HOSTPORT.match(query) and not prefer_https:
            scheme = "http"
        try:
            return "url", normalize_web_url("%s://%s" % (scheme, query))
        except UrlError:
            pass
    return "search", search_url(search_template, query)


def search_url(template: str, query: str) -> str:
    if "%s" not in (template or ""):
        raise UrlError("search engine template must contain %s")
    url = template.replace("%s", quote(query, safe=""))
    return normalize_web_url(url, allow_http=False)


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except Exception:
        return ""


def site_key(url: str) -> str:
    """Host without leading 'www.' — used for per-site preferences."""
    host = host_of(url)
    return host[4:] if host.startswith("www.") else host


def host_matches(host: str, pattern: str) -> bool:
    host = (host or "").lower().rstrip(".")
    pattern = (pattern or "").lower().rstrip(".")
    if pattern.startswith("*."):
        return host.endswith(pattern[1:])
    return host == pattern or host.endswith("." + pattern)


_UNSAFE_FILENAME = re.compile(r"[^\w .()\-]+", re.UNICODE)


def safe_filename(name: str, default: str = "archivo") -> str:
    """Filename without path separators or control characters (path-traversal guard)."""
    base = (name or "").replace("\\", "/").split("/")[-1]
    base = _UNSAFE_FILENAME.sub("_", unicodedata.normalize("NFKC", base)).strip(" .")
    if base in ("", ".", ".."):
        base = default
    return base[:120]
