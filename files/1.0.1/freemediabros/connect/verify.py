"""Freemediabros Connect — honest verification of the connection state.

The verdict "protected" is shown only with evidence:

* The check runs **inside the web engine** (the same WKWebView data path the
  pages use) by loading ``/cdn-cgi/trace`` and reading the egress IP.
* That IP must match one of the profile's expected exit addresses
  (``expected_egress``), configured by the administrator or the user.

Anything else is reported as "unknown", "probable" or "not protected", never
as a green shield. A Python-side IP check is labelled separately because it
does not prove which route the web engine takes.
"""

import calendar
import ipaddress
import time

TRACE_URLS = ("https://www.cloudflare.com/cdn-cgi/trace", "https://1.1.1.1/cdn-cgi/trace")

VERIFIED = "verified"        # web-engine egress IP matches the active profile
PROBABLE = "probable"        # egress differs from the recorded direct IP, no expected IP configured
NOT_PROTECTED = "not_protected"
DIRECT = "direct"            # user chose Freemediabros Direct
UNKNOWN = "unknown"

LABELS = {
    VERIFIED: "Protegido (verificado)",
    PROBABLE: "Probablemente protegido (sin IP esperada para confirmar)",
    NOT_PROTECTED: "NO protegido",
    DIRECT: "Conexión directa",
    UNKNOWN: "Estado desconocido — pendiente de verificación",
}


def parse_trace(text):
    out = {}
    for line in (text or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    ip = out.get("ip")
    if ip:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            out.pop("ip", None)
    return out


def ip_in(ip, patterns):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for pat in patterns or []:
        try:
            if "/" in pat:
                if addr in ipaddress.ip_network(pat, strict=False):
                    return True
            elif addr == ipaddress.ip_address(pat):
                return True
        except ValueError:
            continue
    return False


def evaluate(trace, mode, profile=None, baseline_direct_ip=None):
    """Return a verdict dict from a web-engine trace."""
    ip = (trace or {}).get("ip")
    result = {"ip": ip, "country": (trace or {}).get("loc"), "warp": (trace or {}).get("warp"),
              "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "source": "web-engine"}
    if not ip:
        result.update(state=UNKNOWN, reason="No se pudo leer la IP desde el motor web.")
    elif mode == "direct":
        result.update(state=DIRECT, reason="Modo Freemediabros Direct.")
    elif profile and profile.get("expected_egress"):
        if ip_in(ip, profile["expected_egress"]):
            result.update(state=VERIFIED, reason="La IP de salida coincide con el perfil «%s»." % profile["name"])
        else:
            result.update(state=NOT_PROTECTED,
                          reason="La IP de salida no es la del perfil «%s». El túnel no está activo." % profile["name"])
    elif baseline_direct_ip and ip == baseline_direct_ip:
        result.update(state=NOT_PROTECTED, reason="La IP es la misma que tu conexión directa.")
    elif baseline_direct_ip:
        result.update(state=PROBABLE,
                      reason="La IP es distinta de tu conexión directa, pero el perfil no tiene IP esperada para confirmarlo.")
    else:
        result.update(state=UNKNOWN,
                      reason="Configura la IP de salida esperada del perfil o registra tu IP directa para comparar.")
    result["label"] = LABELS[result["state"]]
    return result


def browsing_allowed(require_protection, verdict):
    """In-app guard (not a system kill switch)."""
    if not require_protection:
        return True
    return bool(verdict) and verdict.get("state") == VERIFIED


def is_stale(verdict, max_age_seconds):
    if not verdict or not verdict.get("checked_at"):
        return True
    try:
        ts = calendar.timegm(time.strptime(verdict["checked_at"], "%Y-%m-%dT%H:%M:%SZ"))
    except ValueError:
        return True
    return time.time() - ts > max_age_seconds


TRACE_JS = "document.body ? document.body.innerText : ''"
