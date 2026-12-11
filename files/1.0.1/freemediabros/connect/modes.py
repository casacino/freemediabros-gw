"""Freemediabros Connect — connection modes and automatic selection.

Modes: Freemediabros Direct, Privacy, Restricted Network, Automatic, Custom
and Managed. Freemediabros itself never switches the system VPN silently: it
selects a profile, runs the user's Shortcut for it (if configured) and then
verifies the result from the web engine.
"""

from .catalog import PROTOCOLS

MODES = {
    "direct": {"name": "Freemediabros Direct", "desc": "Navegación normal sin túnel privado."},
    "privacy": {"name": "Freemediabros Privacy", "desc": "Navegar a través del perfil VPN o proxy elegido."},
    "restricted": {"name": "Freemediabros Restricted Network",
                   "desc": "Solo perfiles que funcionan en redes que bloquean UDP o filtran tráfico (TCP/TLS 443, puentes Tor)."},
    "automatic": {"name": "Freemediabros Automatic",
                  "desc": "Elige el mejor perfil por disponibilidad, latencia, compatibilidad y tus preferencias."},
    "custom": {"name": "Freemediabros Custom", "desc": "Configuración avanzada definida por ti."},
    "managed": {"name": "Freemediabros Managed", "desc": "Solo perfiles autorizados por Freemediabros Admin."},
}


def restricted_ok(profile):
    proto = PROTOCOLS.get(profile.get("protocol"), {})
    if profile.get("protocol") == "wireguard":
        return profile.get("transport") == "encapsulated"
    if profile.get("protocol") == "tor":
        return profile.get("transport") in ("obfs4", "snowflake", "webtunnel", "meek")
    if profile.get("protocol") == "openvpn":
        return profile.get("transport") == "tcp" and int(profile.get("port") or 0) in (443, 8443)
    if proto.get("udp_based"):
        return False
    return int(profile.get("port") or 0) in (443, 8443, 2053, 2083, 2087, 2096) or profile.get("transport") in ("reality", "tls", "ws", "grpc")


def candidates(mode, profiles, license_allows_managed=True):
    if mode == "direct":
        return []
    pool = [p for p in profiles if license_allows_managed or not p.get("managed")]
    if mode == "managed":
        pool = [p for p in pool if p.get("managed")]
    if mode == "restricted":
        pool = [p for p in pool if restricted_ok(p)]
    return pool


def rank(mode, profiles, measurements, prefer_restricted=False, license_allows_managed=True):
    """Return [(score, profile, reasons)] best first. Never returns 'direct'."""
    out = []
    for p in candidates(mode if mode != "automatic" else ("restricted" if prefer_restricted else "privacy"),
                        profiles, license_allows_managed):
        m = measurements.get(p["id"], {})
        score, reasons = 100.0, []
        if m.get("reachable") is False:
            score -= 80
            reasons.append("servidor no disponible")
        elif m.get("reachable") is None:
            score -= 10
            reasons.append("disponibilidad no medible desde Python")
        lat = m.get("latency_ms")
        if lat is not None:
            score -= min(lat / 10.0, 40)
            reasons.append("%s ms" % lat)
        if p.get("favorite"):
            score += 15
            reasons.append("favorito")
        if restricted_ok(p):
            score += 5 if prefer_restricted else 0
        if p.get("expected_egress"):
            score += 5
            reasons.append("verificable")
        if p.get("shortcut_connect"):
            score += 5
            reasons.append("con atajo")
        out.append((round(score, 1), p, reasons))
    out.sort(key=lambda x: -x[0])
    return out
