"""Freemediabros Connect / Diagnostics — network measurements from Python.

These run on the Python side, which may take a different route than the web
engine (for example with per-app VPN). Results are labelled "ruta Python".
"""

import socket
import time

from ..net import http
from . import verify


def tcp_latency(host, port, timeout=4.0):
    """Milliseconds to open a TCP connection, or None. UDP cannot be measured this way."""
    start = time.perf_counter()
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return round((time.perf_counter() - start) * 1000, 1)
    except (OSError, ValueError):
        return None


def resolve(host, timeout=4.0):
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        infos = socket.getaddrinfo(host, None)
        return sorted({i[4][0] for i in infos})
    except (OSError, UnicodeError):
        return []
    finally:
        socket.setdefaulttimeout(old)


def resolver_egress_ip():
    """IP of the DNS resolver as seen by Akamai's whoami service (A record)."""
    ips = resolve("whoami.akamai.net")
    return ips[0] if ips else None


def python_public_ip():
    for url in verify.TRACE_URLS:
        try:
            resp = http.get(url, timeout=10)
            if resp.ok:
                trace = verify.parse_trace(resp.text)
                if trace.get("ip"):
                    trace["via"] = resp.via
                    return trace
        except Exception:
            continue
    return {}


def connection_info():
    try:
        import network

        return {"connected": bool(network.is_connected()), "type": network.connection_type(),
                "expensive": bool(network.is_expensive()), "constrained": bool(network.is_constrained())}
    except Exception:
        return {"connected": None, "type": "desconocido"}


def probe_profile(profile):
    """Availability/latency for a profile's server (TCP only)."""
    from .catalog import PROTOCOLS

    proto = PROTOCOLS.get(profile.get("protocol"), {})
    if profile.get("protocol") == "tor":
        return {"reachable": None, "latency_ms": None, "note": "Tor: la disponibilidad la comprueba Orbot."}
    ips = resolve(profile.get("server", ""))
    if not ips:
        return {"reachable": False, "latency_ms": None, "note": "El nombre del servidor no se resuelve."}
    if proto.get("udp_based") and profile.get("transport") != "encapsulated":
        return {"reachable": None, "latency_ms": None, "resolved": ips,
                "note": "Protocolo UDP: Python no puede medirlo sin el cliente VPN."}
    ms = tcp_latency(profile["server"], profile["port"])
    return {"reachable": ms is not None, "latency_ms": ms, "resolved": ips,
            "note": "Conexión TCP correcta." if ms is not None else "El puerto TCP no responde."}
