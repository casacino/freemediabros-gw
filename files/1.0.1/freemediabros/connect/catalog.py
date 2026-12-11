"""Freemediabros Connect — protocol catalogue and compatibility matrix.

PythonIDE is a code editor app: it has no Network Extension entitlement, so
no protocol below can create a system-wide tunnel *inside* Freemediabros.
Every tunnel is run by an external iPadOS client; Freemediabros manages the
profiles, exports them in the client's format, starts/stops them through a
Shortcuts "Set VPN"/client action, and verifies the result from the web engine.
"""

PROTOCOLS = {
    "wireguard": {
        "name": "WireGuard", "transport_default": "udp", "transports": ["udp", "encapsulated"],
        "udp_based": True, "resistance": "baja (UDP, huella reconocible)", "performance": "muy alto",
        "latency": "muy baja", "battery": "bajo", "complexity": "baja", "maturity": "alta (auditado)",
        "clients": ["wireguard", "singbox", "passepartout", "amnezia"],
        "server": "servidor WireGuard (puerto UDP)",
        "notes": "UDP nativo. Si la red bloquea UDP usa el transporte 'encapsulated' (sing-box) o cambia de protocolo.",
    },
    "amneziawg": {
        "name": "AmneziaWG", "transport_default": "udp", "transports": ["udp"],
        "udp_based": True, "resistance": "media (ofusca el handshake de WireGuard)", "performance": "muy alto",
        "latency": "muy baja", "battery": "bajo", "complexity": "media", "maturity": "media",
        "clients": ["amnezia"], "server": "servidor AmneziaWG (parámetros Jc/Jmin/Jmax/S1/S2/H1-H4)",
        "notes": "Sigue siendo UDP: no sirve en redes que bloquean todo el UDP.",
    },
    "openvpn": {
        "name": "OpenVPN", "transport_default": "udp", "transports": ["udp", "tcp"],
        "udp_based": False, "resistance": "media en TCP/443", "performance": "medio",
        "latency": "media", "battery": "medio", "complexity": "media", "maturity": "alta",
        "clients": ["openvpn_connect", "passepartout"], "server": "servidor OpenVPN",
        "notes": "El modo TCP atraviesa redes que bloquean UDP, con algo más de latencia.",
    },
    "ikev2": {
        "name": "IKEv2/IPsec", "transport_default": "udp", "transports": ["udp"],
        "udp_based": True, "resistance": "baja", "performance": "alto",
        "latency": "baja", "battery": "bajo (nativo de iPadOS)", "complexity": "media",
        "maturity": "alta", "clients": ["system_ikev2"], "server": "servidor IKEv2 (p. ej. strongSwan)",
        "notes": "Cliente integrado en iPadOS mediante perfil .mobileconfig. Usa UDP 500/4500.",
    },
    "shadowsocks": {
        "name": "Shadowsocks", "transport_default": "tcp", "transports": ["tcp", "tcp+udp", "udp-over-tcp"],
        "udp_based": False, "resistance": "media-alta (con cifrados 2022)", "performance": "alto",
        "latency": "baja", "battery": "bajo", "complexity": "baja", "maturity": "alta",
        "clients": ["singbox", "shadowrocket", "streisand", "v2box", "hiddify", "karing"],
        "server": "sing-box/shadowsocks-rust en el servidor",
        "notes": "Usa cifrados AEAD o 2022-blake3. 'udp-over-tcp' permite transportar WireGuard por TCP.",
    },
    "vless": {
        "name": "VLESS", "transport_default": "reality", "transports": ["tcp", "tls", "reality", "ws", "grpc", "httpupgrade"],
        "udp_based": False, "resistance": "alta (REALITY / TLS 443)", "performance": "alto",
        "latency": "baja", "battery": "bajo", "complexity": "alta", "maturity": "media",
        "clients": ["singbox", "streisand", "v2box", "hiddify", "karing", "shadowrocket"],
        "server": "Xray o sing-box",
        "notes": "No cifra por sí mismo: úsalo siempre con TLS o REALITY.",
    },
    "trojan": {
        "name": "Trojan", "transport_default": "tls", "transports": ["tls", "ws", "grpc"],
        "udp_based": False, "resistance": "alta (parece HTTPS)", "performance": "alto",
        "latency": "baja", "battery": "bajo", "complexity": "media", "maturity": "media",
        "clients": ["singbox", "shadowrocket", "streisand", "v2box", "hiddify", "karing"],
        "server": "trojan-go, Xray o sing-box con certificado TLS válido",
        "notes": "Requiere un certificado TLS válido en el servidor.",
    },
    "hysteria2": {
        "name": "Hysteria2", "transport_default": "quic", "transports": ["quic"],
        "udp_based": True, "resistance": "media (QUIC/UDP)", "performance": "muy alto en redes con pérdidas",
        "latency": "baja", "battery": "medio", "complexity": "media", "maturity": "media",
        "clients": ["singbox", "shadowrocket", "streisand", "hiddify", "karing"],
        "server": "Hysteria2 o sing-box",
        "notes": "Basado en UDP: no funciona si la red bloquea UDP.",
    },
    "tuic": {
        "name": "TUIC v5", "transport_default": "quic", "transports": ["quic"],
        "udp_based": True, "resistance": "media", "performance": "alto",
        "latency": "baja", "battery": "medio", "complexity": "media", "maturity": "media-baja",
        "clients": ["singbox", "shadowrocket", "hiddify", "karing"],
        "server": "tuic-server o sing-box", "notes": "Basado en QUIC/UDP.",
    },
    "socks5": {
        "name": "SOCKS5", "transport_default": "tcp", "transports": ["tcp"],
        "udp_based": False, "resistance": "baja (sin cifrado)", "performance": "alto",
        "latency": "baja", "battery": "bajo", "complexity": "baja", "maturity": "alta",
        "clients": ["singbox", "shadowrocket"], "server": "servidor SOCKS5",
        "notes": "No cifra el tráfico. Solo dentro de una red de confianza o encadenado.",
    },
    "https_proxy": {
        "name": "Proxy HTTPS", "transport_default": "tls", "transports": ["tls"],
        "udp_based": False, "resistance": "media", "performance": "alto",
        "latency": "baja", "battery": "bajo", "complexity": "baja", "maturity": "alta",
        "clients": ["singbox", "shadowrocket"], "server": "proxy HTTP CONNECT con TLS",
        "notes": "Solo TCP.",
    },
    "tor": {
        "name": "Tor", "transport_default": "direct", "transports": ["direct", "obfs4", "snowflake", "webtunnel", "meek"],
        "udp_based": False, "resistance": "muy alta con puentes", "performance": "bajo",
        "latency": "alta", "battery": "alto", "complexity": "baja", "maturity": "alta",
        "clients": ["orbot", "onion_browser"], "server": "no necesita servidor propio (red Tor)",
        "notes": "Muchas redes sociales bloquean o piden verificación desde salidas Tor.",
    },
}

EXCLUDED = {
    "pptp": "Obsoleto e inseguro (MS-CHAPv2 roto).",
    "l2tp": "L2TP/IPsec con clave compartida está obsoleto y Apple lo ha retirado de iOS.",
    "shadowsocks-stream": "Cifrados de flujo de Shadowsocks antiguos (rc4, aes-cfb): inseguros.",
}

SAFE_SS_METHODS = (
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
    "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
)

TCP_CAPABLE_FOR_ENCAPSULATION = ("vless", "trojan", "shadowsocks", "socks5")


def matrix_rows():
    rows = []
    for pid, p in PROTOCOLS.items():
        rows.append({
            "id": pid, "name": p["name"], "direct_in_freemediabros": "no (sin Network Extension)",
            "external_app": ", ".join(p["clients"]), "needs_server": p["server"],
            "udp_based": "sí" if p["udp_based"] else "no", "performance": p["performance"],
            "latency": p["latency"], "battery": p["battery"], "resistance": p["resistance"],
            "complexity": p["complexity"], "maturity": p["maturity"], "notes": p["notes"],
        })
    return rows
