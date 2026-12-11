"""Freemediabros Connect — exporters to the formats external clients import.

* WireGuard / AmneziaWG ``.conf``
* share links (ss://, vless://, trojan://, hysteria2://, tuic://, socks5://)
* sing-box JSON profile (sing-box ≥ 1.12 schema: endpoints, new DNS servers,
  rule actions), including **WireGuard encapsulated over a TCP proxy** for
  networks that block UDP
* IKEv2 ``.mobileconfig`` (Apple configuration profile, ``com.apple.vpn.managed``)
"""

import base64
import json
import plistlib
import uuid
from urllib.parse import quote, urlencode

from . import catalog


class ExportError(ValueError):
    pass


# ------------------------------------------------------------------ WireGuard

def wireguard_conf(profile, secrets):
    if profile["protocol"] not in ("wireguard", "amneziawg"):
        raise ExportError("not a WireGuard profile")
    if profile.get("transport") == "encapsulated":
        raise ExportError("Un perfil WireGuard encapsulado se exporta como perfil de sing-box, no como .conf.")
    opts = profile.get("options") or {}
    if not secrets.get("private_key"):
        raise ExportError("falta la clave privada (Keychain)")
    lines = ["[Interface]", "PrivateKey = %s" % secrets["private_key"]]
    if opts.get("address"):
        lines.append("Address = %s" % ", ".join(opts["address"]))
    if profile.get("dns"):
        lines.append("DNS = %s" % ", ".join(profile["dns"]))
    if opts.get("mtu"):
        lines.append("MTU = %s" % opts["mtu"])
    for key, value in (opts.get("amnezia") or {}).items():
        lines.append("%s = %s" % ({"jc": "Jc", "jmin": "Jmin", "jmax": "Jmax"}.get(key, key.upper()), value))
    peers = opts.get("peers") or []
    if not peers:
        raise ExportError("perfil sin pares")
    for i, peer in enumerate(peers):
        lines += ["", "[Peer]", "PublicKey = %s" % peer["public_key"]]
        if peer.get("has_psk") and secrets.get("psk_%d" % i):
            lines.append("PresharedKey = %s" % secrets["psk_%d" % i])
        lines.append("AllowedIPs = %s" % ", ".join(peer.get("allowed_ips") or ["0.0.0.0/0", "::/0"]))
        lines.append("Endpoint = %s" % (peer.get("endpoint") or _hostport(profile)))
        if peer.get("persistent_keepalive"):
            lines.append("PersistentKeepalive = %s" % peer["persistent_keepalive"])
    return "\n".join(lines) + "\n"


def _hostport(profile):
    host = profile["server"]
    if ":" in host:
        host = "[%s]" % host
    return "%s:%s" % (host, profile["port"])


# ------------------------------------------------------------------ share links

def share_uri(profile, secrets):
    proto = profile["protocol"]
    opts = profile.get("options") or {}
    name = quote(profile.get("name") or proto, safe="")
    hp = _hostport(profile)
    if proto == "shadowsocks":
        userinfo = base64.urlsafe_b64encode(("%s:%s" % (opts["method"], secrets.get("password", ""))).encode()).decode().rstrip("=")
        q = "/?" + urlencode({"plugin": opts["plugin"]}) if opts.get("plugin") else ""
        return "ss://%s@%s%s#%s" % (userinfo, hp, q, name)
    if proto in ("vless", "trojan"):
        params = {}
        if proto == "vless":
            params["encryption"] = "none"
            params["security"] = opts.get("security", "tls")
            cred = secrets.get("uuid", "")
        else:
            params["security"] = "tls"
            cred = quote(secrets.get("password", ""), safe="")
        net = opts.get("network", "tcp")
        params["type"] = net
        for src, dst in (("sni", "sni"), ("fingerprint", "fp"), ("flow", "flow"), ("path", "path"),
                         ("host_header", "host"), ("service_name", "serviceName"),
                         ("reality_public_key", "pbk"), ("reality_short_id", "sid")):
            if opts.get(src):
                params[dst] = opts[src]
        if opts.get("alpn"):
            params["alpn"] = ",".join(opts["alpn"])
        return "%s://%s@%s?%s#%s" % (proto, cred, hp, urlencode(params), name)
    if proto == "hysteria2":
        params = {k: v for k, v in (("sni", opts.get("sni")), ("obfs", opts.get("obfs")),
                                    ("obfs-password", secrets.get("obfs_password"))) if v}
        return "hysteria2://%s@%s/?%s#%s" % (quote(secrets.get("password", ""), safe=":"), hp, urlencode(params), name)
    if proto == "tuic":
        params = {"congestion_control": opts.get("congestion_control", "bbr"), "alpn": ",".join(opts.get("alpn") or ["h3"])}
        if opts.get("sni"):
            params["sni"] = opts["sni"]
        return "tuic://%s:%s@%s?%s#%s" % (secrets.get("uuid", ""), quote(secrets.get("password", ""), safe=""),
                                          hp, urlencode(params), name)
    if proto == "socks5":
        cred = ""
        if secrets.get("username"):
            cred = quote(secrets["username"], safe="") + ":" + quote(secrets.get("password", ""), safe="") + "@"
        return "socks5://%s%s#%s" % (cred, hp, name)
    raise ExportError("este protocolo no tiene enlace estándar")


# ------------------------------------------------------------------ sing-box

def _tls(opts, server):
    tls = {"enabled": True, "server_name": opts.get("sni") or server}
    if opts.get("alpn"):
        tls["alpn"] = list(opts["alpn"])
    if opts.get("tls_insecure"):
        tls["insecure"] = True
    if opts.get("fingerprint"):
        tls["utls"] = {"enabled": True, "fingerprint": opts["fingerprint"]}
    if opts.get("security") == "reality":
        tls["reality"] = {"enabled": True, "public_key": opts.get("reality_public_key"),
                          "short_id": opts.get("reality_short_id") or ""}
        tls.setdefault("utls", {"enabled": True, "fingerprint": "chrome"})
    return tls


def _transport(opts):
    net = opts.get("network", "tcp")
    if net == "ws":
        t = {"type": "ws", "path": opts.get("path") or "/"}
        if opts.get("host_header"):
            t["headers"] = {"Host": opts["host_header"]}
        return t
    if net == "httpupgrade":
        return {"type": "httpupgrade", "path": opts.get("path") or "/", "host": opts.get("host_header") or ""}
    if net == "grpc":
        return {"type": "grpc", "service_name": opts.get("service_name") or ""}
    return None


def singbox_outbound(profile, secrets, tag, for_encapsulation=False):
    proto = profile["protocol"]
    opts = profile.get("options") or {}
    base = {"tag": tag, "server": profile["server"], "server_port": int(profile["port"])}
    if proto == "shadowsocks":
        ob = dict(base, type="shadowsocks", method=opts["method"], password=secrets.get("password", ""))
        if opts.get("plugin"):
            name, _, plugin_opts = opts["plugin"].partition(";")
            ob["plugin"], ob["plugin_opts"] = name, plugin_opts
        if for_encapsulation or profile.get("transport") == "udp-over-tcp":
            ob["udp_over_tcp"] = {"enabled": True, "version": 2}
        return ob
    if proto == "vless":
        ob = dict(base, type="vless", uuid=secrets.get("uuid", ""), tls=_tls(opts, profile["server"]),
                  packet_encoding="xudp")
        if opts.get("flow"):
            ob["flow"] = opts["flow"]
        t = _transport(opts)
        if t:
            ob["transport"] = t
        return ob
    if proto == "trojan":
        ob = dict(base, type="trojan", password=secrets.get("password", ""), tls=_tls(opts, profile["server"]))
        t = _transport(opts)
        if t:
            ob["transport"] = t
        return ob
    if proto == "hysteria2":
        ob = dict(base, type="hysteria2", password=secrets.get("password", ""),
                  tls=_tls(dict(opts, alpn=opts.get("alpn") or ["h3"]), profile["server"]))
        if opts.get("obfs"):
            ob["obfs"] = {"type": opts["obfs"], "password": secrets.get("obfs_password", "")}
        return ob
    if proto == "tuic":
        return dict(base, type="tuic", uuid=secrets.get("uuid", ""), password=secrets.get("password", ""),
                    congestion_control=opts.get("congestion_control", "bbr"),
                    tls=_tls(dict(opts, alpn=opts.get("alpn") or ["h3"]), profile["server"]))
    if proto == "socks5":
        ob = dict(base, type="socks", version="5")
        if secrets.get("username"):
            ob["username"], ob["password"] = secrets["username"], secrets.get("password", "")
        if for_encapsulation:
            ob["udp_over_tcp"] = {"enabled": True, "version": 2}
        return ob
    if proto == "https_proxy":
        ob = dict(base, type="http", tls=_tls(opts, profile["server"]))
        if secrets.get("username"):
            ob["username"], ob["password"] = secrets["username"], secrets.get("password", "")
        return ob
    raise ExportError("sing-box no admite este protocolo desde Freemediabros")


def singbox_wireguard_endpoint(profile, secrets, tag, detour=None):
    opts = profile.get("options") or {}
    peers = []
    for i, peer in enumerate(opts.get("peers") or []):
        host, _, port = (peer.get("endpoint") or _hostport(profile)).rpartition(":")
        entry = {"address": host.strip("[]"), "port": int(port), "public_key": peer["public_key"],
                 "allowed_ips": peer.get("allowed_ips") or ["0.0.0.0/0", "::/0"]}
        if peer.get("has_psk") and secrets.get("psk_%d" % i):
            entry["pre_shared_key"] = secrets["psk_%d" % i]
        if peer.get("persistent_keepalive"):
            entry["persistent_keepalive_interval"] = int(peer["persistent_keepalive"])
        peers.append(entry)
    if not peers:
        raise ExportError("perfil sin pares")
    ep = {"type": "wireguard", "tag": tag, "address": opts.get("address") or [],
          "private_key": secrets.get("private_key", ""), "peers": peers}
    if opts.get("mtu"):
        ep["mtu"] = int(opts["mtu"])
    if detour:
        ep["detour"] = detour
    return ep


def singbox_profile(profile, secrets, via_profile=None, via_secrets=None, dns_server="1.1.1.1"):
    """Complete sing-box client profile for the iPadOS sing-box app."""
    if profile["protocol"] in ("amneziawg", "openvpn", "ikev2", "tor"):
        raise ExportError("%s no se exporta a sing-box" % catalog.PROTOCOLS[profile["protocol"]]["name"])
    endpoints, outbounds = [], []
    if profile["protocol"] == "wireguard":
        detour = None
        if profile.get("transport") == "encapsulated":
            if not via_profile:
                raise ExportError("falta el perfil de transporte TCP para encapsular WireGuard")
            if via_profile["protocol"] not in catalog.TCP_CAPABLE_FOR_ENCAPSULATION:
                raise ExportError("el perfil de transporte debe ser VLESS, Trojan, Shadowsocks o SOCKS5")
            outbounds.append(singbox_outbound(via_profile, via_secrets or {}, "carrier", for_encapsulation=True))
            detour = "carrier"
        endpoints.append(singbox_wireguard_endpoint(profile, secrets, "proxy", detour))
    else:
        outbounds.append(singbox_outbound(profile, secrets, "proxy"))
    outbounds.append({"type": "direct", "tag": "direct"})
    config = {
        "log": {"level": "warn"},
        "dns": {
            "servers": [
                {"type": "https", "tag": "dns-remote", "server": dns_server, "detour": "proxy"},
                {"type": "local", "tag": "dns-local"},
            ],
            "final": "dns-remote",
            "strategy": "prefer_ipv4",
        },
        "inbounds": [{"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                      "auto_route": True, "strict_route": True}],
        "outbounds": outbounds,
        "route": {
            "rules": [{"action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"},
                      {"ip_is_private": True, "outbound": "direct"}],
            "final": "proxy",
            "auto_detect_interface": True,
            "default_domain_resolver": "dns-local",
        },
    }
    if endpoints:
        config["endpoints"] = endpoints
    return json.dumps(config, indent=2, ensure_ascii=False)


# ------------------------------------------------------------------ IKEv2 (.mobileconfig)

def ikev2_mobileconfig(profile, secrets, include_password=False):
    if profile["protocol"] != "ikev2":
        raise ExportError("not an IKEv2 profile")
    opts = profile.get("options") or {}
    if not opts.get("remote_id"):
        raise ExportError("IKEv2 necesita el identificador remoto (Remote ID) del servidor")
    sa = {"EncryptionAlgorithm": "AES-256-GCM", "IntegrityAlgorithm": "SHA2-384",
          "DiffieHellmanGroup": 20, "LifeTimeInMinutes": 1440}
    ike = {
        "RemoteAddress": profile["server"],
        "RemoteIdentifier": opts["remote_id"],
        "LocalIdentifier": opts.get("local_id") or secrets.get("username") or "",
        "AuthenticationMethod": "None",
        "ExtendedAuthEnabled": 1,
        "AuthName": secrets.get("username", ""),
        "IKESecurityAssociationParameters": sa,
        "ChildSecurityAssociationParameters": dict(sa),
        "EnablePFS": 1,
        "DeadPeerDetectionRate": "Medium",
        "DisableMOBIKE": 0,
    }
    if include_password and secrets.get("password"):
        ike["AuthPassword"] = secrets["password"]
    vpn_uuid, root_uuid = str(uuid.uuid4()).upper(), str(uuid.uuid4()).upper()
    payload = {
        "PayloadContent": [{
            "IKEv2": ike, "VPNType": "IKEv2", "UserDefinedName": profile["name"],
            "PayloadType": "com.apple.vpn.managed", "PayloadVersion": 1,
            "PayloadIdentifier": "app.freemediabros.vpn.%s" % vpn_uuid.lower(),
            "PayloadUUID": vpn_uuid, "PayloadDisplayName": "Freemediabros · %s" % profile["name"],
        }],
        "PayloadDisplayName": "Freemediabros Connect · %s" % profile["name"],
        "PayloadIdentifier": "app.freemediabros.profile.%s" % root_uuid.lower(),
        "PayloadType": "Configuration", "PayloadUUID": root_uuid, "PayloadVersion": 1,
        "PayloadDescription": "Perfil VPN IKEv2 generado por Freemediabros Connect.",
    }
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML)


# ------------------------------------------------------------------ dispatcher

def export_for_client(profile, secrets, client_id, via_profile=None, via_secrets=None):
    """Return (filename, bytes, mime) for the chosen client."""
    safe = "".join(c for c in profile["name"] if c.isalnum() or c in " -_")[:40].strip() or "perfil"
    proto = profile["protocol"]
    if client_id in ("wireguard", "passepartout", "amnezia") and proto in ("wireguard", "amneziawg"):
        return safe + ".conf", wireguard_conf(profile, secrets).encode(), "text/plain"
    if client_id in ("openvpn_connect", "passepartout") and proto == "openvpn":
        return safe + ".ovpn", (secrets.get("ovpn") or "").encode(), "application/x-openvpn-profile"
    if client_id == "system_ikev2":
        return safe + ".mobileconfig", ikev2_mobileconfig(profile, secrets), "application/x-apple-aspen-config"
    if client_id in ("singbox", "hiddify", "karing"):
        return safe + ".json", singbox_profile(profile, secrets, via_profile, via_secrets).encode(), "application/json"
    if client_id == "orbot" and proto == "tor":
        return safe + "-bridges.txt", (secrets.get("bridges") or "").encode(), "text/plain"
    return safe + ".txt", share_uri(profile, secrets).encode(), "text/plain"
