"""Freemediabros Connect — importers for standard configuration formats.

Every parser returns ``(profile_fields, secret_fields, warnings)``:
non-secret fields go to the JSON profile, secret fields go to the Keychain.
"""

import base64
import binascii
import json
import re
from urllib.parse import parse_qs, unquote, urlsplit

from . import catalog
from ..security.urls import valid_host


class ParseError(ValueError):
    pass


def _b64_any(text):
    s = text.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s, validate=False).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError) as exc:
        raise ParseError("invalid base64 content") from exc


def _port(value):
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise ParseError("invalid port")
    if not 1 <= port <= 65535:
        raise ParseError("port out of range")
    return port


def _host(value):
    host = (value or "").strip().strip("[]")
    if not valid_host(host):
        raise ParseError("invalid server address")
    return host


def _split_hostport(text):
    text = text.strip()
    m = re.match(r"^\[([0-9a-fA-F:.]+)\]:(\d+)$", text)
    if m:
        return m.group(1), _port(m.group(2))
    if text.count(":") == 1:
        host, port = text.rsplit(":", 1)
        return _host(host), _port(port)
    raise ParseError("endpoint must be host:port")


def _q(params, key, default=None):
    vals = params.get(key)
    return vals[0] if vals else default


def _insecure(params):
    return any(_q(params, k) in ("1", "true", "True") for k in ("allowInsecure", "insecure", "allow_insecure"))


# ------------------------------------------------------------------ WireGuard / AmneziaWG

AWG_KEYS = ("jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5")


def parse_wireguard(text, name="WireGuard"):
    section = None
    interface, peers = {}, []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip() if not raw.strip().startswith("#") else ""
        if not line:
            continue
        m = re.match(r"^\[(\w+)\]$", line)
        if m:
            section = m.group(1).lower()
            if section == "peer":
                peers.append({})
            elif section != "interface":
                raise ParseError("unknown section [%s]" % m.group(1))
            continue
        if "=" not in line or section is None:
            raise ParseError("invalid line in WireGuard file")
        key, value = [x.strip() for x in line.split("=", 1)]
        target = interface if section == "interface" else peers[-1]
        target[key.lower()] = value
    if "privatekey" not in interface:
        raise ParseError("[Interface] has no PrivateKey")
    if not peers:
        raise ParseError("no [Peer] section")
    for key in ("privatekey",):
        _check_wg_key(interface[key])
    awg = {k: interface[k] for k in AWG_KEYS if k in interface}
    protocol = "amneziawg" if awg else "wireguard"
    first = peers[0]
    if "publickey" not in first or "endpoint" not in first:
        raise ParseError("the [Peer] needs PublicKey and Endpoint")
    host, port = _split_hostport(first["endpoint"])
    peer_list = []
    secrets = {"private_key": interface["privatekey"]}
    for i, peer in enumerate(peers):
        _check_wg_key(peer.get("publickey", ""))
        entry = {
            "public_key": peer.get("publickey"),
            "endpoint": peer.get("endpoint"),
            "allowed_ips": [x.strip() for x in peer.get("allowedips", "0.0.0.0/0, ::/0").split(",") if x.strip()],
            "persistent_keepalive": int(peer["persistentkeepalive"]) if peer.get("persistentkeepalive", "").isdigit() else None,
        }
        if peer.get("presharedkey"):
            _check_wg_key(peer["presharedkey"])
            secrets["psk_%d" % i] = peer["presharedkey"]
            entry["has_psk"] = True
        peer_list.append(entry)
    fields = {
        "name": name, "protocol": protocol, "server": host, "port": port, "transport": "udp",
        "dns": [x.strip() for x in interface.get("dns", "").split(",") if x.strip()],
        "options": {
            "address": [x.strip() for x in interface.get("address", "").split(",") if x.strip()],
            "mtu": int(interface["mtu"]) if interface.get("mtu", "").isdigit() else None,
            "peers": peer_list, "amnezia": awg,
        },
    }
    return fields, secrets, []


def _check_wg_key(value):
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ParseError("invalid WireGuard key")
    if len(raw) != 32:
        raise ParseError("invalid WireGuard key length")


# ------------------------------------------------------------------ URIs

def parse_uri(uri):
    uri = uri.strip()
    scheme = uri.split("://", 1)[0].lower() if "://" in uri else ""
    if scheme == "ss":
        return parse_ss(uri)
    if scheme == "vless":
        return parse_vless(uri)
    if scheme == "trojan":
        return parse_trojan(uri)
    if scheme in ("hysteria2", "hy2"):
        return parse_hy2(uri)
    if scheme == "tuic":
        return parse_tuic(uri)
    if scheme in ("socks5", "socks", "socks5h"):
        return parse_socks(uri)
    if scheme == "vmess":
        raise ParseError("VMess is not supported by Freemediabros Connect (use VLESS/Trojan)")
    raise ParseError("unknown link type")


def parse_ss(uri):
    body = uri[5:]
    tag = ""
    if "#" in body:
        body, tag = body.split("#", 1)
    plugin = None
    if "?" in body:
        body, query = body.split("?", 1)
        plugin = _q(parse_qs(query), "plugin")
    body = body.rstrip("/")
    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
        userinfo = unquote(userinfo)
        if ":" not in userinfo:
            userinfo = _b64_any(userinfo)
    else:
        decoded = _b64_any(body)
        if "@" not in decoded:
            raise ParseError("invalid shadowsocks link")
        userinfo, hostport = decoded.rsplit("@", 1)
    if ":" not in userinfo:
        raise ParseError("shadowsocks link without method:password")
    method, password = userinfo.split(":", 1)
    method = method.lower()
    warnings = []
    if method not in catalog.SAFE_SS_METHODS:
        raise ParseError("cipher %s is obsolete or insecure; use AEAD or 2022 ciphers" % method)
    host, port = _split_hostport(hostport)
    fields = {"name": unquote(tag) or "Shadowsocks", "protocol": "shadowsocks", "server": host, "port": port,
              "transport": "tcp+udp", "options": {"method": method, "plugin": plugin}}
    return fields, {"password": password}, warnings


def _common_url(uri):
    parts = urlsplit(uri)
    if not parts.hostname or not parts.port:
        raise ParseError("link without server or port")
    return parts, parse_qs(parts.query), unquote(parts.fragment or "")


def _transport_opts(params):
    t = (_q(params, "type") or "tcp").lower()
    opts = {"network": t}
    if t in ("ws", "httpupgrade"):
        opts["path"] = unquote(_q(params, "path", "/"))
        opts["host_header"] = _q(params, "host")
    elif t == "grpc":
        opts["service_name"] = _q(params, "serviceName") or _q(params, "service_name")
    elif t not in ("tcp",):
        raise ParseError("transport %s is not supported" % t)
    return t, opts


def parse_vless(uri):
    parts, params, tag = _common_url(uri)
    uid = unquote(parts.username or "")
    if not re.match(r"^[0-9a-fA-F-]{32,36}$", uid):
        raise ParseError("invalid VLESS UUID")
    security = (_q(params, "security") or "none").lower()
    net, topts = _transport_opts(params)
    warnings = []
    if security == "none":
        raise ParseError("VLESS without TLS/REALITY sends traffic unencrypted; refused")
    transport = "reality" if security == "reality" else (net if net != "tcp" else "tls")
    options = {"security": security, "sni": _q(params, "sni") or _q(params, "peer"),
               "fingerprint": _q(params, "fp"), "flow": _q(params, "flow"),
               "alpn": [a for a in (_q(params, "alpn") or "").split(",") if a]}
    options.update(topts)
    if security == "reality":
        options["reality_public_key"] = _q(params, "pbk")
        options["reality_short_id"] = _q(params, "sid")
        if not options["reality_public_key"]:
            raise ParseError("REALITY link without public key (pbk)")
    if _insecure(params):
        options["tls_insecure"] = True
        warnings.append("Este perfil desactiva la verificación del certificado TLS del servidor.")
    fields = {"name": tag or "VLESS", "protocol": "vless", "server": _host(parts.hostname),
              "port": _port(parts.port), "transport": transport, "options": options}
    return fields, {"uuid": uid}, warnings


def parse_trojan(uri):
    parts, params, tag = _common_url(uri)
    password = unquote(parts.username or "")
    if not password:
        raise ParseError("Trojan link without password")
    net, topts = _transport_opts(params)
    warnings = []
    options = {"sni": _q(params, "sni") or _q(params, "peer"), "fingerprint": _q(params, "fp"),
               "alpn": [a for a in (_q(params, "alpn") or "").split(",") if a]}
    options.update(topts)
    if _insecure(params):
        options["tls_insecure"] = True
        warnings.append("Este perfil desactiva la verificación del certificado TLS del servidor.")
    fields = {"name": tag or "Trojan", "protocol": "trojan", "server": _host(parts.hostname),
              "port": _port(parts.port), "transport": net if net != "tcp" else "tls", "options": options}
    return fields, {"password": password}, warnings


def parse_hy2(uri):
    parts, params, tag = _common_url(uri.replace("hy2://", "hysteria2://", 1))
    auth = unquote(parts.username or "")
    if parts.password:
        auth = "%s:%s" % (auth, unquote(parts.password))
    warnings = []
    options = {"sni": _q(params, "sni"), "obfs": _q(params, "obfs"),
               "alpn": [a for a in (_q(params, "alpn") or "").split(",") if a]}
    secrets = {"password": auth}
    if _q(params, "obfs-password"):
        secrets["obfs_password"] = _q(params, "obfs-password")
    if _insecure(params):
        options["tls_insecure"] = True
        warnings.append("Este perfil desactiva la verificación del certificado TLS del servidor.")
    fields = {"name": tag or "Hysteria2", "protocol": "hysteria2", "server": _host(parts.hostname),
              "port": _port(parts.port), "transport": "quic", "options": options}
    return fields, secrets, warnings


def parse_tuic(uri):
    parts, params, tag = _common_url(uri)
    uid, password = unquote(parts.username or ""), unquote(parts.password or "")
    if not uid or not password:
        raise ParseError("TUIC link needs uuid:password")
    warnings = []
    options = {"sni": _q(params, "sni"), "congestion_control": _q(params, "congestion_control", "bbr"),
               "alpn": [a for a in (_q(params, "alpn") or "h3").split(",") if a]}
    if _insecure(params):
        options["tls_insecure"] = True
        warnings.append("Este perfil desactiva la verificación del certificado TLS del servidor.")
    fields = {"name": tag or "TUIC", "protocol": "tuic", "server": _host(parts.hostname),
              "port": _port(parts.port), "transport": "quic", "options": options}
    return fields, {"uuid": uid, "password": password}, warnings


def parse_socks(uri):
    parts, params, tag = _common_url(uri)
    secrets = {}
    if parts.username:
        secrets["username"] = unquote(parts.username)
    if parts.password:
        secrets["password"] = unquote(parts.password)
    fields = {"name": tag or "SOCKS5", "protocol": "socks5", "server": _host(parts.hostname),
              "port": _port(parts.port), "transport": "tcp", "options": {}}
    return fields, secrets, ["SOCKS5 no cifra el tráfico."]


# ------------------------------------------------------------------ OpenVPN / Tor

def parse_ovpn(text, name="OpenVPN"):
    remote = None
    proto = "udp"
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        tokens = line.split()
        if tokens[0] == "remote" and len(tokens) >= 2 and remote is None:
            remote = (tokens[1], tokens[2] if len(tokens) > 2 else "1194", tokens[3] if len(tokens) > 3 else None)
        elif tokens[0] == "proto" and len(tokens) > 1:
            proto = tokens[1]
    if remote is None:
        raise ParseError("the .ovpn file has no 'remote' line")
    if remote[2]:
        proto = remote[2]
    transport = "tcp" if proto.startswith("tcp") else "udp"
    fields = {"name": name, "protocol": "openvpn", "server": _host(remote[0]), "port": _port(remote[1]),
              "transport": transport, "options": {"has_inline_keys": "<key>" in text or "<tls-crypt>" in text}}
    return fields, {"ovpn": text}, []


BRIDGE_RE = re.compile(r"^(obfs4|snowflake|webtunnel|meek_lite)\s+\S+", re.I)


def parse_tor_bridges(text, name="Tor"):
    bridges = [line.strip() for line in text.splitlines() if BRIDGE_RE.match(line.strip())]
    if not bridges:
        raise ParseError("no Tor bridge lines found")
    kind = bridges[0].split()[0].lower().replace("meek_lite", "meek")
    fields = {"name": name, "protocol": "tor", "server": "tor-network", "port": 0,
              "transport": kind, "options": {"bridge_count": len(bridges)}}
    return fields, {"bridges": "\n".join(bridges)}, []


# ------------------------------------------------------------------ auto-detection

def detect(text, filename=""):
    """Return a list of (fields, secrets, warnings) for any supported input."""
    stripped = (text or "").strip()
    if not stripped:
        raise ParseError("empty input")
    lower_name = (filename or "").lower()
    if lower_name.endswith(".conf") or "[interface]" in stripped.lower():
        return [parse_wireguard(stripped, _basename(filename) or "WireGuard")]
    if lower_name.endswith(".ovpn") or re.search(r"^\s*remote\s+\S+", stripped, re.M) and "client" in stripped:
        return [parse_ovpn(stripped, _basename(filename) or "OpenVPN")]
    if BRIDGE_RE.match(stripped.splitlines()[0].strip()):
        return [parse_tor_bridges(stripped)]
    if stripped.startswith("{"):
        return parse_json_document(json.loads(stripped))
    lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
    if all("://" in ln for ln in lines):
        return [parse_uri(ln) for ln in lines]
    if len(lines) == 1 and re.match(r"^[A-Za-z0-9+/=_-]{16,}$", lines[0]):
        return detect(_b64_any(lines[0]))  # base64 subscription
    raise ParseError("format not recognised")


def _basename(filename):
    base = (filename or "").replace("\\", "/").split("/")[-1]
    return base.rsplit(".", 1)[0] if base else ""


def parse_json_document(doc):
    if isinstance(doc, dict) and doc.get("format") == "freemediabros-profiles/1":
        out = []
        for p in doc.get("profiles", []):
            fields = {k: p.get(k) for k in ("name", "protocol", "server", "port", "transport",
                                             "dns", "options", "category", "client", "notes")}
            if fields["protocol"] not in catalog.PROTOCOLS:
                raise ParseError("unknown protocol in export")
            out.append((fields, dict(p.get("secret_values") or {}), []))
        return out
    if isinstance(doc, dict) and isinstance(doc.get("outbounds"), list):
        return _from_singbox(doc)
    raise ParseError("JSON format not recognised")


def _from_singbox(doc):
    out = []
    for ob in doc.get("outbounds", []) + doc.get("endpoints", []):
        t = ob.get("type")
        tls = ob.get("tls") or {}
        try:
            if t == "shadowsocks":
                fields = {"name": ob.get("tag", "Shadowsocks"), "protocol": "shadowsocks", "server": _host(ob["server"]),
                          "port": _port(ob["server_port"]), "transport": "tcp+udp",
                          "options": {"method": ob.get("method")}}
                if fields["options"]["method"] not in catalog.SAFE_SS_METHODS:
                    continue
                out.append((fields, {"password": ob.get("password", "")}, []))
            elif t in ("vless", "trojan"):
                reality = tls.get("reality") or {}
                options = {"sni": tls.get("server_name"), "security": "reality" if reality.get("enabled") else "tls",
                           "flow": ob.get("flow"), "network": (ob.get("transport") or {}).get("type", "tcp")}
                if reality.get("enabled"):
                    options["reality_public_key"] = reality.get("public_key")
                    options["reality_short_id"] = reality.get("short_id")
                secret = {"uuid": ob.get("uuid")} if t == "vless" else {"password": ob.get("password")}
                transport = "reality" if reality.get("enabled") else ("tls" if options["network"] == "tcp" else options["network"])
                out.append(({"name": ob.get("tag", t), "protocol": t, "server": _host(ob["server"]),
                             "port": _port(ob["server_port"]), "transport": transport, "options": options}, secret, []))
            elif t in ("hysteria2", "tuic"):
                secret = {"password": ob.get("password", "")}
                if t == "tuic":
                    secret["uuid"] = ob.get("uuid", "")
                out.append(({"name": ob.get("tag", t), "protocol": t, "server": _host(ob["server"]),
                             "port": _port(ob["server_port"]), "transport": "quic",
                             "options": {"sni": tls.get("server_name")}}, secret, []))
            elif t == "wireguard" and ob.get("peers"):
                peer = ob["peers"][0]
                out.append(({"name": ob.get("tag", "WireGuard"), "protocol": "wireguard",
                             "server": _host(peer["address"]), "port": _port(peer["port"]), "transport": "udp",
                             "options": {"address": ob.get("address", []), "mtu": ob.get("mtu"),
                                         "peers": [{"public_key": peer.get("public_key"),
                                                    "endpoint": "%s:%s" % (peer["address"], peer["port"]),
                                                    "allowed_ips": peer.get("allowed_ips", ["0.0.0.0/0", "::/0"])}],
                                         "amnezia": {}}},
                            {"private_key": ob.get("private_key", "")}, []))
        except (KeyError, ParseError):
            continue
    if not out:
        raise ParseError("no supported outbound in the sing-box file")
    return out
