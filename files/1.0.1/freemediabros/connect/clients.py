"""Freemediabros Connect — external iPadOS clients and documented hand-off methods.

Hand-off methods, from most to least reliable:
* ``share_file``  – the config file is offered through the iPadOS share sheet
                     (``appui.ShareLink`` with ``ShareItem.file``) or saved in Files.
* ``qr``          – Freemediabros shows a QR code (PythonIDE ``qrcode`` module)
                     that the client scans.
* ``url_scheme``  – only schemes published by the client project are used.
* ``shortcut``    – the user's own Shortcut (action "Set VPN" or the client's
                     own action) started with PythonIDE ``shortcuts.run_shortcut``.
"""

from urllib.parse import quote

CLIENTS = {
    "wireguard": {
        "name": "WireGuard", "site": "https://www.wireguard.com/install/",
        "app_store": "https://apps.apple.com/app/wireguard/id1441195209",
        "formats": ["wireguard_conf", "qr"], "protocols": ["wireguard"],
        "import": ["share_file", "qr"], "url_scheme": None,
        "shortcut": "Acción del sistema «Establecer VPN» (Set VPN) con el túnel de WireGuard.",
        "source": "wireguard.com",
    },
    "singbox": {
        "name": "sing-box", "site": "https://sing-box.sagernet.org/clients/apple/",
        "formats": ["singbox_json"],
        "protocols": ["wireguard", "shadowsocks", "vless", "trojan", "hysteria2", "tuic", "socks5", "https_proxy"],
        "import": ["share_file", "url_scheme"],
        "url_scheme": "sing-box://import-remote-profile?url={url}#{name}",
        "url_scheme_needs_remote_url": True,
        "shortcut": "Acción del sistema «Establecer VPN» con el perfil de sing-box.",
        "source": "https://sing-box.sagernet.org/clients/general/",
    },
    "openvpn_connect": {
        "name": "OpenVPN Connect", "site": "https://openvpn.net/client/",
        "formats": ["ovpn"], "protocols": ["openvpn"], "import": ["share_file"], "url_scheme": None,
        "shortcut": "Acción del sistema «Establecer VPN».", "source": "openvpn.net",
    },
    "passepartout": {
        "name": "Passepartout", "site": "https://passepartoutvpn.app/",
        "formats": ["ovpn", "wireguard_conf"], "protocols": ["openvpn", "wireguard"],
        "import": ["share_file"], "url_scheme": None,
        "shortcut": "Acción del sistema «Establecer VPN».", "source": "passepartoutvpn.app",
    },
    "amnezia": {
        "name": "AmneziaVPN", "site": "https://amnezia.org/",
        "formats": ["wireguard_conf"], "protocols": ["amneziawg", "wireguard", "openvpn", "shadowsocks"],
        "import": ["share_file", "qr"], "url_scheme": None,
        "shortcut": "Acción del sistema «Establecer VPN».", "source": "amnezia.org",
    },
    "shadowrocket": {
        "name": "Shadowrocket", "site": None,
        "formats": ["uri", "qr"],
        "protocols": ["shadowsocks", "vless", "trojan", "hysteria2", "tuic", "socks5", "https_proxy"],
        "import": ["qr", "clipboard"], "url_scheme": None,
        "shortcut": "Acción del sistema «Establecer VPN».", "source": "app de pago de terceros",
    },
    "streisand": {
        "name": "Streisand", "site": None, "formats": ["uri", "qr"],
        "protocols": ["shadowsocks", "vless", "trojan", "hysteria2", "tuic"],
        "import": ["qr", "clipboard", "url_scheme"], "url_scheme": "streisand://import/{url}",
        "url_scheme_needs_remote_url": True,
        "shortcut": "Acción del sistema «Establecer VPN».",
        "source": "documentación de terceros (Marzban); compruébalo en tu iPad",
    },
    "v2box": {
        "name": "V2Box", "site": None, "formats": ["uri", "qr"],
        "protocols": ["shadowsocks", "vless", "trojan"],
        "import": ["qr", "clipboard", "url_scheme"], "url_scheme": "v2box://install-sub?url={url}&name={name}",
        "url_scheme_needs_remote_url": True,
        "shortcut": "Acción del sistema «Establecer VPN».",
        "source": "documentación de terceros (Marzban); compruébalo en tu iPad",
    },
    "hiddify": {
        "name": "Hiddify", "site": "https://hiddify.com/", "formats": ["uri", "singbox_json"],
        "protocols": ["shadowsocks", "vless", "trojan", "hysteria2", "tuic", "wireguard"],
        "import": ["qr", "clipboard", "share_file"], "url_scheme": None,
        "shortcut": "Acción del sistema «Establecer VPN».", "source": "hiddify.com",
    },
    "karing": {
        "name": "Karing", "site": "https://karing.app/", "formats": ["uri", "singbox_json"],
        "protocols": ["shadowsocks", "vless", "trojan", "hysteria2", "tuic"],
        "import": ["qr", "clipboard"], "url_scheme": "karing://install-config?url={url}&name={name}",
        "url_scheme_needs_remote_url": True, "shortcut": "Acción del sistema «Establecer VPN».",
        "source": "proyecto KaringX en GitHub; compruébalo en tu iPad",
    },
    "orbot": {
        "name": "Orbot", "site": "https://orbot.app/", "formats": ["tor_bridges"], "protocols": ["tor"],
        "import": ["clipboard", "qr"], "url_scheme": None,
        "shortcut": "Acción del sistema «Establecer VPN» con el perfil de Orbot.", "source": "orbot.app",
    },
    "onion_browser": {
        "name": "Onion Browser", "site": "https://onionbrowser.com/", "formats": [], "protocols": ["tor"],
        "import": [], "url_scheme": None,
        "shortcut": None, "source": "onionbrowser.com",
        "notes": "Navegador Tor independiente: el tráfico de Freemediabros NO pasa por él.",
    },
    "system_ikev2": {
        "name": "iPadOS (VPN integrada)", "site": "https://support.apple.com/guide/deployment/vpn-settings-depc9d1bc85a/web",
        "formats": ["mobileconfig"], "protocols": ["ikev2"], "import": ["share_file"], "url_scheme": None,
        "shortcut": "Acción del sistema «Establecer VPN».", "source": "Apple Platform Deployment",
    },
}


def clients_for(protocol):
    return [cid for cid, c in CLIENTS.items() if protocol in c["protocols"]]


def scheme_url(client_id, remote_url, name):
    client = CLIENTS.get(client_id) or {}
    template = client.get("url_scheme")
    if not template:
        return None
    if not remote_url or not remote_url.startswith("https://"):
        return None
    return template.format(url=quote(remote_url, safe=""), name=quote(name or "Freemediabros", safe=""))
