"""Freemediabros Connect — profile manager.

Profiles live in ``data/profiles/profiles.json``. Secret values (private keys,
passwords, UUIDs, OpenVPN key material, Tor bridges) live in the Keychain and
are referenced by name. Managed profiles come from Freemediabros Admin inside
a signed (and code-protected) activation package and cannot be edited.
"""

import copy
import json
import time
import uuid

from ..core import log, paths
from ..security import formats
from ..storage import secrets as secret_store
from ..storage.jsonstore import JsonStore
from . import catalog, clients, parsers

MANAGED_FORMAT = "freemediabros-managed-profiles/1"
EXPORT_FORMAT = "freemediabros-profiles/1"
SECRET_FIELDS = ("private_key", "password", "uuid", "username", "ovpn", "bridges", "obfs_password",
                 "psk_0", "psk_1", "psk_2", "psk_3")

PROFILE_SCHEMA = {
    "type": "object",
    "required": ["id", "name", "protocol", "server", "port", "transport"],
    "properties": {
        "id": {"type": "string", "pattern": r"^p_[a-z0-9]{6,40}$"},
        "name": {"type": "string", "minLength": 1, "maxLength": 80},
        "protocol": {"enum": list(catalog.PROTOCOLS)},
        "server": {"type": "string", "maxLength": 253},
        "port": {"type": "integer", "minimum": 0, "maximum": 65535},
        "transport": {"type": "string", "maxLength": 32},
        "category": {"type": "string", "maxLength": 40},
        "favorite": {"type": "boolean"},
        "managed": {"type": "boolean"},
        "client": {"type": ["string", "null"]},
        "shortcut_connect": {"type": ["string", "null"], "maxLength": 120},
        "shortcut_disconnect": {"type": ["string", "null"], "maxLength": 120},
        "expected_egress": {"type": "array", "items": {"type": "string"}, "maxItems": 64},
        "dns": {"type": "array", "items": {"type": "string"}},
        "options": {"type": "object"},
        "secrets": {"type": "object"},
        "warnings": {"type": "array", "items": {"type": "string"}},
        "notes": {"type": "string", "maxLength": 2000},
    },
}

STORE_SCHEMA = {
    "type": "object",
    "required": ["profiles"],
    "properties": {"profiles": {"type": "array", "items": PROFILE_SCHEMA}, "managed_sequence": {"type": "integer"}},
}


class ProfileError(ValueError):
    pass


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class ProfileStore:
    def __init__(self, secrets=None):
        self.store = JsonStore(paths.data("profiles", "profiles.json"), lambda: {"profiles": [], "managed_sequence": 0},
                               schema=STORE_SCHEMA, version=1, on_event=log.store_event_hook)
        self.secrets = secrets or secret_store.get_store()

    # ------------------------------------------------------------ queries
    def all(self):
        return self.store.load()["profiles"]

    def get(self, pid):
        for p in self.all():
            if p["id"] == pid:
                return p
        return None

    def by_category(self):
        groups = {}
        for p in sorted(self.all(), key=lambda x: (not x.get("favorite"), x["name"].lower())):
            groups.setdefault(p.get("category") or ("Gestionados" if p.get("managed") else "Personales"), []).append(p)
        return groups

    def secret_values(self, profile):
        out = {}
        for field, ref in (profile.get("secrets") or {}).items():
            if secret_store.is_ref(ref):
                value = self.secrets.get(ref["$secret"])
                if value is not None:
                    out[field] = value
        return out

    # ------------------------------------------------------------ mutations
    def _validate_fields(self, fields):
        proto = fields.get("protocol")
        if proto not in catalog.PROTOCOLS:
            raise ProfileError("Protocolo no compatible.")
        transport = fields.get("transport") or catalog.PROTOCOLS[proto]["transport_default"]
        if transport not in catalog.PROTOCOLS[proto]["transports"]:
            if proto == "wireguard" and transport == "tcp":
                raise ProfileError("WireGuard no tiene modo TCP propio. Usa el transporte 'encapsulated' "
                                   "con un perfil VLESS/Trojan/Shadowsocks, o elige otro protocolo.")
            raise ProfileError("Transporte %s no válido para %s." % (transport, catalog.PROTOCOLS[proto]["name"]))
        if proto == "wireguard" and transport == "encapsulated":
            via = (fields.get("options") or {}).get("via_profile")
            target = self.get(via) if via else None
            if not target or target["protocol"] not in catalog.TCP_CAPABLE_FOR_ENCAPSULATION:
                raise ProfileError("El encapsulado necesita un perfil VLESS, Trojan, Shadowsocks o SOCKS5 existente.")
        fields["transport"] = transport
        return fields

    def create(self, fields, secret_values=None, warnings=None, managed=False, pid=None):
        fields = self._validate_fields(copy.deepcopy(fields))
        pid = pid or "p_" + uuid.uuid4().hex[:16]
        profile = {
            "id": pid, "name": (fields.get("name") or catalog.PROTOCOLS[fields["protocol"]]["name"])[:80],
            "protocol": fields["protocol"], "server": fields.get("server", ""), "port": int(fields.get("port") or 0),
            "transport": fields["transport"], "category": fields.get("category") or "",
            "favorite": bool(fields.get("favorite")), "managed": managed,
            "client": fields.get("client") or (clients.clients_for(fields["protocol"]) or [None])[0],
            "shortcut_connect": fields.get("shortcut_connect"), "shortcut_disconnect": fields.get("shortcut_disconnect"),
            "expected_egress": list(fields.get("expected_egress") or []), "dns": list(fields.get("dns") or []),
            "options": fields.get("options") or {}, "secrets": {}, "warnings": list(warnings or []),
            "notes": fields.get("notes") or "", "created": _now(), "updated": _now(),
        }
        for k in ("managed_id", "managed_by", "subscription_url"):
            if fields.get(k):
                profile[k] = fields[k]
        for field, value in (secret_values or {}).items():
            if value in (None, ""):
                continue
            name = "profile:%s:%s" % (pid, field)
            self.secrets.set(name, value)
            profile["secrets"][field] = secret_store.secret_ref(name)

        def apply(doc):
            doc["profiles"] = [p for p in doc["profiles"] if p["id"] != pid] + [profile]
        self.store.update(apply)
        log.info("connect", "profile saved", protocol=profile["protocol"], managed=managed)
        return profile

    def update(self, pid, changes, secret_values=None):
        current = self.get(pid)
        if not current:
            raise ProfileError("Perfil no encontrado.")
        if current.get("managed"):
            allowed = {"favorite", "shortcut_connect", "shortcut_disconnect", "category", "client"}
            if set(changes) - allowed:
                raise ProfileError("Los perfiles gestionados solo permiten cambiar favoritos, categoría, app y atajos.")
        merged = copy.deepcopy(current)
        merged.update(changes)
        if not current.get("managed"):
            self._validate_fields(merged)
        merged["updated"] = _now()
        for field, value in (secret_values or {}).items():
            name = "profile:%s:%s" % (pid, field)
            if value in (None, ""):
                continue
            self.secrets.set(name, value)
            merged.setdefault("secrets", {})[field] = secret_store.secret_ref(name)

        def apply(doc):
            doc["profiles"] = [merged if p["id"] == pid else p for p in doc["profiles"]]
        self.store.update(apply)
        return merged

    def delete(self, pid):
        current = self.get(pid)
        if not current:
            return False
        for ref in (current.get("secrets") or {}).values():
            if secret_store.is_ref(ref):
                self.secrets.delete(ref["$secret"])

        def apply(doc):
            doc["profiles"] = [p for p in doc["profiles"] if p["id"] != pid]
            for p in doc["profiles"]:  # WireGuard profiles carried by this one fall back to plain UDP
                if (p.get("options") or {}).get("via_profile") == pid:
                    p["options"].pop("via_profile", None)
                    p["transport"] = "udp"
                    p.setdefault("warnings", []).append("Su perfil de transporte TCP se eliminó: vuelve a UDP.")
        self.store.update(apply)
        return True

    def duplicate(self, pid):
        current = self.get(pid)
        if not current:
            raise ProfileError("Perfil no encontrado.")
        fields = {k: copy.deepcopy(v) for k, v in current.items()
                  if k not in ("id", "secrets", "managed", "managed_id", "managed_by", "created", "updated")}
        fields["name"] = (current["name"] + " (copia)")[:80]
        return self.create(fields, self.secret_values(current), current.get("warnings"))

    def toggle_favorite(self, pid):
        p = self.get(pid)
        return self.update(pid, {"favorite": not p.get("favorite")}) if p else None

    # ------------------------------------------------------------ import / export
    def import_text(self, text, filename=""):
        created = []
        for fields, secret_values, warnings in parsers.detect(text, filename):
            created.append(self.create(fields, secret_values, warnings))
        return created

    def import_protected(self, blob, passphrase):
        raw = formats.open_with_passphrase(passphrase, blob)
        return self.import_text(raw.decode("utf-8"), "export.json")

    def export_document(self, pids, include_secrets=False):
        profiles = []
        for pid in pids:
            p = self.get(pid)
            if not p or p.get("managed"):
                continue  # managed profiles are not re-distributable
            item = {k: v for k, v in p.items() if k not in ("secrets", "id")}
            if include_secrets:
                item["secret_values"] = self.secret_values(p)
            profiles.append(item)
        return {"format": EXPORT_FORMAT, "exported_at": _now(), "profiles": profiles}

    def export_protected(self, pids, passphrase):
        doc = self.export_document(pids, include_secrets=True)
        return formats.seal_with_passphrase(passphrase, json.dumps(doc).encode("utf-8"))

    # ------------------------------------------------------------ managed profiles
    def import_managed(self, envelope, trusted_keys, license_payload):
        payload = formats.verify_envelope(envelope, trusted_keys, MANAGED_FORMAT)
        if payload.get("license_id") not in (None, license_payload.get("license_id")):
            raise ProfileError("Estos perfiles son para otra licencia.")
        seq = int(payload.get("sequence", 0))
        doc = self.store.load()
        if seq and seq < int(doc.get("managed_sequence", 0)):
            raise ProfileError("Paquete de perfiles antiguo.")
        incoming_ids = set()
        count = 0
        for item in payload.get("profiles", []):
            mid = item.get("managed_id")
            if not mid:
                continue
            incoming_ids.add(mid)
            existing = next((p for p in self.all() if p.get("managed_id") == mid), None)
            fields = {k: item.get(k) for k in ("name", "protocol", "server", "port", "transport", "dns", "options",
                                                "category", "client", "notes", "expected_egress", "subscription_url")}
            fields["managed_id"] = mid
            fields["managed_by"] = license_payload.get("license_id")
            keep = {}
            if existing:
                keep = {k: existing.get(k) for k in ("favorite", "shortcut_connect", "shortcut_disconnect")}
            fields.update({k: v for k, v in keep.items() if v is not None})
            self.create(fields, item.get("secret_values") or {}, item.get("warnings"), managed=True,
                        pid=existing["id"] if existing else None)
            count += 1
        for p in self.all():  # withdrawn by the administrator
            if p.get("managed") and p.get("managed_id") not in incoming_ids and payload.get("replace_all", True):
                self.delete(p["id"])
        self.store.update(lambda d: d.__setitem__("managed_sequence", max(seq, int(d.get("managed_sequence", 0)))))
        return count

    def remove_managed(self):
        for p in self.all():
            if p.get("managed"):
                self.delete(p["id"])
